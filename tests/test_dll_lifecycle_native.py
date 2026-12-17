"""Native DLL-mode lifecycle proofs (the internal DLL promotion work list item C).

One fixture DLL (``life.dll``) is packed in DLL mode and driven by one host
through each case below, side by side with the unpacked original. Every case
must print exactly what the original prints and exit with the same code.

- ``basic``     load, call, free (the DLL reports its own detach)
- ``worker``    LoadLibrary / call / FreeLibrary on a worker thread
- ``storm``     threads that existed before LoadLibrary see the TLS template;
                128 threads created and exited in waves each get their own
                TLS copy; DLL_THREAD_ATTACH/DETACH are delivered
- ``exitrun``   ExitProcess while eight threads keep calling into the DLL:
                no hang, the DLL sees DLL_PROCESS_DETACH with lpReserved set
- ``reloc``     second load at a different base (first base reserved)
- ``datafile``  LOAD_LIBRARY_AS_DATAFILE and AS_IMAGE_RESOURCE: resources
                readable, the DLL's code never runs
- ``version``   GetFileVersionInfo on the packed file
- ``com``       DllGetClassObject -> IClassFactory -> object -> DllCanUnloadNow
- ``cycle``     life.dll and cyc.dll import each other; dep.dll (imported by
                life.dll) does loader work in its own DllMain
- two hosts running ``storm`` against the same packed DLL at once

Opt-in, because it builds the native fixtures: LETHE_RUN_NATIVE_DLL_LIFECYCLE=1.
LETHE_NATIVE_STUB=<path> reuses a built stub (otherwise one is built).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_GATE = "LETHE_RUN_NATIVE_DLL_LIFECYCLE"

LIFE_C = r"""#include <windows.h>
#include <objbase.h>

unsigned dep_value(void);
unsigned cyc_value(void);
unsigned cyc_call_life(void);

static volatile LONG g_attach, g_detach, g_objects;
static unsigned g_init;
__declspec(thread) unsigned t_value = 0x1234u;

static void out(const char *s)
{
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)lstrlenA(s), &n, NULL);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)h;
    switch (reason) {
    case DLL_PROCESS_ATTACH: g_init = 0xC0FFEEu; break;
    case DLL_THREAD_ATTACH:  InterlockedIncrement(&g_attach); break;
    case DLL_THREAD_DETACH:  InterlockedIncrement(&g_detach); break;
    case DLL_PROCESS_DETACH: out(reserved ? "detach:exit\n" : "detach:free\n"); break;
    }
    return TRUE;
}

unsigned life_value(void) { return g_init ^ dep_value(); }
unsigned life_tls(void) { return t_value++; }
void life_counts(LONG *attach, LONG *detach) { *attach = g_attach; *detach = g_detach; }
unsigned life_cycle(void) { return cyc_value() * 1000u + (cyc_call_life() & 0xFFFu); }

/* A minimal in-process COM object: IUnknown plus one method. */
typedef struct Calc Calc;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(Calc *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(Calc *);
    ULONG (STDMETHODCALLTYPE *Release)(Calc *);
    unsigned (STDMETHODCALLTYPE *Add)(Calc *, unsigned, unsigned);
} CalcVtbl;
struct Calc { const CalcVtbl *vt; LONG ref; };

static HRESULT STDMETHODCALLTYPE calc_qi(Calc *c, REFIID iid, void **out_)
{
    (void)iid;
    *out_ = c;
    c->vt->AddRef(c);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE calc_addref(Calc *c) { return (ULONG)InterlockedIncrement(&c->ref); }
static ULONG STDMETHODCALLTYPE calc_release(Calc *c)
{
    LONG r = InterlockedDecrement(&c->ref);
    if (r == 0) {
        HeapFree(GetProcessHeap(), 0, c);
        InterlockedDecrement(&g_objects);
    }
    return (ULONG)r;
}
static unsigned STDMETHODCALLTYPE calc_add(Calc *c, unsigned a, unsigned b) { (void)c; return a + b + 1u; }
static const CalcVtbl g_calc_vt = { calc_qi, calc_addref, calc_release, calc_add };

typedef struct Factory { const IClassFactoryVtbl *vt; } Factory;
static HRESULT STDMETHODCALLTYPE f_qi(IClassFactory *f, REFIID iid, void **o) { (void)iid; *o = f; return S_OK; }
static ULONG STDMETHODCALLTYPE f_addref(IClassFactory *f) { (void)f; return 2; }
static ULONG STDMETHODCALLTYPE f_release(IClassFactory *f) { (void)f; return 1; }
static HRESULT STDMETHODCALLTYPE f_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **o)
{
    Calc *c;
    (void)f; (void)iid;
    if (outer) return CLASS_E_NOAGGREGATION;
    c = (Calc *)HeapAlloc(GetProcessHeap(), 0, sizeof(*c));
    if (!c) return E_OUTOFMEMORY;
    c->vt = &g_calc_vt;
    c->ref = 1;
    InterlockedIncrement(&g_objects);
    *o = c;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl g_factory_vt = { f_qi, f_addref, f_release, f_create, f_lock };
static Factory g_factory = { &g_factory_vt };

HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID clsid, REFIID iid, void **o)
{
    (void)clsid; (void)iid;
    *o = &g_factory;
    return S_OK;
}
HRESULT STDAPICALLTYPE DllCanUnloadNow(void) { return g_objects == 0 ? S_OK : S_FALSE; }
"""

LIFE_DEF = """LIBRARY life
EXPORTS
    life_value
    life_tls
    life_counts
    life_cycle
    DllGetClassObject PRIVATE
    DllCanUnloadNow PRIVATE
"""

LIFE_RC = r"""#include <winver.h>
STRINGTABLE
BEGIN
    101 "lethe lifecycle resource"
END
1 VERSIONINFO
FILEVERSION 1,2,3,4
PRODUCTVERSION 1,2,3,4
FILETYPE VFT_DLL
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "FileDescription", "Lethe lifecycle fixture"
            VALUE "FileVersion", "1.2.3.4"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"""

DEP_C = r"""#include <windows.h>
static unsigned g_dep;
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        /* Loader work under the loader lock: module lookup, TLS slot. */
        DWORD slot = TlsAlloc();
        g_dep = (GetModuleHandleA("kernel32.dll") != NULL ? 0x100u : 0u)
                | (slot != TLS_OUT_OF_INDEXES ? 0x10u : 0u);
        if (slot != TLS_OUT_OF_INDEXES) TlsFree(slot);
    }
    return TRUE;
}
__declspec(dllexport) unsigned dep_value(void) { return g_dep; }
"""

CYC_C = r"""#include <windows.h>
unsigned life_value(void);
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
__declspec(dllexport) unsigned cyc_value(void) { return 7u; }
__declspec(dllexport) unsigned cyc_call_life(void) { return life_value(); }
"""

HOST_C = r"""#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

typedef unsigned (*u_fn)(void);
typedef void (*counts_fn)(LONG *, LONG *);
typedef HRESULT (STDAPICALLTYPE *getclass_fn)(REFCLSID, REFIID, void **);
typedef HRESULT (STDAPICALLTYPE *canunload_fn)(void);

static char g_path[MAX_PATH];
static HANDLE g_go;
static volatile LONG g_bad;
static u_fn g_tls;

static HMODULE load(void)
{
    HMODULE m = LoadLibraryA(g_path);
    if (!m) { printf("load failed %lu\n", GetLastError()); ExitProcess(3); }
    return m;
}
static FARPROC sym(HMODULE m, const char *n)
{
    FARPROC p = GetProcAddress(m, n);
    if (!p) { printf("missing %s\n", n); ExitProcess(4); }
    return p;
}

static DWORD WINAPI worker_main(LPVOID p)
{
    HMODULE m = load();
    (void)p;
    printf("worker value=%08x tls=%08x\n", ((u_fn)sym(m, "life_value"))(),
           ((u_fn)sym(m, "life_tls"))());
    FreeLibrary(m);
    return 0;
}

static DWORD WINAPI pre_main(LPVOID p)
{
    (void)p;
    WaitForSingleObject(g_go, INFINITE);
    if (g_tls() != 0x1234u) InterlockedIncrement(&g_bad);
    return 0;
}

static DWORD WINAPI wave_main(LPVOID p)
{
    (void)p;
    if (g_tls() != 0x1234u || g_tls() != 0x1235u) InterlockedIncrement(&g_bad);
    return 0;
}

static DWORD WINAPI spin_main(LPVOID p)
{
    (void)p;
    for (;;) g_tls();
}

static int storm(void)
{
    HANDLE pre[4], wave[16];
    HMODULE m;
    LONG attach = 0, detach = 0;
    int i, w;
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < 4; ++i) pre[i] = CreateThread(NULL, 0, pre_main, NULL, 0, NULL);
    Sleep(50);
    m = load();
    g_tls = (u_fn)sym(m, "life_tls");
    SetEvent(g_go);
    WaitForMultipleObjects(4, pre, TRUE, INFINITE);
    for (i = 0; i < 4; ++i) CloseHandle(pre[i]);
    for (w = 0; w < 8; ++w) {
        for (i = 0; i < 16; ++i) wave[i] = CreateThread(NULL, 0, wave_main, NULL, 0, NULL);
        WaitForMultipleObjects(16, wave, TRUE, INFINITE);
        for (i = 0; i < 16; ++i) CloseHandle(wave[i]);
    }
    ((counts_fn)sym(m, "life_counts"))(&attach, &detach);
    printf("storm bad=%ld attach>=128:%d detach>=128:%d main_tls=%08x\n", g_bad,
           attach >= 128, detach >= 128, g_tls());
    FreeLibrary(m);
    return 0;
}

static int reloc(void)
{
    HMODULE m = load();
    BYTE *first = (BYTE *)m;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(first + ((IMAGE_DOS_HEADER *)first)->e_lfanew);
    SIZE_T size = nt->OptionalHeader.SizeOfImage;
    void *hold;
    FreeLibrary(m);
    hold = VirtualAlloc(first, size, MEM_RESERVE, PAGE_NOACCESS);
    if (hold != first) { printf("reserve failed\n"); return 5; }
    m = load();
    printf("relocated=%d value=%08x tls=%08x\n", (BYTE *)m != first,
           ((u_fn)sym(m, "life_value"))(), ((u_fn)sym(m, "life_tls"))());
    FreeLibrary(m);
    VirtualFree(hold, 0, MEM_RELEASE);
    return 0;
}

static int datafile(void)
{
    static const DWORD flags[2] = {
        LOAD_LIBRARY_AS_DATAFILE,
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE };
    int i;
    for (i = 0; i < 2; ++i) {
        char buf[128] = {0};
        HMODULE m = LoadLibraryExA(g_path, NULL, flags[i]);
        if (!m) { printf("datafile %d failed %lu\n", i, GetLastError()); return 6; }
        LoadStringA(m, 101, buf, sizeof(buf));
        printf("datafile %d string=\"%s\" listed=%d\n", i, buf,
               GetModuleHandleA("life.dll") != NULL);
        FreeLibrary(m);
    }
    return 0;
}

static int version(void)
{
    DWORD dummy = 0, size = GetFileVersionInfoSizeA(g_path, &dummy);
    void *data, *value;
    UINT len = 0;
    VS_FIXEDFILEINFO *ffi;
    if (!size) { printf("no version info %lu\n", GetLastError()); return 7; }
    data = HeapAlloc(GetProcessHeap(), 0, size);
    GetFileVersionInfoA(g_path, 0, size, data);
    VerQueryValueA(data, "\\", (void **)&ffi, &len);
    printf("version %u.%u.%u.%u", HIWORD(ffi->dwFileVersionMS), LOWORD(ffi->dwFileVersionMS),
           HIWORD(ffi->dwFileVersionLS), LOWORD(ffi->dwFileVersionLS));
    if (VerQueryValueA(data, "\\StringFileInfo\\040904b0\\FileDescription", &value, &len))
        printf(" desc=\"%s\"", (char *)value);
    printf("\n");
    return 0;
}

typedef struct Calc Calc;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(Calc *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(Calc *);
    ULONG (STDMETHODCALLTYPE *Release)(Calc *);
    unsigned (STDMETHODCALLTYPE *Add)(Calc *, unsigned, unsigned);
} CalcVtbl;
struct Calc { const CalcVtbl *vt; };

static int com(void)
{
    static const CLSID clsid = {0x4c657468, 0x6500, 0x4c69, {0x66, 0x65, 0, 0, 0, 0, 0, 1}};
    HMODULE m = load();
    IClassFactory *f = NULL;
    Calc *c = NULL;
    HRESULT hr = ((getclass_fn)sym(m, "DllGetClassObject"))(&clsid, &IID_IClassFactory, (void **)&f);
    canunload_fn can = (canunload_fn)sym(m, "DllCanUnloadNow");
    printf("getclass=%08lx\n", (unsigned long)hr);
    hr = f->lpVtbl->CreateInstance(f, NULL, &IID_IUnknown, (void **)&c);
    printf("create=%08lx add=%u", (unsigned long)hr, c->vt->Add(c, 40, 1));
    printf(" busy=%08lx\n", (unsigned long)can());
    c->vt->Release(c);
    f->lpVtbl->Release(f);
    printf("idle=%08lx\n", (unsigned long)can());
    FreeLibrary(m);
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 3) return 2;
    GetFullPathNameA(argv[1], MAX_PATH, g_path, NULL);
    mode = argv[2];
    if (!strcmp(mode, "basic")) {
        HMODULE m = load();
        unsigned first = ((u_fn)sym(m, "life_tls"))();
        unsigned second = ((u_fn)sym(m, "life_tls"))();
        printf("value=%08x tls=%08x tls=%08x\n", ((u_fn)sym(m, "life_value"))(),
               first, second);
        FreeLibrary(m);
        return 0;
    }
    if (!strcmp(mode, "worker")) {
        HANDLE t = CreateThread(NULL, 0, worker_main, NULL, 0, NULL);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        printf("loaded_after=%d\n", GetModuleHandleA("life.dll") != NULL);
        return 0;
    }
    if (!strcmp(mode, "storm")) return storm();
    if (!strcmp(mode, "exitrun")) {
        HMODULE m = load();
        int i;
        g_tls = (u_fn)sym(m, "life_tls");
        for (i = 0; i < 8; ++i) CloseHandle(CreateThread(NULL, 0, spin_main, NULL, 0, NULL));
        Sleep(200);
        printf("exiting\n");
        ExitProcess(7);
    }
    if (!strcmp(mode, "reloc")) return reloc();
    if (!strcmp(mode, "datafile")) return datafile();
    if (!strcmp(mode, "version")) return version();
    if (!strcmp(mode, "com")) return com();
    if (!strcmp(mode, "cycle")) {
        HMODULE m = load();
        printf("cycle=%u\n", ((u_fn)sym(m, "life_cycle"))());
        FreeLibrary(m);
        return 0;
    }
    return 2;
}
"""

CMAKE = """cmake_minimum_required(VERSION 3.20)
project(dll_lifecycle C RC)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
add_library(dep SHARED dep.c)
# life.dll and cyc.dll import each other: cyc links an import library made
# from life.def before life.dll exists.
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/life_imp.lib
    COMMAND lib /nologo /def:${CMAKE_SOURCE_DIR}/life.def /machine:x64
            /out:${CMAKE_BINARY_DIR}/life_imp.lib
    DEPENDS ${CMAKE_SOURCE_DIR}/life.def)
add_custom_target(life_imp DEPENDS ${CMAKE_BINARY_DIR}/life_imp.lib)
add_library(cyc SHARED cyc.c)
add_dependencies(cyc life_imp)
target_link_libraries(cyc PRIVATE ${CMAKE_BINARY_DIR}/life_imp.lib)
add_library(life SHARED life.c life.def life.rc)
target_link_libraries(life PRIVATE dep cyc)
add_executable(life_host host.c)
target_link_libraries(life_host PRIVATE version ole32 uuid)
foreach(t dep cyc life life_host)
    set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/out")
endforeach()
"""

MODES = ["basic", "worker", "storm", "exitrun", "reloc", "datafile", "version", "com", "cycle"]


def _run(command: list[str], cwd: Path) -> str:
    completed = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True,
                               check=False, timeout=900)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


@pytest.fixture(scope="module")
def stub_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt":
        pytest.skip("the production stub is Windows-only")
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to build the native DLL lifecycle fixtures")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    stub = os.environ.get("LETHE_NATIVE_STUB")
    if stub:
        return Path(stub).resolve()
    work = tmp_path_factory.mktemp("life_stub")
    _run([sys.executable, str(ROOT / "tools" / "bench" / "build_bench_stub.py"),
          "--name", "native", "--seed", "a5" * 32, "--out", str(work)], ROOT)
    return work / "stubs" / "native.dll"


@pytest.fixture(scope="module")
def native(tmp_path_factory: pytest.TempPathFactory, stub_path: Path) -> dict[str, Path]:
    work = tmp_path_factory.mktemp("dll_lifecycle")
    src = work / "src"
    src.mkdir()
    for name, text in (("life.c", LIFE_C), ("life.def", LIFE_DEF), ("life.rc", LIFE_RC),
                       ("dep.c", DEP_C), ("cyc.c", CYC_C), ("host.c", HOST_C),
                       ("CMakeLists.txt", CMAKE)):
        (src / name).write_text(text, encoding="ascii")
    _run(["cmake", "-S", str(src), "-B", str(work / "build"), "-G",
          "Visual Studio 17 2022", "-A", "x64"], ROOT)
    _run(["cmake", "--build", str(work / "build"), "--config", "Release"], ROOT)
    out = work / "build" / "out"
    packed = work / "packed"
    packed.mkdir()
    for name in ("dep.dll", "cyc.dll", "life_host.exe"):
        shutil.copy2(out / name, packed / name)
    _run([sys.executable, str(ROOT / "lethe.py"), "--dll",
          "--stub-path", str(stub_path), str(out / "life.dll"), str(packed / "life.dll")],
         ROOT)
    return {"original": out, "packed": packed}


def _host(directory: Path, mode: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(directory / "life_host.exe"), str(directory / "life.dll"), mode],
                          cwd=str(directory), capture_output=True, text=True, check=False,
                          timeout=60)


@pytest.mark.parametrize("mode", MODES)
def test_packed_dll_matches_original(native: dict[str, Path], mode: str) -> None:
    original = _host(native["original"], mode)
    packed = _host(native["packed"], mode)
    assert original.returncode == (7 if mode == "exitrun" else 0), original
    assert (packed.returncode, packed.stdout) == (original.returncode, original.stdout), (
        original.stdout, packed.stdout, packed.stderr)


def test_original_fixture_exercises_each_case(native: dict[str, Path]) -> None:
    """Guards the fixture itself: each case shows the behaviour it claims to."""
    got = {mode: _host(native["original"], mode).stdout for mode in MODES}
    assert "detach:free" in got["basic"]
    assert "tls=00001234 tls=00001235" in got["basic"]
    assert "storm bad=0 attach>=128:1 detach>=128:1" in got["storm"]
    assert got["exitrun"].endswith("exiting\ndetach:exit\n")
    assert "relocated=1" in got["reloc"]
    assert got["datafile"].count('string="lethe lifecycle resource" listed=0') == 2
    assert "detach" not in got["datafile"]
    assert "version 1.2.3.4" in got["version"]
    assert "add=42 busy=00000001" in got["com"] and "idle=00000000" in got["com"]
    assert "cycle=10838" in got["cycle"]   # 7 * 1000 + (0xC0FEFE & 0xFFF)


def test_two_processes_share_the_packed_dll(native: dict[str, Path]) -> None:
    directory = native["packed"]
    command = [str(directory / "life_host.exe"), str(directory / "life.dll"), "storm"]
    procs = [subprocess.Popen(command, cwd=str(directory), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) for _ in range(2)]
    outputs = [p.communicate(timeout=60) for p in procs]
    expected = _host(native["original"], "storm").stdout
    assert [(p.returncode, o[0]) for p, o in zip(procs, outputs)] == [(0, expected)] * 2
