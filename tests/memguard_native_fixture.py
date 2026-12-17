"""Shared native fixture for the memory-guard soak/concurrency and dump-probe tests.

Generates, builds (CMake + MSVC), and drives a freestanding first-party x64 EXE
whose executable sections span many pages so per-page memory-guard behaviour is
measurable:

* ``NF`` generated leaf functions of roughly one page each in ``.text``;
* an executable ``.xrel`` section holding a byte-packed table of function
  pointers (DIR64 relocations inside a guarded section, some straddling a page
  boundary) that the fixture reads as data and calls through;
* a vectored-handler function in its own executable section ``.xveh``.

The program reads newline-terminated commands on stdin and answers one line per
command (``DONE <hex>``) so a harness can sample the process between phases:

  work LO HI ITERS THREADS   run functions [LO,HI) ITERS times on THREADS threads
  churn LO HI ROUNDS         ROUNDS x (spawn 4 short-lived threads, join)
  xrel LO HI                 call [LO,HI) through the relocated .xrel table
  xrelmt LO HI ITERS THREADS concurrent data reads of the guarded .xrel table
  vehgp                      register a first-in-line VEH through a pointer
                             obtained with GetProcAddress (handler in .xveh)
  cet                        ProcessUserShadowStackPolicy flags (bit 0 = on)
  cfgcall N OFF              (cfg builds) run the Guard CF check on function N
                             plus OFF bytes and answer 1; OFF 0 is a declared
                             target, a nonzero OFF fast-fails if CFG is enforced
  idle D                     start a thread that only sleeps; D=1 gives it a
                             DACL the process may not suspend it through (the
                             process owns it, so the guard can grant itself
                             the rights); D=2 adds an OWNER RIGHTS ACE that
                             also takes the owner's right to change the DACL
  sleep MS                   Sleep(MS)
  quit                       ExitProcess(0)

Every checksum is deterministic, so a protected run must print exactly what the
unprotected input prints.
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
SHUFFLE_SEED = "2718281828459045235360287471352662497757247093699959574966967627"
NF = 96
STATEMENTS = 200
XREL_ENTRIES = 600


def _function(index: int, rng: random.Random) -> str:
    body = []
    for _ in range(STATEMENTS):
        a = rng.getrandbits(32) | 1
        b = rng.getrandbits(32)
        body.append(f"    s = (s ^ 0x{b:08x}u) * 0x{a:08x}u;")
    return (f"__declspec(noinline) uint32_t f{index:03d}(uint32_t x)\n{{\n"
            f"    volatile uint32_t s = x + {index}u;\n" + "\n".join(body) +
            "\n    return s;\n}\n")


def fixture_source() -> str:
    rng = random.Random(0x1E7E)
    funcs = "\n".join(_function(i, rng) for i in range(NF))
    table = ",\n    ".join(f"f{i:03d}" for i in range(NF))
    return r'''
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>

#define NF %(nf)d
#define XREL_ENTRIES %(xrel)d
typedef uint32_t (*fn_t)(uint32_t);

%(funcs)s

static fn_t const g_fn[NF] = {
    %(table)s
};

/* Byte-packed {tag, pointer} records in an EXECUTABLE section: their DIR64
 * relocations live inside a memory-guarded section and some straddle a page
 * boundary (record size 9 is coprime with 4096). */
#pragma pack(push, 1)
typedef struct XRec { uint8_t tag; fn_t fn; } XRec;
#pragma pack(pop)
#pragma section(".xrel", read, execute)
__declspec(allocate(".xrel")) static const XRec g_xrel[XREL_ENTRIES] = {
%(xrel_init)s
};

#pragma code_seg(push, ".xveh")
__declspec(noinline) static LONG CALLBACK fixture_veh(PEXCEPTION_POINTERS ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

static HANDLE g_out;

static void out_line(const char *prefix, uint32_t value)
{
    char buf[64];
    int n = 0, i;
    while (prefix[n] && n < 40) { buf[n] = prefix[n]; ++n; }
    buf[n++] = ' ';
    for (i = 7; i >= 0; --i) {
        uint32_t d = (value >> (i * 4)) & 0xFu;
        buf[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    buf[n++] = '\r'; buf[n++] = '\n';
    { DWORD w = 0; WriteFile(g_out, buf, (DWORD)n, &w, NULL); }
}

static uint32_t run_range(uint32_t lo, uint32_t hi, uint32_t seed)
{
    uint32_t acc = seed, i;
    for (i = lo; i < hi && i < NF; ++i)
        acc = acc * 31u + g_fn[i](acc + i);
    return acc;
}

typedef struct Job { uint32_t lo, hi, iters, seed, result, mode; } Job;

static uint32_t xrel_range(uint32_t lo, uint32_t hi, uint32_t seed)
{
    uint32_t r = seed, i;
    for (i = lo; i < hi && i < XREL_ENTRIES; ++i)
        r = r * 17u + g_xrel[i].tag + g_xrel[i].fn(r + i);
    return r;
}

static DWORD WINAPI job_main(LPVOID p)
{
    Job *j = (Job *)p;
    uint32_t acc = j->seed, k;
    for (k = 0; k < j->iters; ++k)
        acc ^= j->mode ? xrel_range(j->lo, j->hi, acc + k)
                       : run_range(j->lo, j->hi, acc + k);
    j->result = acc;
    return 0;
}

static uint32_t g_job_mode;

static uint32_t run_jobs(uint32_t lo, uint32_t hi, uint32_t iters, uint32_t threads,
                         uint32_t seed_base)
{
    Job jobs[16];
    HANDLE th[16];
    uint32_t t, acc = 0;
    if (threads == 0) threads = 1;
    if (threads > 16) threads = 16;
    for (t = 0; t < threads; ++t) {
        jobs[t].lo = lo; jobs[t].hi = hi; jobs[t].iters = iters;
        jobs[t].seed = seed_base + t * 0x9E3779B9u; jobs[t].result = 0;
        jobs[t].mode = g_job_mode;
        th[t] = CreateThread(NULL, 0, job_main, &jobs[t], 0, NULL);
        if (!th[t]) ExitProcess(91);
    }
    WaitForMultipleObjects(threads, th, TRUE, INFINITE);
    for (t = 0; t < threads; ++t) {
        CloseHandle(th[t]);
        acc = acc * 131u + jobs[t].result;
    }
    return acc;
}

static uint32_t parse_u32(const char **p)
{
    uint32_t v = 0;
    while (**p == ' ') ++*p;
    while (**p >= '0' && **p <= '9') { v = v * 10u + (uint32_t)(**p - '0'); ++*p; }
    return v;
}

static int starts(const char *s, const char *w)
{
    while (*w) { if (*s++ != *w++) return 0; }
    return 1;
}

typedef PVOID (WINAPI *AddVeh_t)(ULONG, PVECTORED_EXCEPTION_HANDLER);

/* A thread DACL that grants Everyone (S-1-1-0) only SYNCHRONIZE |
 * THREAD_RESUME | THREAD_QUERY_LIMITED_INFORMATION: the process itself may
 * not suspend the thread or read its context. Built as static data so the
 * freestanding fixture needs no advapi32. */
static struct {
    ACL acl;
    ACE_HEADER ace;
    DWORD mask;
    BYTE sid[12];
} g_deny_acl = {
    { ACL_REVISION, 0, 28, 1, 0 },
    { ACCESS_ALLOWED_ACE_TYPE, 0, 20 },
    0x00101800u,
    { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }
};
static SECURITY_DESCRIPTOR g_deny_sd = {
    SECURITY_DESCRIPTOR_REVISION, 0, SE_DACL_PRESENT, NULL, NULL, NULL,
    (PACL)&g_deny_acl
};

/* The same, plus an OWNER RIGHTS (S-1-3-4) ACE granting only SYNCHRONIZE.
 * Its presence replaces the owner's implicit READ_CONTROL | WRITE_DAC, so the
 * process can neither suspend the thread nor change its DACL: it behaves like
 * a thread the process does not own. */
static struct {
    ACL acl;
    ACE_HEADER ace;
    DWORD mask;
    BYTE sid[12];
    ACE_HEADER ace2;
    DWORD mask2;
    BYTE sid2[12];
} g_locked_acl = {
    { ACL_REVISION, 0, 48, 2, 0 },
    { ACCESS_ALLOWED_ACE_TYPE, 0, 20 },
    0x00101800u,
    { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
    { ACCESS_ALLOWED_ACE_TYPE, 0, 20 },
    0x00100000u,
    { 1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0 }
};
static SECURITY_DESCRIPTOR g_locked_sd = {
    SECURITY_DESCRIPTOR_REVISION, 0, SE_DACL_PRESENT, NULL, NULL, NULL,
    (PACL)&g_locked_acl
};

static DWORD WINAPI idle_main(LPVOID p)
{
    (void)p;
    Sleep(INFINITE);
    return 0;
}

uint32_t __cdecl fixture_entry(void);
#ifdef FIXTURE_CRT
int main(void) { return (int)fixture_entry(); }
extern void *__guard_check_icall_fptr;
typedef void (__cdecl *GuardCheck_t)(void *);
#endif

uint32_t __cdecl fixture_entry(void)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    char line[256];
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    out_line("READY", GetCurrentProcessId());
    for (;;) {
        int n = 0;
        for (;;) {
            char c; DWORD got = 0;
            if (!ReadFile(in, &c, 1, &got, NULL) || got == 0) ExitProcess(0);
            if (c == '\n') break;
            if (c != '\r' && n < (int)sizeof(line) - 1) line[n++] = c;
        }
        line[n] = 0;
        {
            const char *p = line;
            uint32_t r = 0;
            if (starts(p, "work")) {
                uint32_t lo, hi, it, th;
                p += 4; lo = parse_u32(&p); hi = parse_u32(&p);
                it = parse_u32(&p); th = parse_u32(&p);
                r = run_jobs(lo, hi, it, th, lo * 7u + hi);
            } else if (starts(p, "churn")) {
                uint32_t lo, hi, rounds, k;
                p += 5; lo = parse_u32(&p); hi = parse_u32(&p); rounds = parse_u32(&p);
                for (k = 0; k < rounds; ++k)
                    r = r * 33u + run_jobs(lo, hi, 2u, 4u, k);
            } else if (starts(p, "xrelmt")) {
                uint32_t lo, hi, it, th;
                p += 6; lo = parse_u32(&p); hi = parse_u32(&p);
                it = parse_u32(&p); th = parse_u32(&p);
                g_job_mode = 1u;
                r = run_jobs(lo, hi, it, th, lo + hi);
                g_job_mode = 0u;
            } else if (starts(p, "xrel")) {
                uint32_t lo, hi;
                p += 4; lo = parse_u32(&p); hi = parse_u32(&p);
                r = xrel_range(lo, hi, 0u);
#ifdef FIXTURE_CRT
            } else if (starts(p, "cfgcall")) {
                uint32_t idx, off;
                GuardCheck_t check = (GuardCheck_t)__guard_check_icall_fptr;
                p += 7; idx = parse_u32(&p); off = parse_u32(&p);
                if (idx < NF) {
                    check((void *)((const char *)(void *)g_fn[idx] + off));
                    r = 1u;
                } else {
                    r = 0xFFFFFFFEu;
                }
#endif
            } else if (starts(p, "cet")) {
                typedef BOOL (WINAPI *GetPol_t)(HANDLE, DWORD, PVOID, SIZE_T);
                GetPol_t get = (GetPol_t)(void *)GetProcAddress(
                    GetModuleHandleW(L"kernel32.dll"), "GetProcessMitigationPolicy");
                DWORD pol = 0;
                r = (get && get(GetCurrentProcess(), 15u /* ProcessUserShadowStackPolicy */,
                                &pol, sizeof(pol))) ? pol : 0xEEEEEEEEu;
            } else if (starts(p, "vehgp")) {
                HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
                AddVeh_t add = (AddVeh_t)(void *)GetProcAddress(
                    k32, "AddVectoredExceptionHandler");
                r = (add && add(1, fixture_veh)) ? 1u : 0u;
            } else if (starts(p, "idle")) {
                SECURITY_ATTRIBUTES sa;
                HANDLE h;
                DWORD mode;
                p += 4;
                mode = parse_u32(&p);
                sa.nLength = sizeof(sa);
                sa.lpSecurityDescriptor = mode == 2u ? (PVOID)&g_locked_sd : (PVOID)&g_deny_sd;
                sa.bInheritHandle = FALSE;
                h = CreateThread(mode ? &sa : NULL, 0, idle_main, NULL, 0, NULL);
                if (h) {
                    Sleep(100);
                    CloseHandle(h);
                    r = 1u;
                }
            } else if (starts(p, "sleep")) {
                p += 5; Sleep(parse_u32(&p));
            } else if (starts(p, "quit")) {
                ExitProcess(0);
            } else {
                r = 0xFFFFFFFFu;
            }
            out_line("DONE", r);
        }
    }
}
''' % {
        "nf": NF,
        "xrel": XREL_ENTRIES,
        "funcs": funcs,
        "table": table,
        "xrel_init": ",\n".join(
            f"    {{ {i & 0xFF}u, f{(i * 7) % NF:03d} }}" for i in range(XREL_ENTRIES)),
    }


_CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(lethe_memguard_fixture C)
add_executable(memguard_fixture fixture.c)
target_compile_options(memguard_fixture PRIVATE /W3 /O2 {cflags})
target_link_options(memguard_fixture PRIVATE
    /INCREMENTAL:NO {base_flags} /NXCOMPAT {cet} {entry} /SUBSYSTEM:CONSOLE
    /OPT:NOICF /OPT:NOREF)
target_link_libraries(memguard_fixture PRIVATE kernel32.lib)
{runtime}
"""


def run_checked(command: List[str], *, cwd: Path, timeout: int = 300) -> str:
    completed = subprocess.run(command, cwd=str(cwd), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True,
                               timeout=timeout, check=False)
    if completed.returncode != 0:
        raise AssertionError(completed.stdout)
    return completed.stdout


def build_fixture(work: Path, *, dynamic_base: bool = False, cfg: bool = False,
                  cet: bool = False) -> Path:
    """Freestanding fixture by default. ``cfg`` links the static CRT (whose load
    config carries the CFG metadata) with /guard:cf; ``cet`` adds /CETCOMPAT."""
    dynamic_base = dynamic_base or cfg
    tag = ("aslr" if dynamic_base else "fixed") + ("_cfg" if cfg else "") + ("_cet" if cet else "")
    source = work / f"fx_{tag}"
    build = work / f"fxb_{tag}"
    source.mkdir(parents=True, exist_ok=True)
    (source / "fixture.c").write_text(fixture_source(), encoding="ascii")
    base_flags = ("/DYNAMICBASE /HIGHENTROPYVA" if dynamic_base
                  else "/FIXED /DYNAMICBASE:NO /HIGHENTROPYVA:NO")
    if cfg:
        cflags = "/guard:cf /DFIXTURE_CRT"
        entry = "/guard:cf"
        runtime = 'set_property(TARGET memguard_fixture PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")'
    else:
        cflags = "/GS- /guard:cf-"
        entry = "/NODEFAULTLIB /ENTRY:fixture_entry"
        runtime = ""
    (source / "CMakeLists.txt").write_text(
        _CMAKE.format(base_flags=base_flags, cflags=cflags, entry=entry,
                      cet="/CETCOMPAT" if cet else "/CETCOMPAT:NO",
                      runtime=runtime),
        encoding="ascii")
    run_checked(["cmake", "-S", str(source), "-B", str(build),
                 "-G", "Visual Studio 17 2022", "-A", "x64"], cwd=work)
    run_checked(["cmake", "--build", str(build), "--config", "Release"], cwd=work)
    exe = build / "Release" / "memguard_fixture.exe"
    assert exe.is_file()
    return exe


def build_stub(work: Path, *, name: str = "stub_build",
               definitions: Optional[List[str]] = None) -> Path:
    build = work / name
    configure = ["cmake", "-S", str(ROOT / "stub"), "-B", str(build),
                 "-G", "Visual Studio 17 2022", "-A", "x64",
                 f"-DDVM_SHUFFLE_SEED={SHUFFLE_SEED}", "-DDVM_ROLLING=OFF",
                 "-DDVM_ROLL_POISON=OFF", "-DBUILD_TESTING=OFF"]
    if definitions:
        configure.append("-DCMAKE_C_FLAGS=" + " ".join(f"/D{d}" for d in definitions))
    run_checked(configure, cwd=work)
    run_checked(["cmake", "--build", str(build), "--config", "Release"], cwd=work)
    stub = build / "Release" / "lethe_stub_x64.dll"
    assert stub.is_file()
    return stub


def toolchain_available() -> bool:
    try:
        from tools import handler_shape_audit
    except Exception:
        return False
    return bool(shutil.which("cmake")) and handler_shape_audit.find_msvc() is not None


def live_session_running() -> bool:
    """A live timing-sensitive session on this machine forbids native runs."""
    try:
        out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True,
                             text=True, timeout=30).stdout.lower()
    except Exception:
        return False
    return any(f'"{p}' in out for p in ("orion", "venice", "chiaki", "pulse"))


# PROCESS_CREATION_MITIGATION_POLICY2_CET_USER_SHADOW_STACKS_ALWAYS_ON
CET_SHADOW_STACKS_ALWAYS_ON = 1 << 28


class _MitigatedProcess:
    """Minimal Popen look-alike for CreateProcessW with a creation-time
    mitigation policy (subprocess cannot pass PROC_THREAD_ATTRIBUTE lists)."""

    def __init__(self, exe: Path, env: Optional[dict], policy2: int) -> None:
        import ctypes
        import ctypes.wintypes as wt
        import msvcrt
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class SA(ctypes.Structure):
            _fields_ = [("nLength", wt.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wt.BOOL)]

        class SI(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
                        ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
                        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                        ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
                        ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
                        ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                        ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE),
                        ("hStdOutput", wt.HANDLE), ("hStdError", wt.HANDLE)]

        class SIX(ctypes.Structure):
            _fields_ = [("StartupInfo", SI), ("lpAttributeList", ctypes.c_void_p)]

        class PI(ctypes.Structure):
            _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
                        ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]

        k32.CreatePipe.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.POINTER(wt.HANDLE),
                                   ctypes.POINTER(SA), wt.DWORD]
        k32.SetHandleInformation.argtypes = [wt.HANDLE, wt.DWORD, wt.DWORD]
        k32.InitializeProcThreadAttributeList.argtypes = [
            ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
        k32.UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_void_p]
        k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                       wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
                                       ctypes.POINTER(SIX), ctypes.POINTER(PI)]
        sa = SA(ctypes.sizeof(SA), None, True)
        pipes = []
        for _ in range(3):
            r, w = wt.HANDLE(), wt.HANDLE()
            assert k32.CreatePipe(ctypes.byref(r), ctypes.byref(w), ctypes.byref(sa), 0)
            pipes.append((r, w))
        (in_r, in_w), (out_r, out_w), (err_r, err_w) = pipes
        for h in (in_w, out_r, err_r):           # parent ends stay private
            k32.SetHandleInformation(h, 1, 0)
        size = ctypes.c_size_t(0)
        k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attrs = ctypes.create_string_buffer(size.value)
        assert k32.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size))
        policy = (ctypes.c_uint64 * 2)(0, policy2)
        assert k32.UpdateProcThreadAttribute(attrs, 0, 0x20007, policy,
                                             ctypes.sizeof(policy), None, None)
        six = SIX()
        six.StartupInfo.cb = ctypes.sizeof(SIX)
        six.StartupInfo.dwFlags = 0x100          # STARTF_USESTDHANDLES
        six.StartupInfo.hStdInput = in_r
        six.StartupInfo.hStdOutput = out_w
        six.StartupInfo.hStdError = err_w
        six.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
        block = None
        if env is not None:
            block = ctypes.create_unicode_buffer(
                "".join(f"{k}={v}\0" for k, v in env.items()) + "\0")
        pi = PI()
        cmd = ctypes.create_unicode_buffer(f'"{exe}"')
        ok = k32.CreateProcessW(None, cmd, None, None, True,
                                0x00080000 | 0x00000400,   # EXTENDED_STARTUPINFO | UNICODE_ENV
                                block, str(exe.parent), ctypes.byref(six), ctypes.byref(pi))
        err = ctypes.get_last_error()
        for h in (in_r, out_w, err_w):
            k32.CloseHandle(h)
        if not ok:
            raise OSError(err, "CreateProcessW failed")
        k32.CloseHandle(pi.hThread)
        self._k32, self._h, self.pid = k32, pi.hProcess, pi.dwProcessId
        self.stdin = os.fdopen(msvcrt.open_osfhandle(in_w.value, 0), "wb", buffering=0)
        self.stdout = os.fdopen(msvcrt.open_osfhandle(out_r.value, 0), "rb")
        self.stderr = os.fdopen(msvcrt.open_osfhandle(err_r.value, 0), "rb")

    def poll(self) -> Optional[int]:
        import ctypes
        code = ctypes.c_ulong(0)
        self._k32.GetExitCodeProcess(self._h, ctypes.byref(code))
        return None if code.value == 259 else int(code.value)

    def wait(self, timeout: float) -> int:
        deadline = time.monotonic() + timeout
        while self.poll() is None:
            if time.monotonic() > deadline:
                raise subprocess.TimeoutExpired("fixture", timeout)
            time.sleep(0.05)
        return int(self.poll())

    def kill(self) -> None:
        if self.poll() is None:
            self._k32.TerminateProcess(self._h, 1)


class FixtureProcess:
    """Drive one fixture process over its stdin/stdout line protocol."""

    def __init__(self, exe: Path, env: Optional[dict] = None,
                 mitigation_policy2: int = 0) -> None:
        if mitigation_policy2:
            self.proc = _MitigatedProcess(exe, env if env is not None else dict(os.environ),
                                          mitigation_policy2)
        else:
            self.proc = subprocess.Popen([str(exe)], cwd=str(exe.parent),
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, env=env)
        first = self._readline(timeout=30)
        if not first.startswith("READY"):
            raise AssertionError(f"fixture did not start: {first!r} rc={self.proc.poll()}")
        self.pid = self.proc.pid

    def _readline(self, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        assert self.proc.stdout is not None
        # stdout is a pipe; readline blocks, so poll the process in between.
        import threading
        result: List[bytes] = []
        t = threading.Thread(target=lambda: result.append(self.proc.stdout.readline()),
                             daemon=True)
        t.start()
        t.join(max(0.0, deadline - time.monotonic()))
        if not result:
            raise AssertionError(f"fixture timed out (rc={self.proc.poll()})")
        return result[0].decode("ascii", "replace").strip()

    def command(self, line: str, timeout: float = 120) -> str:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("ascii"))
        self.proc.stdin.flush()
        answer = self._readline(timeout)
        if not answer.startswith("DONE "):
            raise AssertionError(
                f"{line!r} -> {answer!r} (rc={self.proc.poll()}, "
                f"stderr={self.proc.stderr.read() if self.proc.poll() is not None else b''!r})")
        return answer[5:]

    def quit(self) -> int:
        try:
            assert self.proc.stdin is not None
            self.proc.stdin.write(b"quit\n")
            self.proc.stdin.flush()
        except OSError:
            pass
        try:
            return self.proc.wait(30)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)


def pack(source: Path, stub: Path, output: Path, **options) -> None:
    from packer import orchestrator
    result = orchestrator.pack_file(
        str(source),
        orchestrator.PackOptions(output_path=str(output), is_dll=False,
                                 stub_path=str(stub), **options))
    assert result.ok, result.error


def env_with(**values: str) -> dict:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("LETHE_MEMGUARD"):
            env.pop(k)
    env.update(values)
    return env
