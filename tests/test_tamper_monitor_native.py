"""Native proofs for the tamper monitor and anti-debug exit (red-team RR-19,
RR-20, RR-40, RR-42, RR-52).

Each test packs a small host whose loop keeps entering one virtualized leaf,
then attacks the running process from outside the way the red team did:

* RR-19: suspend or terminate the monitor thread, or signal its stop event;
  patch stub .text so the old CRC32 is unchanged (a forged patch).
* RR-40 (narrowed): the stub's import address table is NOT covered, because
  overlays rewrite it legitimately. A first-party overlay DLL, injected after
  the program starts, IAT-hooks one of the stub's imports and inline-hooks
  another export the stub imports; the program must run to the end. With the
  overlay's hooks in place, a patch of the stub's own .text, or of its .rdata
  outside the IAT, must still be detected.
* RR-20: single-step the program under a debugger that hides from the
  monitor's checks, so the debug-event stream starves the monitor.
* RR-42: start under a debugger and detach at the loader breakpoint.
* RR-52: run under a debugger and read the exit code and debug output.

Before the fix every attacked program ran to the end (exit 42); after it each
one fails closed with LETHE_EXIT_DETECTED (13). The overlay cases are the
reverse check: legitimate hooking must not fail closed.

Opt-in: needs LETHE_NATIVE_STUB_PATH (a fresh stub build with its manifest),
CMake and the Visual Studio x64 toolchain.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path

import pytest

from packer import assemble, orchestrator, pe_analyze
from lifter import direct_control_flow, virtualization_plan

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")

EXIT_DETECTED = 13
EXIT_OK = 42
_RUN_MS_ENV = "LETHE_TG_FIXTURE_MS"


# ---------------------------------------------------------------------------
# fixture build and pack

def _stub_path() -> Path:
    raw = os.environ.get("LETHE_NATIVE_STUB_PATH")
    if not raw:
        pytest.skip("LETHE_NATIVE_STUB_PATH is required for the tamper-monitor proofs")
    stub = Path(raw).resolve()
    if not stub.is_file() or not Path(str(stub) + ".manifest.json").is_file():
        pytest.skip(f"LETHE_NATIVE_STUB_PATH needs a stub with its manifest: {stub}")
    return stub


def _checked(command: list[str], cwd: Path) -> None:
    done = subprocess.run(command, cwd=str(cwd), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stdout


_FIXTURE_C = r"""
#include <windows.h>

__declspec(dllexport) __declspec(noinline)
int __cdecl vm_leaf(int x)
{
    return x * 3 + 5;
}

__declspec(noreturn) void fixture_entry(void)
{
    wchar_t buf[16];
    DWORD n = GetEnvironmentVariableW(L"LETHE_TG_FIXTURE_MS", buf, 16u);
    ULONGLONG run_ms = 0, start;
    int busy = GetEnvironmentVariableW(L"LETHE_TG_FIXTURE_BUSY", NULL, 0u) != 0u;
    DWORD i;
    int x = 0;
    for (i = 0; i < n && buf[i] >= L'0' && buf[i] <= L'9'; ++i)
        run_ms = run_ms * 10u + (ULONGLONG)(buf[i] - L'0');
    if (run_ms == 0)
        run_ms = 2000;
    start = GetTickCount64();
    /* A loop-varying argument, so every iteration enters the VM (a call
       with a constant argument would be hoisted out of the loop). */
    while (GetTickCount64() - start < run_ms) {
        if (vm_leaf(x) != x * 3 + 5)
            ExitProcess(3);
        x = (x + 1) & 0xFFFF;
        if (!busy)
            Sleep(2);
    }
    ExitProcess(42);
}
"""

_FIXTURE_CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(lethe_tg_fixture C)
add_executable(tg_fixture fixture.c)
target_compile_options(tg_fixture PRIVATE /W4 /WX /O2 /GS- /guard:cf-)
target_link_options(tg_fixture PRIVATE
    /INCREMENTAL:NO /FIXED /DYNAMICBASE:NO /NXCOMPAT /HIGHENTROPYVA:NO /CETCOMPAT:NO
    /NODEFAULTLIB /ENTRY:fixture_entry /SUBSYSTEM:CONSOLE)
target_link_libraries(tg_fixture PRIVATE kernel32.lib)
"""


def _build_host(work: Path) -> Path:
    source, build = work / "src", work / "build"
    source.mkdir()
    (source / "fixture.c").write_text(_FIXTURE_C.lstrip(), encoding="ascii")
    (source / "CMakeLists.txt").write_text(_FIXTURE_CMAKE.lstrip(), encoding="ascii")
    _checked(["cmake", "-S", str(source), "-B", str(build),
              "-G", "Visual Studio 17 2022", "-A", "x64"], work)
    _checked(["cmake", "--build", str(build), "--config", "Release"], work)
    exe = build / "Release" / "tg_fixture.exe"
    assert exe.is_file()
    return exe


def _pack(host: Path, out: Path, stub: Path, **flags) -> Path:
    image = assemble._StubImage(host.read_bytes())
    leaf_rva = image.find_export_rva("vm_leaf")
    assert leaf_rva is not None
    window = image.read_at_rva(leaf_rva, 16)
    leaf_size = window.find(b"\xc3") + 1   # one straight-line block: lea; ret
    assert leaf_size >= 5, window.hex()
    parsed = pe_analyze.analyze_pe(str(host))
    spec = virtualization_plan.FunctionSpec("vm_leaf", leaf_rva, leaf_size)
    discovery = direct_control_flow.analyze_direct_control_flow(
        parsed, (spec,), production=False)
    gaps = tuple(orchestrator.VirtualizationGapAcknowledgement(
        g.rva, g.size, "native tamper-monitor fixture gap") for g in discovery.coverage_gaps)
    os.environ["LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"] = "1"
    try:
        result = orchestrator.pack_file(str(host), orchestrator.PackOptions(
            output_path=str(out), is_dll=False, stub_path=str(stub),
            virtualization_specs=(orchestrator.VirtualizationSpec(
                "vm_leaf", leaf_rva, leaf_size),),
            virtualization_gap_acknowledgements=gaps,
            acknowledge_unproven_indirect_targets=True, **flags), lambda _m: None)
    finally:
        os.environ.pop("LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION", None)
    assert result.ok, result.error
    return out


@pytest.fixture(scope="module")
def packs(tmp_path_factory) -> dict[str, Path]:
    stub = _stub_path()
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake"):
        pytest.skip("CMake and the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("tg_native")
    host = _build_host(work)
    return {
        "tm": _pack(host, work / "tm.exe", stub, tamper_monitor=True),
        "ad": _pack(host, work / "ad.exe", stub, anti_debug=True),
    }


# ---------------------------------------------------------------------------
# process helpers (ctypes)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
for _name, _args, _res in [
    ("ReadProcessMemory", [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                           ctypes.POINTER(ctypes.c_size_t)], wt.BOOL),
    ("WriteProcessMemory", [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                            ctypes.POINTER(ctypes.c_size_t)], wt.BOOL),
    ("VirtualProtectEx", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD,
                          ctypes.POINTER(wt.DWORD)], wt.BOOL),
    ("VirtualQueryEx", [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t],
     ctypes.c_size_t),
    ("FlushInstructionCache", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t], wt.BOOL),
    ("DuplicateHandle", [wt.HANDLE, wt.HANDLE, wt.HANDLE, ctypes.POINTER(wt.HANDLE),
                         wt.DWORD, wt.BOOL, wt.DWORD], wt.BOOL),
    ("GetCurrentProcess", [], wt.HANDLE),
    ("SuspendThread", [wt.HANDLE], wt.DWORD),
    ("ResumeThread", [wt.HANDLE], wt.DWORD),
    ("TerminateThread", [wt.HANDLE, wt.DWORD], wt.BOOL),
    ("TerminateProcess", [wt.HANDLE, wt.UINT], wt.BOOL),
    ("SetEvent", [wt.HANDLE], wt.BOOL),
    ("CloseHandle", [wt.HANDLE], wt.BOOL),
    ("GetModuleHandleW", [wt.LPCWSTR], ctypes.c_void_p),
    ("GetProcAddress", [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_void_p),
    ("CreateProcessW", [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL,
                        wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p,
                        ctypes.c_void_p], wt.BOOL),
    ("WaitForDebugEvent", [ctypes.c_void_p, wt.DWORD], wt.BOOL),
    ("ContinueDebugEvent", [wt.DWORD, wt.DWORD, wt.DWORD], wt.BOOL),
    ("DebugActiveProcessStop", [wt.DWORD], wt.BOOL),
    ("GetThreadContext", [wt.HANDLE, ctypes.c_void_p], wt.BOOL),
    ("SetThreadContext", [wt.HANDLE, ctypes.c_void_p], wt.BOOL),
    ("WaitForSingleObject", [wt.HANDLE, wt.DWORD], wt.DWORD),
    ("GetExitCodeProcess", [wt.HANDLE, ctypes.POINTER(wt.DWORD)], wt.BOOL),
    ("VirtualAllocEx", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD],
     ctypes.c_void_p),
    ("VirtualFreeEx", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD], wt.BOOL),
    ("CreateRemoteThread", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                            ctypes.c_void_p, wt.DWORD, ctypes.c_void_p], wt.HANDLE),
    ("GetExitCodeThread", [wt.HANDLE, ctypes.POINTER(wt.DWORD)], wt.BOOL),
    ("OpenEventW", [wt.DWORD, wt.BOOL, wt.LPCWSTR], wt.HANDLE),
]:
    getattr(k32, _name).argtypes = _args
    getattr(k32, _name).restype = _res
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                            wt.ULONG, ctypes.c_void_p]


def _env(run_ms: int, busy: bool = False) -> dict[str, str]:
    env = dict(os.environ, **{_RUN_MS_ENV: str(run_ms)})
    env.pop("LETHE_TG_FIXTURE_BUSY", None)
    for key in _OVERLAY_ENV:
        env.pop(key, None)
    if busy:
        env["LETHE_TG_FIXTURE_BUSY"] = "1"
    return env


class _Proc:
    """A packed program started normally, with memory access."""

    def __init__(self, exe: Path, run_ms: int, extra_env: dict[str, str] | None = None):
        env = _env(run_ms)
        env.update(extra_env or {})
        self.p = subprocess.Popen([str(exe)], env=env, cwd=str(exe.parent),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.h = wt.HANDLE(int(self.p._handle))
        pbi = (ctypes.c_ulonglong * 6)()
        ntdll.NtQueryInformationProcess(self.h, 0, pbi, 48, None)
        self.peb = pbi[1]

    def rpm(self, addr: int, n: int) -> bytes | None:
        buf, got = ctypes.create_string_buffer(n), ctypes.c_size_t()
        ok = k32.ReadProcessMemory(self.h, addr, buf, n, ctypes.byref(got))
        return buf.raw[:got.value] if ok else None

    def write(self, addr: int, data: bytes) -> None:
        old, got = wt.DWORD(), ctypes.c_size_t()
        assert k32.VirtualProtectEx(self.h, addr, len(data), 0x40, ctypes.byref(old))
        assert k32.WriteProcessMemory(self.h, addr, data, len(data), ctypes.byref(got))
        k32.VirtualProtectEx(self.h, addr, len(data), old.value, ctypes.byref(old))
        k32.FlushInstructionCache(self.h, addr, len(data))

    def base(self) -> int:
        return struct.unpack("<Q", self.rpm(self.peb + 0x10, 8))[0]

    def wait(self, seconds: float) -> int | None:
        try:
            return self.p.wait(seconds)
        except subprocess.TimeoutExpired:
            return None

    def kill(self) -> None:
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait(10)


def _sections(exe: Path) -> list[tuple[int, int, int, int]]:
    """(rva, vsize, raw_ptr, characteristics) of every section."""
    data = exe.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    out = []
    for i in range(count):
        off = pe + 24 + opt + 40 * i
        vsize, rva, _raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        out.append((rva, vsize, raw_ptr, struct.unpack_from("<I", data, off + 36)[0]))
    return out


def _stub_text(exe: Path) -> tuple[int, int, bytes]:
    """The grafted stub .text: the largest executable section."""
    rva, vsize, raw_ptr, _ = max((s for s in _sections(exe) if s[3] & 0x20000000),
                                 key=lambda s: s[1])
    return rva, vsize, exe.read_bytes()[raw_ptr:raw_ptr + vsize]


def _monitor_ctx(proc: _Proc, exe: Path) -> int:
    """Find the TamperCtx the red team found: a small private RW region that
    starts with {image_base, stub .text VA, stub .text size}."""
    srva, ssize, _ = _stub_text(exe)
    base = proc.base()
    sig = struct.pack("<QQI", base, base + srva, ssize)

    class MBI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                    ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                    ("RegionSize", ctypes.c_ulonglong), ("State", wt.DWORD),
                    ("Protect", wt.DWORD), ("Type", wt.DWORD)]
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        addr, mbi = 0, MBI()
        while addr < 0x7FFFFFFF0000 and k32.VirtualQueryEx(
                proc.h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            if (mbi.State == 0x1000 and mbi.Type == 0x20000 and mbi.Protect == 0x04
                    and mbi.RegionSize <= 0x10000):
                head = proc.rpm(mbi.BaseAddress, len(sig))
                if head == sig:
                    return mbi.BaseAddress
            addr = mbi.BaseAddress + mbi.RegionSize
        time.sleep(0.05)
    raise AssertionError("tamper monitor context not found")


def _remote_handle(proc: _Proc, ctx: int, offset: int) -> wt.HANDLE:
    value = struct.unpack("<Q", proc.rpm(ctx + offset, 8))[0]
    dup = wt.HANDLE()
    assert k32.DuplicateHandle(proc.h, value, k32.GetCurrentProcess(), ctypes.byref(dup),
                               0, False, 2)  # DUPLICATE_SAME_ACCESS
    return dup


# TamperCtx layout (tamperguard.c): image_base, self_base, self_size, mac_regions,
# seed, worker (+0x20), stop_evt (+0x28).
_CTX_WORKER, _CTX_STOP_EVT = 0x20, 0x28


def _attack(exe: Path, action, run_ms: int = 25000, wait_s: float = 18.0,
            extra_env: dict[str, str] | None = None) -> int | None:
    proc = _Proc(exe, run_ms, extra_env)
    try:
        time.sleep(1.5)
        assert proc.p.poll() is None, "the program exited before the attack"
        action(proc)
        return proc.wait(wait_s)
    finally:
        proc.kill()


def test_monitor_pack_runs_normally(packs) -> None:
    for key in ("tm", "ad"):
        done = subprocess.run([str(packs[key])], env=_env(3000), cwd=str(packs[key].parent),
                              capture_output=True, timeout=60, check=False)
        assert done.returncode == EXIT_OK, (key, done.returncode)


def test_suspended_monitor_fails_closed(packs) -> None:
    """RR-19: the VM entry gate sees a stale heartbeat."""
    def suspend(proc):
        worker = _remote_handle(proc, _monitor_ctx(proc, packs["tm"]), _CTX_WORKER)
        assert k32.SuspendThread(worker) != 0xFFFFFFFF
    # On a loaded machine (system idle < 20%) the gate's specified reaction is
    # TG_STALE_MS + TG_REVIVE_MS * TG_REVIVE_LOADED_MULT = 2.5 + 4 * 4 = 18.5 s
    # after the last beat (tamperguard.c); measured 17.3-18.6 s under load.
    # Wait well past it, and keep the program's own run longer than the wait
    # so a missed detection still shows up as 42 or None, never as a pass.
    assert _attack(packs["tm"], suspend, run_ms=40000, wait_s=30.0) == EXIT_DETECTED


def test_terminated_monitor_fails_closed(packs) -> None:
    """RR-19: the VM entry gate sees the worker thread has exited."""
    def terminate(proc):
        worker = _remote_handle(proc, _monitor_ctx(proc, packs["tm"]), _CTX_WORKER)
        assert k32.TerminateThread(worker, 0)
    assert _attack(packs["tm"], terminate) == EXIT_DETECTED


def test_stop_event_signalled_from_outside_fails_closed(packs) -> None:
    """RR-19: only tamperguard_shutdown() may stop the worker."""
    def signal(proc):
        assert k32.SetEvent(_remote_handle(proc, _monitor_ctx(proc, packs["tm"]),
                                           _CTX_STOP_EVT))
    assert _attack(packs["tm"], signal) == EXIT_DETECTED


def _crc_preserving_patch(text: bytes) -> list[tuple[int, bytes]]:
    """Flip one never-executed 0xCC padding byte of stub .text and pick four
    more padding bytes so the CRC32 of the section is unchanged (the forge the
    unkeyed check allowed). Returns (offset, bytes) writes."""
    pads = [i for i in range(0x4000, len(text) - 8) if text[i:i + 8] == b"\xcc" * 8]
    assert len(pads) >= 2
    flip_at = pads[0] + 4
    comp_at = next(p for p in pads if p > flip_at + 32) + 2
    buf = bytearray(text)
    buf[flip_at] ^= 0x01
    target = zlib.crc32(text)

    def crc_with(word: int) -> int:
        buf[comp_at:comp_at + 4] = word.to_bytes(4, "little")
        return zlib.crc32(buf)

    base = crc_with(0)
    basis: dict[int, tuple[int, int]] = {}
    for k in range(32):
        v, m = crc_with(1 << k) ^ base, 1 << k
        for bit in range(31, -1, -1):
            if not (v >> bit) & 1:
                continue
            if bit in basis:
                v, m = v ^ basis[bit][0], m ^ basis[bit][1]
            else:
                basis[bit] = (v, m)
                break
    want, word = target ^ base, 0
    for bit in range(31, -1, -1):
        if (want >> bit) & 1:
            want, word = want ^ basis[bit][0], word ^ basis[bit][1]
    assert want == 0 and crc_with(word) == target
    return [(flip_at, bytes([buf[flip_at]])), (comp_at, word.to_bytes(4, "little"))]


def test_crc_preserving_text_patch_is_detected(packs) -> None:
    """RR-19: the keyed check catches a patch that keeps the CRC32."""
    srva, _size, text = _stub_text(packs["tm"])
    writes = _crc_preserving_patch(text)

    def forge(proc):
        base = proc.base()
        for off, data in writes:
            proc.write(base + srva + off, data)
    assert _attack(packs["tm"], forge, wait_s=10.0) == EXIT_DETECTED


def _stub_imports(exe: Path) -> dict[tuple[str, str], tuple[int, int]]:
    """{(dll lower-case, function name): (IAT slot RVA, hint/name entry RVA)}
    for the packed file's by-name imports, read from the file's own headers
    (the loader clears the import directory in memory, not on disk)."""
    data = exe.read_bytes()
    secs = _sections(exe)

    def off(rva: int) -> int:
        for srva, vsize, raw_ptr, _ in secs:
            if srva <= rva < srva + vsize:
                return raw_ptr + rva - srva
        raise AssertionError(f"RVA 0x{rva:x} is not in a section")

    def cstr(rva: int) -> str:
        o = off(rva)
        return data[o:data.index(b"\0", o)].decode("ascii")

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    imp_rva = struct.unpack_from("<I", data, pe + 24 + 112 + 8)[0]
    out: dict[tuple[str, str], tuple[int, int]] = {}
    pos = off(imp_rva)
    while True:
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
        if name_rva == 0 and ft == 0:
            return out
        dll = cstr(name_rva).lower()
        k = 0
        while True:
            thunk = struct.unpack_from("<Q", data, off(oft or ft) + 8 * k)[0]
            if thunk == 0:
                break
            if not thunk >> 63:
                out[(dll, cstr(thunk + 2))] = (ft + 8 * k, thunk)
            k += 1
        pos += 20


def _section_of(exe: Path, rva: int) -> tuple[int, int]:
    return next((s[0], s[1]) for s in _sections(exe) if s[0] <= rva < s[0] + s[1])


# ---------------------------------------------------------------------------
# RR-40, narrowed: a first-party "overlay" DLL that hooks the way overlays and
# security tools do, injected after the program starts.

_OVERLAY_ENV = ("LETHE_TG_OVERLAY_IAT_RVA", "LETHE_TG_OVERLAY_INLINE")

# The IAT hook targets the stub's WaitForSingleObject slot (the monitor's worker
# waits on it ten times a second); the inline hook patches the first instruction
# of kernel32!QueryUnbiasedInterruptTime (the monitor's clock) with a 5-byte jmp
# to a relay page next to kernel32, the layout hook libraries such as MinHook
# use. Both hooks forward to the real function and signal a named event the
# first time they run, so the test knows the stub really called through them.
_OVERLAY_C = r"""
#include <windows.h>

typedef DWORD (WINAPI *WaitFn)(HANDLE, DWORD);
typedef BOOL (WINAPI *ClockFn)(PULONGLONG);

static WaitFn volatile g_wait_real;
static ClockFn volatile g_clock_real;
static HANDLE g_iat_hit;
static HANDLE g_inline_hit;

static DWORD WINAPI overlay_wait(HANDLE h, DWORD ms)
{
    SetEvent(g_iat_hit);
    return g_wait_real(h, ms);
}

static BOOL WINAPI overlay_clock(PULONGLONG t)
{
    SetEvent(g_inline_hit);
    return g_clock_real(t);
}

static HANDLE hit_event(const wchar_t *suffix)
{
    static const wchar_t prefix[] = L"Local\\LetheTgOverlay-";
    wchar_t name[96];
    DWORD pid = GetCurrentProcessId(), div = 1000000000u;
    int i = 0, started = 0;
    for (; prefix[i]; ++i) name[i] = prefix[i];
    for (; div; div /= 10u) {
        DWORD digit = (pid / div) % 10u;
        if (digit || started || div == 1u) {
            name[i++] = (wchar_t)(L'0' + digit);
            started = 1;
        }
    }
    while (*suffix) name[i++] = *suffix++;
    name[i] = 0;
    return CreateEventW(NULL, TRUE, FALSE, name);
}

static int env_present(const wchar_t *var, wchar_t *buf, DWORD cap)
{
    DWORD n = GetEnvironmentVariableW(var, buf, cap);
    return n > 0 && n < cap;
}

/* IAT hook: point the stub's WaitForSingleObject slot at overlay_wait. */
static int install_iat(void)
{
    wchar_t buf[32];
    ULONG_PTR rva = 0;
    DWORD prot, i;
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    void *volatile *slot;
    FARPROC want = GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                  "WaitForSingleObject");

    if (!env_present(L"LETHE_TG_OVERLAY_IAT_RVA", buf, 32))
        return 1;
    for (i = 0; buf[i]; ++i) {
        wchar_t c = buf[i];
        rva = rva * 16u + (ULONG_PTR)(c <= L'9' ? c - L'0' : (c | 0x20) - L'a' + 10);
    }
    slot = (void *volatile *)(base + rva);
    if (!want || *slot != (void *)want)
        return 0;
    g_wait_real = (WaitFn)want;
    g_iat_hit = hit_event(L"-iat");
    if (!g_iat_hit || !VirtualProtect((void *)slot, 8, PAGE_READWRITE, &prot))
        return 0;
    InterlockedExchangePointer((PVOID volatile *)slot, (PVOID)overlay_wait);
    VirtualProtect((void *)slot, 8, prot, &prot);
    return 1;
}

static BYTE *alloc_near(BYTE *target)
{
    ULONG_PTR origin = (ULONG_PTR)target & ~(ULONG_PTR)0xFFFF;
    ULONG_PTR step;
    for (step = 0x10000; step < 0x70000000; step += 0x10000) {
        BYTE *p = (BYTE *)VirtualAlloc((void *)(origin - step), 4096,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) return p;
        p = (BYTE *)VirtualAlloc((void *)(origin + step), 4096,
                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) return p;
    }
    return NULL;
}

/* Inline hook: kernel32!QueryUnbiasedInterruptTime starts with an indirect
 * jmp to kernelbase (jmp [rip+disp32], with or without REX.W). Replace its
 * first five bytes with jmp rel32 to a relay that jumps to overlay_clock;
 * overlay_clock calls the jmp's original target. */
static int install_inline(void)
{
    wchar_t buf[4];
    BYTE *t, *relay;
    LONG64 rel;
    ULONG64 old8, new8;
    DWORD prot;
    int len;

    if (!env_present(L"LETHE_TG_OVERLAY_INLINE", buf, 4))
        return 1;
    t = (BYTE *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                               "QueryUnbiasedInterruptTime");
    if (!t || ((ULONG_PTR)t & 7u))
        return 0;
    if (t[0] == 0x48 && t[1] == 0xFF && t[2] == 0x25)
        len = 7;
    else if (t[0] == 0xFF && t[1] == 0x25)
        len = 6;
    else
        return 0;
    g_clock_real = *(ClockFn *)(t + len + *(const INT32 *)(t + len - 4));
    g_inline_hit = hit_event(L"-inline");
    relay = alloc_near(t);
    if (!g_inline_hit || !relay)
        return 0;
    relay[0] = 0xFF; relay[1] = 0x25;
    *(UINT32 *)(relay + 2) = 0;
    *(ULONG64 *)(relay + 6) = (ULONG64)(ULONG_PTR)overlay_clock;
    if (!VirtualProtect(relay, 4096, PAGE_EXECUTE_READ, &prot))
        return 0;
    rel = (LONG64)(relay - (t + 5));
    if (rel != (LONG64)(INT32)rel)
        return 0;
    if (!VirtualProtect(t, 8, PAGE_EXECUTE_READWRITE, &prot))
        return 0;
    old8 = *(volatile ULONG64 *)t;
    new8 = (old8 & 0xFFFFFF0000000000ull) | 0xE9ull |
           ((ULONG64)(UINT32)(INT32)rel << 8);
    InterlockedExchange64((volatile LONG64 *)t, (LONG64)new8);
    VirtualProtect(t, 8, prot, &prot);
    FlushInstructionCache(GetCurrentProcess(), t, 8);
    return 1;
}

BOOL WINAPI OverlayDllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    (void)reserved;
    if (reason != DLL_PROCESS_ATTACH)
        return TRUE;
    return install_iat() && install_inline();
}
"""

_OVERLAY_CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(lethe_tg_overlay C)
add_library(tg_overlay SHARED overlay.c)
target_compile_options(tg_overlay PRIVATE /W3 /WX /O1 /GS- /guard:cf-)
target_link_options(tg_overlay PRIVATE
    /INCREMENTAL:NO /NODEFAULTLIB /ENTRY:OverlayDllMain)
target_link_libraries(tg_overlay PRIVATE kernel32.lib)
"""


@pytest.fixture(scope="module")
def overlay_dll(tmp_path_factory, packs) -> Path:
    work = tmp_path_factory.mktemp("tg_overlay")
    source, build = work / "src", work / "build"
    source.mkdir()
    (source / "overlay.c").write_text(_OVERLAY_C.lstrip(), encoding="ascii")
    (source / "CMakeLists.txt").write_text(_OVERLAY_CMAKE.lstrip(), encoding="ascii")
    _checked(["cmake", "-S", str(source), "-B", str(build),
              "-G", "Visual Studio 17 2022", "-A", "x64"], work)
    _checked(["cmake", "--build", str(build), "--config", "Release"], work)
    dll = build / "Release" / "tg_overlay.dll"
    assert dll.is_file()
    return dll


def _overlay_env(exe: Path) -> dict[str, str]:
    """Hand the overlay the stub's WaitForSingleObject slot. A real overlay
    would walk the import directory; the loader clears it from the in-memory
    headers, so the test reads it from the file instead."""
    slot_rva, _name = _stub_imports(exe)[("kernel32.dll", "WaitForSingleObject")]
    return {"LETHE_TG_OVERLAY_IAT_RVA": f"{slot_rva:x}", "LETHE_TG_OVERLAY_INLINE": "1"}


def _inject(proc: _Proc, dll: Path) -> None:
    """LoadLibraryW in the target on a remote thread, the way an overlay
    launcher injects. The overlay's DllMain installs both hooks and fails the
    load if it cannot."""
    path = str(dll).encode("utf-16-le") + b"\0\0"
    remote = k32.VirtualAllocEx(proc.h, None, len(path), 0x3000, 0x04)
    assert remote
    try:
        got = ctypes.c_size_t()
        assert k32.WriteProcessMemory(proc.h, remote, path, len(path), ctypes.byref(got))
        load = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"LoadLibraryW")
        thread = k32.CreateRemoteThread(proc.h, None, 0, load, remote, 0, None)
        assert thread, ctypes.get_last_error()
        try:
            assert k32.WaitForSingleObject(thread, 15000) == 0
            code = wt.DWORD()
            assert k32.GetExitCodeThread(thread, ctypes.byref(code))
            assert code.value != 0, "the overlay DLL refused to load (hook not installed)"
        finally:
            k32.CloseHandle(thread)
    finally:
        k32.VirtualFreeEx(proc.h, remote, 0, 0x8000)


def _hook_ran(proc: _Proc, which: str, timeout_ms: int = 10000) -> bool:
    name = f"Local\\LetheTgOverlay-{proc.p.pid}-{which}"
    event = k32.OpenEventW(0x00100000, False, name)   # SYNCHRONIZE
    if not event:
        return False
    try:
        return k32.WaitForSingleObject(event, timeout_ms) == 0
    finally:
        k32.CloseHandle(event)


def _with_overlay(exe: Path, dll: Path, then=None, run_ms: int = 8000,
                  wait_s: float = 20.0) -> tuple[int | None, dict[str, bool]]:
    """Start ``exe``, inject the overlay 1.5 s in, confirm both hooks ran, then
    optionally attack. Returns (exit code, {hook: ran})."""
    proc = _Proc(exe, run_ms, _overlay_env(exe))
    try:
        time.sleep(1.5)
        assert proc.p.poll() is None, "the program exited before the overlay loaded"
        _inject(proc, dll)
        ran = {which: _hook_ran(proc, which) for which in ("iat", "inline")}
        if then is not None:
            then(proc)
        return proc.wait(wait_s), ran
    finally:
        proc.kill()


def test_overlay_hooks_on_stub_imports_run_normally(packs, overlay_dll) -> None:
    """RR-40, narrowed: an overlay that IAT-hooks one of the stub's imports
    (pointing it at a forwarding function in the overlay's image) and inline-
    hooks another kernel32 export the stub imports is not tampering with the
    stub. The monitor calls through both hooks and the program runs to the
    end. Before the narrowing the IAT hook alone failed closed with 13."""
    code, ran = _with_overlay(packs["tm"], overlay_dll)
    assert ran == {"iat": True, "inline": True}, ran
    assert code == EXIT_OK, code


def test_stub_code_patch_is_detected_with_overlay_hooks_present(packs, overlay_dll) -> None:
    """The narrowing leaves the stub's own code fail-closed: with the overlay's
    hooks in place, a CRC-preserving patch of the stub .text is still caught."""
    srva, _size, text = _stub_text(packs["tm"])
    writes = _crc_preserving_patch(text)

    def forge(proc):
        base = proc.base()
        for off, data in writes:
            proc.write(base + srva + off, data)
    code, ran = _with_overlay(packs["tm"], overlay_dll, forge, run_ms=25000, wait_s=10.0)
    assert ran == {"iat": True, "inline": True}, ran
    assert code == EXIT_DETECTED, code


def _rdata_patch_outside_iat(exe: Path):
    """Flip one byte of an import's name string: read-only data in the same
    section as the stub's IAT, outside the IAT, and never read after load."""
    imports = _stub_imports(exe)
    slot_rva, name_rva = imports[("kernel32.dll", "WaitForSingleObject")]
    slots = sorted(slot for slot, _ in imports.values())
    sec = _section_of(exe, slot_rva)
    target = name_rva + 2   # past the 2-byte hint
    assert _section_of(exe, target) == sec, "import names are not in the IAT's section"
    assert not slots[0] <= target < slots[-1] + 16, "name string inside the IAT span"

    def patch(proc):
        addr = proc.base() + target
        proc.write(addr, bytes([proc.rpm(addr, 1)[0] ^ 0x20]))
    return patch


def test_stub_rdata_patch_outside_iat_is_detected(packs, overlay_dll) -> None:
    """The rest of the stub's .rdata (the VM tables live there) stays under the
    keyed check, with the overlay's hooks in place."""
    code, ran = _with_overlay(packs["tm"], overlay_dll,
                              _rdata_patch_outside_iat(packs["tm"]),
                              run_ms=25000, wait_s=10.0)
    assert ran == {"iat": True, "inline": True}, ran
    assert code == EXIT_DETECTED, code


# ---------------------------------------------------------------------------
# debugger-driven proofs

class _Ctx:
    SIZE, FLAGS = 0x4D0, 0x00100000 | 0x1 | 0x2 | 0x10
    OFF = {"EFlags": 0x44, "Rcx": 0x80, "Rdx": 0x88, "R8": 0xB8, "R10": 0xC8,
           "Rax": 0x78, "Rip": 0xF8}

    def __init__(self):
        self.raw = ctypes.create_string_buffer(self.SIZE + 16)
        self.addr = (ctypes.addressof(self.raw) + 15) & ~15
        self.view = (ctypes.c_char * self.SIZE).from_address(self.addr)

    def get(self, h) -> None:
        ctypes.memset(self.addr, 0, self.SIZE)
        struct.pack_into("<I", self.view, 0x30, self.FLAGS)
        assert k32.GetThreadContext(h, self.addr)

    def set(self, h) -> None:
        assert k32.SetThreadContext(h, self.addr)

    def __getitem__(self, k):
        return struct.unpack_from("<I" if k == "EFlags" else "<Q", self.view, self.OFF[k])[0]

    def __setitem__(self, k, v):
        struct.pack_into("<I" if k == "EFlags" else "<Q", self.view, self.OFF[k], v)


class _Startup(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("r", wt.LPWSTR), ("d", wt.LPWSTR), ("t", wt.LPWSTR),
                ("x", wt.DWORD * 7), ("flags", wt.DWORD), ("show", wt.WORD), ("cb2", wt.WORD),
                ("r2", ctypes.c_void_p), ("i", wt.HANDLE), ("o", wt.HANDLE), ("e", wt.HANDLE)]


class _ProcInfo(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("pid", wt.DWORD),
                ("tid", wt.DWORD)]


def _debug(exe: Path, run_ms: int, *, detach_at_loader_bp=False, hide=False,
           step_after=None, busy=False, timeout=60.0) -> dict:
    """Run ``exe`` under a minimal debugger. ``hide`` clears PEB.BeingDebugged
    and answers ntdll!NtQueryInformationProcess's debug classes with "no
    debugger" (the red team's stealth options); ``step_after`` single-steps the
    main thread from that many seconds on, so the process produces a debug event
    stream. Returns exit code, debug strings and event count."""
    DEBUG_ONLY_THIS_PROCESS, DBG_CONTINUE, NOT_HANDLED = 0x2, 0x00010002, 0x80010001
    si, pi = _Startup(), _ProcInfo()
    si.cb = ctypes.sizeof(si)
    env_block = "".join(f"{k}={v}\0" for k, v in _env(run_ms, busy).items()) + "\0"
    env_buf = ctypes.create_unicode_buffer(env_block)
    assert k32.CreateProcessW(str(exe), ctypes.create_unicode_buffer(f'"{exe}"'), None, None,
                              False, DEBUG_ONLY_THIS_PROCESS | 0x400 | 0x08000000,
                              env_buf, str(exe.parent), ctypes.byref(si), ctypes.byref(pi))
    hproc = pi.hProcess
    nqip = k32.GetProcAddress(k32.GetModuleHandleW("ntdll.dll"), b"NtQueryInformationProcess")
    nqip_ret = nqip + ctypes.string_at(nqip, 32).index(b"\x0f\x05\xc3") + 2
    ctx, ev = _Ctx(), ctypes.create_string_buffer(256)
    threads, main_tid, strings, events = {}, None, [], 0
    stepping, exit_code, loader_bp_seen = False, None, False
    t0 = time.monotonic()

    def wpm(addr, data):
        got = ctypes.c_size_t()
        k32.WriteProcessMemory(hproc, addr, data, len(data), ctypes.byref(got))

    def rpm(addr, n):
        buf, got = ctypes.create_string_buffer(n), ctypes.c_size_t()
        k32.ReadProcessMemory(hproc, addr, buf, n, ctypes.byref(got))
        return buf.raw[:got.value]

    try:
        while True:
            now = time.monotonic() - t0
            if now > timeout:
                k32.TerminateProcess(hproc, 0xDEAD)
            if step_after is not None and not stepping and main_tid in threads and now >= step_after:
                h = threads[main_tid]
                k32.SuspendThread(h)
                ctx.get(h)
                ctx["EFlags"] = ctx["EFlags"] | 0x100
                ctx.set(h)
                k32.ResumeThread(h)
                stepping = True
            if not k32.WaitForDebugEvent(ev, 50):
                continue
            events += 1
            code, pid, tid = struct.unpack_from("<III", ev.raw, 0)
            status = DBG_CONTINUE
            if code == 3:  # CREATE_PROCESS
                hfile, _hp, ht = struct.unpack_from("<QQQ", ev.raw, 16)
                threads[tid], main_tid = ht, tid
                if hfile:
                    k32.CloseHandle(hfile)
                if hide:
                    pbi = (ctypes.c_ulonglong * 6)()
                    ntdll.NtQueryInformationProcess(hproc, 0, pbi, 48, None)
                    wpm(pbi[1] + 2, b"\x00")
                    wpm(nqip, b"\xcc")
            elif code == 2:  # CREATE_THREAD
                threads[tid] = struct.unpack_from("<Q", ev.raw, 16)[0]
            elif code == 6:  # LOAD_DLL
                hfile = struct.unpack_from("<Q", ev.raw, 16)[0]
                if hfile:
                    k32.CloseHandle(hfile)
            elif code == 4:
                threads.pop(tid, None)
            elif code == 8:  # OUTPUT_DEBUG_STRING
                ptr, _unicode, length = struct.unpack_from("<QHH", ev.raw, 16)
                strings.append(rpm(ptr, length).rstrip(b"\0").decode("latin-1"))
            elif code == 5:
                exit_code = struct.unpack_from("<I", ev.raw, 16)[0]
                k32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                break
            elif code == 1:
                exc, = struct.unpack_from("<I", ev.raw, 16)
                addr, = struct.unpack_from("<Q", ev.raw, 32)
                h = threads.get(tid)
                if exc == 0x80000004 and stepping and tid == main_tid and h:
                    ctx.get(h)
                    ctx["EFlags"] = ctx["EFlags"] | 0x100
                    ctx.set(h)
                elif exc == 0x80000003 and hide and addr == nqip and h:
                    ctx.get(h)
                    cls = ctx["Rdx"] & 0xFFFFFFFF
                    if cls in (7, 0x1E):
                        wpm(ctx["R8"], b"\0" * 8)
                        ctx["Rax"] = 0 if cls == 7 else 0xC0000353
                        ctx["Rip"] = nqip_ret
                    else:
                        ctx["R10"], ctx["Rip"] = ctx["Rcx"], nqip + 3
                    if stepping and tid == main_tid:
                        ctx["EFlags"] = ctx["EFlags"] | 0x100
                    ctx.set(h)
                elif exc == 0x80000003:
                    if detach_at_loader_bp and not loader_bp_seen:
                        loader_bp_seen = True
                        k32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                        assert k32.DebugActiveProcessStop(pi.pid)
                        k32.WaitForSingleObject(hproc, int(timeout * 1000))
                        code_out = wt.DWORD()
                        k32.GetExitCodeProcess(hproc, ctypes.byref(code_out))
                        exit_code = code_out.value
                        break
                else:
                    status = NOT_HANDLED
            k32.ContinueDebugEvent(pid, tid, status)
    finally:
        k32.TerminateProcess(hproc, 0xDEAD)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(hproc)
    return {"exit": exit_code, "strings": strings, "events": events,
            "secs": time.monotonic() - t0}


def test_detach_at_loader_breakpoint_runs_normally(packs) -> None:
    """RR-42: a launcher that detaches before the entry point leaves the
    loader's debug heap flags behind; they are no longer read as a debugger."""
    result = _debug(packs["ad"], 1000, detach_at_loader_bp=True)
    assert result["exit"] == EXIT_OK, result


def test_detection_exits_with_documented_code_and_debug_line(packs) -> None:
    """RR-52: a detection is visible: exit code 13 plus one debug string."""
    result = _debug(packs["ad"], 1000)
    assert result["exit"] == EXIT_DETECTED, result
    assert any(s.startswith("Lethe: ") and "exiting with code 13" in s
               for s in result["strings"]), result


def test_debug_event_stream_starving_the_monitor_fails_closed(packs) -> None:
    """RR-20: a debugger that hides from every check the monitor makes, then
    floods the process with single-step events. The monitor's own waits rarely
    expire, its schedule check sees it, and the program stops."""
    result = _debug(packs["tm"], 40000, hide=True, step_after=1.5, busy=True, timeout=45.0)
    assert result["exit"] == EXIT_DETECTED, result


def test_short_program_under_plain_debugger_fails_closed(packs) -> None:
    """RR-20: a program shorter than the monitor's first tick (500-1500 ms)
    used to run to the end under a debugger. The VM entry gate reads
    PEB.BeingDebugged itself, so the first virtualized call stops it."""
    result = _debug(packs["tm"], 200)
    assert result["exit"] == EXIT_DETECTED, result
    assert any("virtualized call" in s for s in result["strings"]), result
