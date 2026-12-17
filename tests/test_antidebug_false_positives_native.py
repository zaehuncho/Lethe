"""Native proofs that --anti-debug does not fire on legitimate end-user
conditions (docs/ANTIDEBUG_FALSE_POSITIVES.md).

Each test packs the round-trip sample with ``--anti-debug`` (alone, and with
the memory-guard binding that folds the debugger state into page keys) and
runs it under one condition a paying user's machine can be in with no
debugger attached. Every run must print the sample's line and exit 42; an
exit of 13 is a false positive. Positive controls in the same tests keep the
checks honest: a renamed launcher that carries a debugger's name, an armed
execute breakpoint, a data watch on the program and an injected DLL with an
instrumentation framework's name still exit 13.

Opt-in like the other native suites: needs LETHE_NATIVE_STUB_PATH (a stub
build with its manifest) and LETHE_NATIVE_SAMPLE_EXE (sample_exe.exe, with
noentry_dll.dll next to it). LETHE_ANTIDEBUG_FP_RUNS sets the launches per
condition (default 5). Conditions this machine cannot create without
elevation or persistent configuration skip with the reason:

* ETW tracing / sampling profiler (logman, wpr): needs an elevated shell,
  for example inside Windows Sandbox.
* Scheduled task: creates and deletes a per-user task, so it runs only with
  LETHE_ANTIDEBUG_FP_SCHTASKS=1.
"""
from __future__ import annotations

import csv
import ctypes
import ctypes.wintypes as wt
import io
import msvcrt
import os
import shutil
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from packer import orchestrator

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")

EXIT_OK = 42
EXIT_DETECTED = 13
SAMPLE_LINE = b"Lethe sample_exe: tls=105 caught=-1"
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000


def _runs() -> int:
    return max(1, int(os.environ.get("LETHE_ANTIDEBUG_FP_RUNS", "5")))


def _configured(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the anti-debug false-positive proofs")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


@pytest.fixture(scope="module")
def packs(tmp_path_factory) -> dict[str, Path]:
    stub = _configured("LETHE_NATIVE_STUB_PATH")
    if not Path(str(stub) + ".manifest.json").is_file():
        pytest.skip(f"LETHE_NATIVE_STUB_PATH needs a stub with its manifest: {stub}")
    sample = _configured("LETHE_NATIVE_SAMPLE_EXE")
    work = tmp_path_factory.mktemp("adfp")
    out: dict[str, Path] = {}
    for name, flags in (("ad", {"anti_debug": True}),
                        ("ad_bind", {"anti_debug": True, "memory_guard": True,
                                     "memory_guard_bind": True})):
        target = work / f"{name}.exe"
        result = orchestrator.pack_file(str(sample), orchestrator.PackOptions(
            output_path=str(target), stub_path=str(stub), **flags), lambda _m: None)
        assert result.ok, (name, result.error)
        out[name] = target
    return out


def _assert_clean(label: str, code: int, stdout: bytes | None = None) -> None:
    assert code == EXIT_OK, f"{label}: exit {code:#x} (13 = anti-debug fired)"
    if stdout is not None:
        assert SAMPLE_LINE in stdout, (label, stdout[:200])


def _run(argv: list[str], *, env: dict[str, str] | None = None,
         timeout: float = 120.0, creationflags: int = CREATE_NO_WINDOW) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL, env=env,
                          timeout=timeout, creationflags=creationflags, check=False)


# ---------------------------------------------------------------------------
# kernel32 helpers (ctypes)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
for _name, _args, _res in [
    ("CreateProcessW", [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL,
                        wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p,
                        ctypes.c_void_p], wt.BOOL),
    ("GetThreadContext", [wt.HANDLE, ctypes.c_void_p], wt.BOOL),
    ("SetThreadContext", [wt.HANDLE, ctypes.c_void_p], wt.BOOL),
    ("ResumeThread", [wt.HANDLE], wt.DWORD),
    ("WaitForSingleObject", [wt.HANDLE, wt.DWORD], wt.DWORD),
    ("GetExitCodeProcess", [wt.HANDLE, ctypes.POINTER(wt.DWORD)], wt.BOOL),
    ("TerminateProcess", [wt.HANDLE, wt.UINT], wt.BOOL),
    ("CloseHandle", [wt.HANDLE], wt.BOOL),
    ("OpenProcess", [wt.DWORD, wt.BOOL, wt.DWORD], wt.HANDLE),
    ("OpenThread", [wt.DWORD, wt.BOOL, wt.DWORD], wt.HANDLE),
    ("GetModuleHandleW", [wt.LPCWSTR], ctypes.c_void_p),
    ("GetProcAddress", [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_void_p),
    ("VirtualAllocEx", [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD],
     ctypes.c_void_p),
    ("WriteProcessMemory", [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                            ctypes.POINTER(ctypes.c_size_t)], wt.BOOL),
    ("QueueUserAPC", [ctypes.c_void_p, wt.HANDLE, ctypes.c_void_p], wt.DWORD),
]:
    getattr(k32, _name).argtypes = _args
    getattr(k32, _name).restype = _res


class _Startup(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("r", wt.LPWSTR), ("d", wt.LPWSTR), ("t", wt.LPWSTR),
                ("x", wt.DWORD * 7), ("flags", wt.DWORD), ("show", wt.WORD), ("cb2", wt.WORD),
                ("r2", ctypes.c_void_p), ("i", wt.HANDLE), ("o", wt.HANDLE), ("e", wt.HANDLE)]


class _ProcInfo(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("pid", wt.DWORD),
                ("tid", wt.DWORD)]


def _run_suspended(exe: Path, prepare, timeout_ms: int = 60000) -> int:
    """Create ``exe`` suspended from this (non-debugger) process, let
    ``prepare(process, thread)`` change it the way a security product, overlay
    or launcher would, resume it and return its exit code."""
    si, pi = _Startup(), _ProcInfo()
    si.cb = ctypes.sizeof(si)
    assert k32.CreateProcessW(str(exe), ctypes.create_unicode_buffer(f'"{exe}"'), None, None,
                              False, CREATE_SUSPENDED | CREATE_NO_WINDOW, None,
                              str(exe.parent), ctypes.byref(si), ctypes.byref(pi)), \
        ctypes.get_last_error()
    try:
        prepare(pi.hProcess, pi.hThread)
        assert k32.ResumeThread(pi.hThread) != 0xFFFFFFFF
        assert k32.WaitForSingleObject(pi.hProcess, timeout_ms) == 0, "program hung"
        code = wt.DWORD()
        assert k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
        return code.value
    finally:
        k32.TerminateProcess(pi.hProcess, 0xDEAD)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)


# CONTEXT (x64): ContextFlags +0x30, Dr0..Dr3 +0x48.., Dr7 +0x70.
_CONTEXT_SIZE = 0x4D0
_CONTEXT_DEBUG_REGISTERS = 0x00100010
_DR7_RW_READWRITE_LEN4 = (3 << 16) | (3 << 18)


def _arm_debug_registers(dr: list[int], dr7: int):
    def prepare(_process, thread) -> None:
        raw = ctypes.create_string_buffer(_CONTEXT_SIZE + 16)
        addr = (ctypes.addressof(raw) + 15) & ~15
        view = (ctypes.c_char * _CONTEXT_SIZE).from_address(addr)
        struct.pack_into("<I", view, 0x30, _CONTEXT_DEBUG_REGISTERS)
        assert k32.GetThreadContext(thread, addr)
        for i, value in enumerate(dr):
            struct.pack_into("<Q", view, 0x48 + 8 * i, value)
        struct.pack_into("<Q", view, 0x70, dr7)
        assert k32.SetThreadContext(thread, addr)
    return prepare


def _export_directory(module: str) -> int:
    """Address of ``module``'s IMAGE_EXPORT_DIRECTORY. System DLLs share one
    base in every process of a boot, so it is valid in the child too."""
    base = k32.GetModuleHandleW(module)
    assert base
    pe = struct.unpack_from("<I", ctypes.string_at(base + 0x3C, 4))[0]
    rva, size = struct.unpack_from("<II", ctypes.string_at(base + pe + 24 + 112, 8))
    assert rva and size
    return base + rva


def _inject_dll_early(dll: Path):
    """Queue LoadLibraryW on the suspended main thread: the loader runs it
    before the entry point, the way overlay and security products load their
    modules into a new process."""
    def prepare(process, thread) -> None:
        data = ctypes.create_unicode_buffer(str(dll))
        size = ctypes.sizeof(data)
        remote = k32.VirtualAllocEx(process, None, size, 0x3000, 0x04)
        assert remote
        written = ctypes.c_size_t()
        assert k32.WriteProcessMemory(process, remote, data, size, ctypes.byref(written))
        load_library = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"LoadLibraryW")
        assert load_library
        assert k32.QueueUserAPC(load_library, thread, remote)
    return prepare


# ---------------------------------------------------------------------------
# launch chains: no debugger anywhere

@pytest.mark.parametrize("variant", ["ad", "ad_bind"])
def test_direct_launch_runs_normally(packs, variant) -> None:
    for i in range(_runs()):
        done = _run([str(packs[variant])])
        _assert_clean(f"{variant} direct #{i}", done.returncode, done.stdout)


@pytest.mark.parametrize("variant", ["ad", "ad_bind"])
def test_launched_by_cmd_runs_normally(packs, variant) -> None:
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    for i in range(_runs()):
        done = _run([cmd, "/d", "/c", str(packs[variant])])
        _assert_clean(f"{variant} cmd #{i}", done.returncode, done.stdout)


@pytest.mark.parametrize("variant", ["ad", "ad_bind"])
def test_launched_by_powershell_runs_normally(packs, variant) -> None:
    ps = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not ps:
        pytest.skip("no PowerShell on PATH")
    exe = str(packs[variant]).replace("'", "''")
    for i in range(_runs()):
        done = _run([ps, "-NoProfile", "-NonInteractive", "-Command",
                     f"& '{exe}'; exit $LASTEXITCODE"])
        _assert_clean(f"{variant} powershell #{i}", done.returncode, done.stdout)


def _renamed_launcher(tmp_path: Path, name: str) -> Path:
    """A copy of cmd.exe under ``name``: a stand-in for any launcher whose
    image name the parent-process check reads."""
    folder = tmp_path / name.replace(".", "_")
    folder.mkdir()
    target = folder / name
    shutil.copyfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                 "System32", "cmd.exe"), target)
    return target


def test_launcher_named_devenv_runs_normally(packs, tmp_path) -> None:
    """Visual Studio's Start Without Debugging makes devenv.exe the parent of
    a program no debugger is attached to. That used to exit 13."""
    launcher = _renamed_launcher(tmp_path, "devenv.exe")
    for variant in ("ad", "ad_bind"):
        for i in range(_runs()):
            done = _run([str(launcher), "/d", "/c", str(packs[variant])])
            _assert_clean(f"{variant} devenv #{i}", done.returncode, done.stdout)


def test_launcher_named_like_the_shell_runs_normally(packs, tmp_path) -> None:
    launcher = _renamed_launcher(tmp_path, "explorer.exe")
    done = _run([str(launcher), "/d", "/c", str(packs["ad"])])
    _assert_clean("explorer-named launcher", done.returncode, done.stdout)


def test_launcher_named_like_a_debugger_is_still_detected(packs, tmp_path) -> None:
    """Positive control: the parent-name heuristic itself is unchanged."""
    launcher = _renamed_launcher(tmp_path, "x64dbg.exe")
    done = _run([str(launcher), "/d", "/c", str(packs["ad"])])
    assert done.returncode == EXIT_DETECTED, done.returncode


_ORPHAN_LAUNCHER = r"""
import ctypes, ctypes.wintypes as wt, sys
class SI(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("r", wt.LPWSTR), ("d", wt.LPWSTR), ("t", wt.LPWSTR),
                ("x", wt.DWORD * 7), ("flags", wt.DWORD), ("show", wt.WORD), ("cb2", wt.WORD),
                ("r2", ctypes.c_void_p), ("i", wt.HANDLE), ("o", wt.HANDLE), ("e", wt.HANDLE)]
class PI(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("pid", wt.DWORD),
                ("tid", wt.DWORD)]
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                               wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
                               ctypes.c_void_p, ctypes.c_void_p]
si, pi = SI(), PI()
si.cb = ctypes.sizeof(si)
exe = sys.argv[1]
ok = k32.CreateProcessW(exe, ctypes.create_unicode_buffer('"%s"' % exe), None, None, False,
                        0x4 | 0x08000000, None, None, ctypes.byref(si), ctypes.byref(pi))
print(pi.pid if ok else 0, pi.tid if ok else 0, flush=True)
"""


def test_child_of_an_exited_launcher_runs_normally(packs, tmp_path) -> None:
    """A launcher (installer, updater, game launcher) that exits before the
    program starts leaves a parent PID Windows may hand out again. The program
    starts only after its parent is gone."""
    script = tmp_path / "orphan_launcher.py"
    script.write_text(_ORPHAN_LAUNCHER, encoding="ascii")
    SYNCHRONIZE, QUERY_LIMITED, TERMINATE = 0x00100000, 0x1000, 0x0001
    for variant in ("ad", "ad_bind"):
        for i in range(_runs()):
            done = _run([sys.executable, "-I", str(script), str(packs[variant])])
            pid, tid = (int(v) for v in done.stdout.split())
            assert pid and tid, done
            process = k32.OpenProcess(SYNCHRONIZE | QUERY_LIMITED | TERMINATE, False, pid)
            thread = k32.OpenThread(0x0002, False, tid)   # THREAD_SUSPEND_RESUME
            assert process and thread
            try:
                assert k32.ResumeThread(thread) != 0xFFFFFFFF
                assert k32.WaitForSingleObject(process, 60000) == 0
                code = wt.DWORD()
                assert k32.GetExitCodeProcess(process, ctypes.byref(code))
                _assert_clean(f"{variant} orphan #{i}", code.value)
            finally:
                k32.TerminateProcess(process, 0xDEAD)
                k32.CloseHandle(thread)
                k32.CloseHandle(process)


def test_launched_by_a_scheduled_task_runs_normally(packs, tmp_path) -> None:
    if os.environ.get("LETHE_ANTIDEBUG_FP_SCHTASKS") != "1":
        pytest.skip("creates and deletes a per-user scheduled task; "
                    "set LETHE_ANTIDEBUG_FP_SCHTASKS=1 to run it")
    schtasks = shutil.which("schtasks.exe")
    if not schtasks:
        pytest.skip("schtasks.exe not found")
    name = f"LetheAntidebugFP-{uuid.uuid4().hex[:12]}"
    created = _run([schtasks, "/Create", "/TN", name, "/TR", f'"{packs["ad"]}"',
                    "/SC", "ONCE", "/ST", "23:59", "/F"])
    assert created.returncode == 0, created.stdout + created.stderr
    try:
        assert _run([schtasks, "/Run", "/TN", name]).returncode == 0
        deadline = time.monotonic() + 90
        result = None
        while time.monotonic() < deadline:
            time.sleep(1.0)
            query = _run([schtasks, "/Query", "/TN", name, "/V", "/FO", "CSV"])
            rows = list(csv.DictReader(io.StringIO(query.stdout.decode("mbcs", "replace"))))
            if not rows or "Last Result" not in rows[0]:
                continue   # column names are localized; English Windows only
            row = rows[0]
            if row.get("Status", "").lower() == "running":
                continue
            value = int(row["Last Result"]) & 0xFFFFFFFF
            if value not in (267009, 267011):   # SCHED_S_TASK_RUNNING / HAS_NOT_RUN
                result = value
                break
        assert result is not None, "scheduled task did not finish"
        _assert_clean("scheduled task", result)
    finally:
        _run([schtasks, "/Delete", "/TN", name, "/F"])


# ---------------------------------------------------------------------------
# a loaded machine (timing gates)

_BURN = "import time\nend = time.monotonic() + float(__import__('sys').argv[1])\n" \
        "while time.monotonic() < end:\n    pass\n"


def test_heavy_cpu_load_runs_normally(packs, tmp_path) -> None:
    """Every logical CPU oversubscribed twice at the program's own priority:
    the timing gates must not mistake preemption for single-stepping."""
    burn = tmp_path / "burn.py"
    burn.write_text(_BURN, encoding="ascii")
    workers = [subprocess.Popen([sys.executable, "-I", str(burn), "600"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=CREATE_NO_WINDOW)
               for _ in range(2 * (os.cpu_count() or 4))]
    try:
        time.sleep(1.0)
        for variant in ("ad", "ad_bind"):
            for i in range(max(_runs(), 10)):
                done = _run([str(packs[variant])], timeout=300)
                _assert_clean(f"{variant} loaded #{i}", done.returncode, done.stdout)
    finally:
        for w in workers:
            w.kill()
        for w in workers:
            w.wait(30)


def test_starved_low_priority_launch_runs_normally(packs, tmp_path) -> None:
    """The program at below-normal priority while every CPU is busy at normal
    priority: it runs only in the slices the scheduler's starvation boost
    gives it, so each of its measured windows can be cut by seconds."""
    burn = tmp_path / "burn.py"
    burn.write_text(_BURN, encoding="ascii")
    workers = [subprocess.Popen([sys.executable, "-I", str(burn), "600"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=CREATE_NO_WINDOW)
               for _ in range(os.cpu_count() or 4)]
    try:
        time.sleep(1.0)
        for i in range(3):
            done = _run([str(packs["ad"])], timeout=600,
                        creationflags=CREATE_NO_WINDOW | 0x00004000)  # BELOW_NORMAL
            _assert_clean(f"starved #{i}", done.returncode, done.stdout)
    finally:
        for w in workers:
            w.kill()
        for w in workers:
            w.wait(30)


# ---------------------------------------------------------------------------
# app-compat shims, crash reporting, injected modules, debug registers

@pytest.mark.parametrize("layer", ["RunAsInvoker", "HighDpiAware", "Win7RTM",
                                   "WinXPSP3", "DisableThemes"])
def test_app_compat_shim_layer_runs_normally(packs, layer) -> None:
    """__COMPAT_LAYER applies the named shim layer to the child through the
    same apphelp engine as the Compatibility tab, without persistent
    configuration. Shims hook kernel32 APIs (version lies and more)."""
    env = dict(os.environ, __COMPAT_LAYER=layer)
    for variant in ("ad", "ad_bind"):
        done = _run([str(packs[variant])], env=env)
        _assert_clean(f"{variant} shim {layer}", done.returncode, done.stdout)


_CRASHER = r"""
import ctypes, time
k32 = ctypes.WinDLL("kernel32")
# SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX: no dialog, and Windows Error
# Reporting is not invoked, so nothing is queued or uploaded from a test run.
k32.SetErrorMode(0x0001 | 0x0002)
k32.CreateThread.restype = ctypes.c_void_p
k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
k32.CreateThread(None, 0, ctypes.c_void_p(0x10), None, 0, None)   # access violation
time.sleep(30)
"""


def test_after_another_process_crashed_runs_normally(packs, tmp_path) -> None:
    """Another program dies of an unhandled access violation (the crash
    reporting path, with the report itself suppressed), then the protected
    program starts; and a crash dump of another live process is collected
    with dbghelp (what Task Manager and WER do) while it starts."""
    crasher = tmp_path / "crasher.py"
    crasher.write_text(_CRASHER, encoding="ascii")
    crashed = _run([sys.executable, "-I", str(crasher)], timeout=60)
    assert crashed.returncode & 0xFFFFFFFF == 0xC0000005, hex(crashed.returncode & 0xFFFFFFFF)
    for variant in ("ad", "ad_bind"):
        done = _run([str(packs[variant])])
        _assert_clean(f"{variant} after crash", done.returncode, done.stdout)

    dbghelp = ctypes.WinDLL("dbghelp")
    dbghelp.MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, ctypes.c_int,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    dbghelp.MiniDumpWriteDump.restype = wt.BOOL
    victim = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)"],
                              creationflags=CREATE_NO_WINDOW)
    try:
        process = k32.OpenProcess(0x0410 | 0x0040, False, victim.pid)  # QUERY|VM_READ|DUP
        assert process
        try:
            for i in range(_runs()):
                dump = tmp_path / f"victim_{i}.dmp"
                with open(dump, "wb") as handle:
                    os_handle = msvcrt.get_osfhandle(handle.fileno())
                    starter = subprocess.Popen([str(packs["ad"])], stdout=subprocess.PIPE,
                                               stderr=subprocess.DEVNULL,
                                               creationflags=CREATE_NO_WINDOW)
                    assert dbghelp.MiniDumpWriteDump(process, victim.pid, os_handle, 0,
                                                     None, None, None)
                    out, _ = starter.communicate(timeout=60)
                _assert_clean(f"dump-while-start #{i}", starter.returncode, out)
        finally:
            k32.CloseHandle(process)
    finally:
        victim.kill()
        victim.wait(30)


def _sample_dll(name: str) -> Path:
    path = _configured("LETHE_NATIVE_SAMPLE_EXE").parent / name
    if not path.is_file():
        pytest.skip(f"{name} is not next to LETHE_NATIVE_SAMPLE_EXE")
    return path


def test_injected_benign_dll_runs_normally(packs, tmp_path) -> None:
    """A first-party DLL with no entry point and no hooks, loaded before the
    entry point the way overlays (Steam, Discord, OBS, NVIDIA), accessibility
    tools and security products load theirs. The control loads the same bytes
    under an instrumentation framework's name and must still exit 13, which
    also proves the injection reaches the process before its checks run."""
    source = _sample_dll("noentry_dll.dll")
    benign = tmp_path / "benign" / "lethe_fp_probe.dll"
    benign.parent.mkdir()
    shutil.copyfile(source, benign)
    for variant in ("ad", "ad_bind"):
        for i in range(_runs()):
            code = _run_suspended(packs[variant], _inject_dll_early(benign))
            _assert_clean(f"{variant} injected #{i}", code)
    control = tmp_path / "control" / "dynamorio.dll"
    control.parent.mkdir()
    shutil.copyfile(source, control)
    assert _run_suspended(packs["ad"], _inject_dll_early(control)) == EXIT_DETECTED


def test_disarmed_debug_register_runs_normally(packs) -> None:
    """An address left in DR0 with its DR7 slot disabled cannot trigger. DR7
    with only the LE bit set used to make it count as a breakpoint."""
    for variant in ("ad", "ad_bind"):
        code = _run_suspended(packs[variant], _arm_debug_registers([0x10000, 0, 0, 0], 0x100))
        _assert_clean(f"{variant} disarmed DR0", code)


@pytest.mark.parametrize("module", ["ntdll.dll", "kernel32.dll", "kernelbase.dll"])
def test_export_table_data_watch_runs_normally(packs, module) -> None:
    """An export-address-filtering style mitigation: a non-debugger arms a
    read/write watch on a system DLL's export directory (its Characteristics
    field, which nothing reads at startup)."""
    watch = _export_directory(module)
    for variant in ("ad", "ad_bind"):
        code = _run_suspended(packs[variant], _arm_debug_registers(
            [watch, 0, 0, 0], 0x1 | _DR7_RW_READWRITE_LEN4))
        _assert_clean(f"{variant} {module} export watch", code)


def test_armed_breakpoints_are_still_detected(packs) -> None:
    """Positive controls: an enabled execute breakpoint (anywhere) and a data
    watch outside the system export tables still exit 13."""
    assert _run_suspended(packs["ad"], _arm_debug_registers(
        [0x10000, 0, 0, 0], 0x1)) == EXIT_DETECTED
    assert _run_suspended(packs["ad"], _arm_debug_registers(
        [0, 0x20000, 0, 0], 0x4 | (_DR7_RW_READWRITE_LEN4 << 4))) == EXIT_DETECTED


# ---------------------------------------------------------------------------
# ETW tracing and a sampling profiler (elevated only)

def _elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def test_under_etw_trace_session_runs_normally(packs, tmp_path) -> None:
    logman = shutil.which("logman.exe")
    if not logman:
        pytest.skip("logman.exe not found")
    if not _elevated():
        pytest.skip("starting an ETW session needs an elevated shell")
    name = f"LetheAntidebugFP{uuid.uuid4().hex[:8]}"
    start = _run([logman, "start", name, "-p", "Microsoft-Windows-Kernel-Process",
                  "0xFFFF", "-o", str(tmp_path / "trace.etl"), "-ets"])
    if start.returncode != 0:
        pytest.skip(f"logman could not start a session: {start.stdout[:200]!r}")
    try:
        for variant in ("ad", "ad_bind"):
            for i in range(_runs()):
                done = _run([str(packs[variant])])
                _assert_clean(f"{variant} etw #{i}", done.returncode, done.stdout)
    finally:
        _run([logman, "stop", name, "-ets"])


def test_under_wpr_cpu_sampling_runs_normally(packs, tmp_path) -> None:
    wpr = shutil.which("wpr.exe")
    if not wpr:
        pytest.skip("wpr.exe not found")
    if not _elevated():
        pytest.skip("WPR CPU sampling needs an elevated shell")
    start = _run([wpr, "-start", "CPU", "-filemode"])
    if start.returncode != 0:
        pytest.skip(f"wpr could not start: {start.stdout[:200]!r}")
    try:
        for variant in ("ad", "ad_bind"):
            for i in range(_runs()):
                done = _run([str(packs[variant])])
                _assert_clean(f"{variant} wpr #{i}", done.returncode, done.stdout)
    finally:
        _run([wpr, "-cancel"])
