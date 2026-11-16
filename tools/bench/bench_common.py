"""Shared helpers for the Lethe performance harness (Windows x64 only).

Every benchmark in this directory follows the same rules:

* Measurements are repeated and summarized by the median; p10/p90 and the
  relative interquartile spread are reported so a noisy host is visible.
* A live timing-sensitive session on the owner's machine (processes named
  Orion*, Venice*, chiaki*, Pulse*) makes every number meaningless, so the
  harness refuses to start while one is running unless ``--force`` is given.
* Nothing here edits tracked repository state.  Work products go to a caller-
  chosen output directory (default: ``.test-bench`` in the repository root,
  which ``.gitignore`` already covers through ``.test-*/``).
"""
from __future__ import annotations

import csv
import ctypes
import ctypes.wintypes as wintypes
import io
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / ".test-bench"
LIVE_SESSION_PREFIXES = ("orion", "venice", "chiaki", "pulse")


class BenchError(RuntimeError):
    """A benchmark precondition failed; no number was produced."""


def live_session_processes() -> list[str]:
    """Names of running processes that indicate a live timing session."""
    if os.name != "nt":
        return []
    completed = subprocess.run(
        ["tasklist", "/fo", "csv", "/nh"],
        capture_output=True, text=True, check=False,
    )
    names = []
    for row in csv.reader(io.StringIO(completed.stdout)):
        if row and row[0].lower().startswith(LIVE_SESSION_PREFIXES):
            names.append(row[0])
    return sorted(set(names))


def require_quiet_host(force: bool) -> None:
    live = live_session_processes()
    if live and not force:
        raise BenchError(
            "live timing-sensitive session detected (" + ", ".join(live)
            + "); refusing to benchmark. Re-run after it exits or pass --force."
        )


def summarize(samples: Sequence[float]) -> dict[str, float]:
    if not samples:
        raise BenchError("no samples")
    ordered = sorted(samples)
    n = len(ordered)

    def pct(p: float) -> float:
        if n == 1:
            return ordered[0]
        index = (n - 1) * p
        low = int(index)
        high = min(low + 1, n - 1)
        return ordered[low] + (ordered[high] - ordered[low]) * (index - low)

    median = statistics.median(ordered)
    q1, q3 = pct(0.25), pct(0.75)
    return {
        "n": n,
        "median": median,
        "p10": pct(0.10),
        "p90": pct(0.90),
        "min": ordered[0],
        "max": ordered[-1],
        "rel_iqr": (q3 - q1) / median if median else 0.0,
    }


def fmt(summary: dict[str, float], unit: str = "ms", digits: int = 2) -> str:
    return (
        f"{summary['median']:.{digits}f} {unit} "
        f"(p10 {summary['p10']:.{digits}f}, p90 {summary['p90']:.{digits}f}, "
        f"IQR/med {summary['rel_iqr'] * 100:.1f}%, n={summary['n']})"
    )


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _peak_memory(handle: int) -> tuple[int, int]:
    """(peak working set, peak private commit) of an exited child, in bytes."""
    counters = _ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    psapi = ctypes.WinDLL("kernel32", use_last_error=True)
    query = psapi.K32GetProcessMemoryInfo
    query.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessMemoryCounters),
                      wintypes.DWORD]
    query.restype = wintypes.BOOL
    if not query(wintypes.HANDLE(int(handle)), ctypes.byref(counters),
                 counters.cb):
        return 0, 0
    return int(counters.PeakWorkingSetSize), int(counters.PeakPagefileUsage)


@dataclass(frozen=True)
class RunResult:
    argv: list[str]
    exit_code: int
    stdout: bytes
    stderr: bytes
    start_ns: int          # perf_counter_ns() immediately before CreateProcess
    end_ns: int            # perf_counter_ns() immediately after the wait
    peak_working_set: int
    peak_commit: int

    @property
    def wall_ms(self) -> float:
        return (self.end_ns - self.start_ns) / 1e6


def run_measured(argv: Sequence[str | os.PathLike[str]], *,
                 cwd: Path | None = None,
                 env: dict[str, str] | None = None,
                 timeout: float = 600.0) -> RunResult:
    command = [os.fspath(part) for part in argv]
    start = time.perf_counter_ns()
    process = subprocess.Popen(
        command, cwd=None if cwd is None else str(cwd), env=env,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    end = time.perf_counter_ns()
    peak_ws, peak_commit = _peak_memory(process._handle)  # type: ignore[attr-defined]
    return RunResult(command, process.returncode, stdout, stderr,
                     start, end, peak_ws, peak_commit)


def qpc_to_perf_ns(qpc: int, freq: int) -> int:
    """Convert a child's raw QueryPerformanceCounter value to the parent's
    ``time.perf_counter_ns`` timeline (CPython uses the same QPC source)."""
    return qpc * 1_000_000_000 // freq


def msvc_environment() -> dict[str, str]:
    """Environment with the VS2022 x64 C toolchain (cl/link/ml64) on PATH."""
    env = dict(os.environ)
    if shutil.which("cl.exe", path=env.get("PATH")):
        return env
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.is_file():
        raise BenchError("Visual Studio installer (vswhere.exe) not found")
    root = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False,
    ).stdout.strip().splitlines()
    if not root:
        raise BenchError("Visual Studio x64 C tools are not installed")
    vcvars = Path(root[0]) / "VC/Auxiliary/Build/vcvars64.bat"
    DEFAULT_OUT.mkdir(parents=True, exist_ok=True)
    script = DEFAULT_OUT / "vcvars_dump.bat"
    script.write_text(f'@call "{vcvars}" >nul 2>&1\r\n@set\r\n', encoding="ascii")
    dumped = subprocess.run(
        ["cmd.exe", "/d", "/c", str(script)],
        capture_output=True, text=True, check=False,
    )
    for line in dumped.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key.upper()] = value   # os.environ copies are upper-cased
    if not shutil.which("cl.exe", path=env.get("PATH")):
        raise BenchError("vcvars64.bat did not put cl.exe on PATH")
    return env


def check_call(argv: Sequence[str | os.PathLike[str]], *, cwd: Path | None = None,
               env: dict[str, str] | None = None) -> str:
    command = [os.fspath(part) for part in argv]
    if env is not None and os.path.basename(command[0]) == command[0]:
        # CreateProcess searches the *parent's* PATH; honour the child env.
        command[0] = shutil.which(command[0], path=env.get("PATH")) or command[0]
    completed = subprocess.run(
        command,
        cwd=None if cwd is None else str(cwd), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace", check=False,
    )
    if completed.returncode != 0:
        raise BenchError(
            f"command failed ({completed.returncode}): {' '.join(map(str, argv))}\n"
            + completed.stdout[-4000:]
        )
    return completed.stdout


def python_exe() -> str:
    return sys.executable


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def interleaved(labels: Iterable[str], rounds: int) -> list[str]:
    """ABAB... order so slow drift on the host affects every variant equally."""
    names = list(labels)
    return [name for _ in range(rounds) for name in names]
