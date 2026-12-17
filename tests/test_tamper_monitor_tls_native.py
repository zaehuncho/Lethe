"""The tamper monitor's threads must stay invisible to the program's TLS.

The monitor reads hardware breakpoints on a private one-thread pool. The stub
asked Windows for that thread (SetThreadpoolThreadMinimum) before the
program's TLS callbacks went live, but Windows creates it asynchronously:
under CPU load it arrived after them, and the program's TLS callback saw a
thread attach for a thread it never created. The sample EXE checks exactly
that (one process attach, one thread attach and detach for the thread it
starts) and exited 45 in 74 of 80 loaded runs. antidbg_hwbp_pool_prewarm now
waits for the pool worker before protected TLS activates, and the TLS
dispatch skips it.

Opt-in with the other native runtime stress lanes::

    $env:LETHE_RUN_NATIVE_RUNTIME_STRESS = "1"
    $env:LETHE_NATIVE_STUB_PATH = "<stub>"
    $env:LETHE_NATIVE_SAMPLE_EXE = "tests/build/sample_exe.exe"
"""
from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_STDOUT = "Lethe sample_exe: tls=105 caught=-1"
RUNS = int(os.environ.get("LETHE_TLS_LOAD_RUNS", "40"))

pytestmark = [
    pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only"),
    pytest.mark.skipif(os.environ.get("LETHE_RUN_NATIVE_RUNTIME_STRESS") != "1",
                       reason="opt-in: set LETHE_RUN_NATIVE_RUNTIME_STRESS=1"),
    pytest.mark.skipif(not os.environ.get("LETHE_NATIVE_STUB_PATH")
                       or not os.environ.get("LETHE_NATIVE_SAMPLE_EXE"),
                       reason="set LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE"),
]

_BURNER = (
    "import time\n"
    "deadline = time.time() + %r\n"
    "x = 0\n"
    "while time.time() < deadline:\n"
    "    for _ in range(100000):\n"
    "        x = (x * 1103515245 + 12345) & 0xFFFFFFFF\n"
)


@contextlib.contextmanager
def _saturated_cpu(seconds: float):
    cores = os.cpu_count() or 1
    command = [sys.executable, "-c", _BURNER % float(seconds)]
    burners = [subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL) for _ in range(cores)]
    try:
        time.sleep(0.5)
        yield
    finally:
        for burner in burners:
            burner.kill()


@pytest.mark.parametrize("options", [
    ("--tamper-monitor",),
    ("--tamper-monitor", "--anti-debug", "on", "--memory-guard"),
], ids=["tamper_monitor", "tamper_monitor_with_guard_and_anti_debug"])
def test_program_tls_never_sees_a_monitor_thread_under_load(tmp_path: Path, options) -> None:
    stub = Path(os.environ["LETHE_NATIVE_STUB_PATH"])
    sample = Path(os.environ["LETHE_NATIVE_SAMPLE_EXE"])
    packed = tmp_path / "sample.packed.exe"
    packing = subprocess.run(
        [sys.executable, str(ROOT / "lethe.py"), str(sample), str(packed),
         "--stub-path", str(stub), *options],
        cwd=str(ROOT), capture_output=True, text=True, timeout=600, check=False)
    assert packing.returncode == 0, packing.stdout + packing.stderr

    results: dict[int, int] = {}
    wrong_output = []
    with _saturated_cpu(RUNS * 2.0 + 60):
        for _ in range(RUNS):
            run = subprocess.run([str(packed)], cwd=str(tmp_path), capture_output=True,
                                 text=True, timeout=60, check=False)
            results[run.returncode] = results.get(run.returncode, 0) + 1
            if run.returncode == 42 and run.stdout.strip() != EXPECTED_STDOUT:
                wrong_output.append(run.stdout)
    # 45 is the sample's own TLS fixture failing: an extra thread attach.
    assert results == {42: RUNS}, results
    assert not wrong_output, wrong_output[:2]
