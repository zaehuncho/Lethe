"""Load-soak gates for the runtime-protection fail-closed path.

Why this module exists
----------------------
Every detection in the stub now ends the process through one shared function
(``stub/src/failclosed.c``). The exit-code race that motivated it appeared in
about 1 run in 8 under full CPU load and never when the packed file ran alone,
so a single unloaded run proves nothing: a passing assertion there is the
absence of a scheduler coincidence, not evidence.

These cases therefore saturate every logical core with a spinner, then:

* run each detection and assert the exit code is still ``LETHE_EXIT_DETECTED``
  (13) on every repeat -- a competing detector or a lifted call failing on the
  revoked key must never replace it with 1 or 0xC0000409; and
* run CLEAN, unattacked packs and assert they never fail closed. That measures
  the false-positive rate directly, which is the number that matters for a
  shipped product: killing a paying user's launch is worse than missing one.

The timing-sensitive checks these stress are the RDTSC gates (device-relative
now, see ``antidebug.c``), the tamper monitor's schedule check (idle-gated) and
the VM heartbeat (extended under load).

Opt-in, because it is slow and it monopolises the machine::

    $env:LETHE_RUN_LOAD_SOAK = "1"
    python -m pytest tests/test_tamper_monitor_load.py -q

Environment knobs: ``LETHE_LOAD_SOAK_ATTACK_RUNS`` (default 6),
``LETHE_LOAD_SOAK_CLEAN_RUNS`` (default 4), ``LETHE_LOAD_SOAK_RUN_MS``
(default 15000 -- long enough to cross the monitor's 3 x 4 s freeze window).
"""
from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests import test_tamper_monitor_native as tmn

pytestmark = [
    pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only"),
    pytest.mark.skipif(os.environ.get("LETHE_RUN_LOAD_SOAK") != "1",
                       reason="opt-in: set LETHE_RUN_LOAD_SOAK=1 (slow, saturates the machine)"),
]

EXIT_DETECTED = tmn.EXIT_DETECTED
EXIT_OK = tmn.EXIT_OK

# A tight integer loop: one saturates one logical core from a separate process,
# so the GIL of the test process is irrelevant.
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
    """Keep every logical core busy for the duration of the block."""
    cores = os.cpu_count() or 1
    cmd = [sys.executable, "-c", _BURNER % float(seconds)]
    procs = [subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) for _ in range(cores)]
    try:
        # Let the burners actually reach their loops before the pack starts.
        time.sleep(0.5)
        yield
    finally:
        for p in procs:
            p.kill()
        for p in procs:
            p.wait()


@pytest.fixture(scope="module")
def packs(tmp_path_factory) -> dict[str, Path]:
    stub = tmn._stub_path()
    pytest.importorskip("iced_x86")
    if not tmn.shutil.which("cmake"):
        pytest.skip("CMake and the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("tg_load")
    host = tmn._build_host(work)
    return {
        "tm": tmn._pack(host, work / "tm.exe", stub, tamper_monitor=True),
        "ad": tmn._pack(host, work / "ad.exe", stub, anti_debug=True),
    }


# ---------------------------------------------------------------------------
# attacks, one closure per detection path

def _suspend(exe: Path):
    def action(proc):
        worker = tmn._remote_handle(proc, tmn._monitor_ctx(proc, exe), tmn._CTX_WORKER)
        assert tmn.k32.SuspendThread(worker) != 0xFFFFFFFF
    return action


def _terminate(exe: Path):
    def action(proc):
        worker = tmn._remote_handle(proc, tmn._monitor_ctx(proc, exe), tmn._CTX_WORKER)
        assert tmn.k32.TerminateThread(worker, 0)
    return action


def _signal(exe: Path):
    def action(proc):
        assert tmn.k32.SetEvent(
            tmn._remote_handle(proc, tmn._monitor_ctx(proc, exe), tmn._CTX_STOP_EVT))
    return action


def _forge(exe: Path):
    srva, _size, text = tmn._stub_text(exe)
    writes = tmn._crc_preserving_patch(text)

    def action(proc):
        base = proc.base()
        for off, data in writes:
            proc.write(base + srva + off, data)
    return action


def _rdata_patch(exe: Path):
    # The stub's .rdata outside its import address table (RR-40: the IAT
    # itself is left to overlays and is no longer an attack path here).
    return tmn._rdata_patch_outside_iat(exe)


# name -> (builder, wait_s). Each entry is a DIFFERENT detection path into the
# one shared fail-closed function.
#
# The monitor attacks wait 30 s because the product's own worst case on a
# loaded machine is ~18.5 s: the heartbeat goes stale at 2.5 s and the VM
# gate's deadline is extended by TG_REVIVE_LOADED_MULT (4 x 4 s) when the
# system is demonstrably busy -- which it is, by construction, in this module.
# A shorter wait would report the harness's patience as a detection failure.
ATTACKS = {
    "suspended_monitor": (_suspend, 30.0),
    "terminated_monitor": (_terminate, 30.0),
    "stop_event_signalled": (_signal, 30.0),
    "crc_preserving_patch": (_forge, 15.0),
    "rdata_patch": (_rdata_patch, 15.0),
}


def _runs(name: str, default: int) -> int:
    return int(os.environ.get(name, str(default)))


@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_detection_exit_code_is_stable_under_load(packs, attack) -> None:
    """The race this pins: under load two detectors can fire at once, and a
    lifted call that fails because the first one revoked its key would
    fast-fail with 0xC0000409 before the detection's TerminateProcess(13).
    Every repeat must still report 13."""
    build, wait_s = ATTACKS[attack]
    repeats = _runs("LETHE_LOAD_SOAK_ATTACK_RUNS", 6)
    action = build(packs["tm"])
    codes: list[int | None] = []
    with _saturated_cpu(seconds=30 + repeats * (wait_s + 4)):
        for _ in range(repeats):
            codes.append(tmn._attack(packs["tm"], action, wait_s=wait_s))
    assert set(codes) == {EXIT_DETECTED}, (attack, codes)


def test_clean_monitor_run_under_load_never_fails_closed(packs) -> None:
    """The false-positive measurement: an unattacked pack on a machine with no
    spare cycles must still exit 42, every time. Before the idle-gated schedule
    check and the extended heartbeat deadline, load alone could kill it."""
    runs = _runs("LETHE_LOAD_SOAK_CLEAN_RUNS", 4)
    run_ms = _runs("LETHE_LOAD_SOAK_RUN_MS", 15000)
    exe = packs["tm"]
    codes: list[int] = []
    with _saturated_cpu(seconds=runs * (run_ms / 1000.0 + 3) + 10):
        for _ in range(runs):
            done = subprocess.run([str(exe)], env=tmn._env(run_ms),
                                  cwd=str(exe.parent), capture_output=True,
                                  timeout=(run_ms / 1000.0) + 60, check=False)
            codes.append(done.returncode)
    assert codes == [EXIT_OK] * runs, codes


def test_clean_antidebug_run_under_load_never_fails_closed(packs) -> None:
    """The RDTSC gates: a guest that traps rdtsc, or a laptop throttling under
    full-core load, used to look exactly like a single-stepping debugger. The
    gate is device-relative now and refuses to fire when it has no signal."""
    runs = _runs("LETHE_LOAD_SOAK_CLEAN_RUNS", 4)
    run_ms = _runs("LETHE_LOAD_SOAK_AD_RUN_MS", 4000)
    exe = packs["ad"]
    codes: list[int] = []
    with _saturated_cpu(seconds=runs * (run_ms / 1000.0 + 2) + 10):
        for _ in range(runs):
            done = subprocess.run([str(exe)], env=tmn._env(run_ms),
                                  cwd=str(exe.parent), capture_output=True,
                                  timeout=(run_ms / 1000.0) + 60, check=False)
            codes.append(done.returncode)
    assert codes == [EXIT_OK] * runs, codes
