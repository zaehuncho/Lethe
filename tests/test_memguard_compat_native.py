"""Memory guard vs. how real applications behave (native, opt-in).

Packs the first-party fixture in ``tests/memguard_compat_fixture.py`` with
``--memory-guard`` and with ``--memory-guard --memory-guard-evict`` and
requires exactly the unpacked program's results for:

* program vectored exception handlers registered first and last, and a
  vectored continue handler, handling access violations the program causes on
  purpose (lazy-commit read faults, write faults on read-only pages,
  PAGE_GUARD hits) -- and no guard fault ever reaching a program handler;
* a thread that registers and removes a first VEH/VCH in a loop while other
  threads fault guarded pages;
* SetUnhandledExceptionFilter: a filter that repairs faults on threads with no
  handler, and a crash-reporter filter that reads the faulting instruction,
  writes a minidump (dbghelp, in process) and ends the process;
* SEH (__try/__except, __finally run by unwind, filters returning
  EXCEPTION_CONTINUE_EXECUTION) and C++ try/catch (rethrow, RAII, exception_ptr)
  across code in different guarded sections;
* a JIT: RW allocation, code written, flipped to RX and executed, with
  RtlAddFunctionTable unwind data so an exception raised in guarded code unwinds
  through the JIT frame; W^X re-patching;
* threads started by a C++ static initialiser and by a TLS callback, late
  threads (CreateThread, _beginthreadex, CREATE_SUSPENDED, ExitThread from a
  guarded page), thread-pool callbacks, fibers with FLS callbacks;
* a longer concurrent stress run mixing all of the above while the eviction
  sweep re-arms pages every ~100 ms.

Opt-in: LETHE_RUN_NATIVE_MEMGUARD_COMPAT=1. The stub comes from
LETHE_NATIVE_STUB_PATH (else LETHE_MEMGUARD_SOAK_STUB, else it is built).
LETHE_MEMGUARD_COMPAT_STRESS_ITERS sets the stress length (default 12000 per
thread, 8 threads, two passes; about 15 s per pass on the development machine).
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from tests import memguard_compat_fixture as cf
from tests import memguard_native_fixture as fx
from packer.variance import Variance

_GATE = "LETHE_RUN_NATIVE_MEMGUARD_COMPAT"

_MODES = {
    "guard": {"memory_guard": True},
    "evict": {"memory_guard": True, "memory_guard_evict": True},
}
_IDLE_MS = "100"     # sweep every ~100 ms: soft after 300 ms idle, re-encrypted ~100 ms later


def test_fixture_source_is_complete() -> None:
    """Runs everywhere: the generated program has every scenario wired up."""
    src = cf.fixture_source()
    assert "@@" not in src
    for section in (".xa1", ".xa2", ".xa3", ".xa4", ".xb1", ".xc1", ".xc2", ".xd1",
                    ".xd2", ".xd3", ".xe1", ".xe2", ".xe3", ".xe4", ".xf1", ".xf2",
                    ".xg1", ".xg2", ".xh1", ".xh2", ".xj1", ".xj2", ".xp1", ".xp2"):
        assert f'code_seg(push, "{section}")' in src, section
    for api in ("AddVectoredExceptionHandler(1", "AddVectoredExceptionHandler(0",
                "AddVectoredContinueHandler", "SetUnhandledExceptionFilter",
                "MiniDumpWriteDump", "RtlAddFunctionTable", "CreateFiber", "FlsAlloc",
                "TrySubmitThreadpoolCallback", "QueueUserWorkItem", "_beginthreadex",
                ".CRT$XLB"):
        assert api in src, api
    assert len(cf.COUNTERS) <= 16


@pytest.fixture(scope="module")
def native(tmp_path_factory: pytest.TempPathFactory) -> dict:
    if os.name != "nt":
        pytest.skip("native loader is Windows-only")
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to run the native memory-guard compatibility tests")
    if not fx.toolchain_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    if fx.live_session_running():
        pytest.skip("a live timing-sensitive session is running on this machine")
    work = tmp_path_factory.mktemp("mgcompat")
    override = (os.environ.get("LETHE_NATIVE_STUB_PATH")
                or os.environ.get("LETHE_MEMGUARD_SOAK_STUB"))
    stub = Path(override) if override else fx.build_stub(work)
    assert stub.is_file(), stub
    source = cf.build_fixture(work)
    packed = {}
    for mode, options in _MODES.items():
        out = work / f"compat_{mode}.exe"
        # The sweep-interval override is read from an environment variable
        # whose name is drawn per pack (marker variance), not from
        # LETHE_MEMGUARD_IDLE_MS: pack with a known variance and set its name.
        variance = Variance.generate()
        fx.pack(source, stub, out, variance=variance, **options)
        packed[mode] = out
        _IDLE_ENV[out] = variance.env_name.split(b"\0", 1)[0].decode("ascii")
    return {"work": work, "source": source, "packed": packed}


_IDLE_ENV: dict = {}


def _env(exe: Path | None = None) -> dict:
    env = fx.env_with()
    if exe is not None and exe in _IDLE_ENV:
        env[_IDLE_ENV[exe]] = _IDLE_MS
    return env


def _run(exe: Path, script: list[str], timeout: float = 300) -> list[str]:
    proc = fx.FixtureProcess(exe, env=_env(exe))
    try:
        out = [proc.command(c, timeout=timeout) for c in script]
        assert proc.quit() == 0
        return out
    finally:
        proc.kill()


def _with_counters(script: list[str]) -> list[str]:
    return script + [f"counter {k}" for k in sorted(cf.COUNTERS.values())] + ["hsum"]


def _counters(out: list[str]) -> dict:
    tail = out[-(len(cf.COUNTERS) + 1):-1]
    names = sorted(cf.COUNTERS, key=cf.COUNTERS.get)
    return {name: int(v, 16) for name, v in zip(names, tail)}


# Each scenario runs twice with an idle gap between, so under eviction the
# second pass faults re-armed pages back in from inside the same handlers.
_SCENARIOS = {
    "veh": ["veh 24 1", "veh 32 6"],
    "vehchurn": ["vehchurn 40 6"],
    "uef": ["uef 24 1", "uef 24 6"],
    "seh": ["seh 24 1", "seh 24 6"],
    "cxx": ["cxx 40 1", "cxx 40 6"],
    "jit": ["jit 24 1", "jit 24 6"],
    "threads": ["early", "late 40 4", "pool 60", "pool 96"],
    "fiber": ["fiber 32 1", "fiber 48 4"],
}


def _scenario_script(name: str) -> list[str]:
    first = _SCENARIOS[name]
    again = [c for c in first if c != "early"]
    return _with_counters(first + ["sleep 700"] + again)


_MUST_BE_ZERO = ("first_image_av", "last_image_av", "vch_image_av", "churn_image_av")
_MUST_COUNT = {
    "veh": ("first_repair", "last_readonly", "last_guard_page", "vch_own"),
    "uef": ("uef_repair",),
    "seh": ("seh_repair", "finally_runs"),
    "cxx": ("dtors",),
    "fiber": ("fls_callbacks", "dtors"),
}


@pytest.mark.parametrize("mode", sorted(_MODES))
@pytest.mark.parametrize("scenario", sorted(_SCENARIOS))
def test_scenario_matches_unprotected_program(native: dict, scenario: str, mode: str) -> None:
    script = _scenario_script(scenario)
    expected = _run(native["source"], script)
    counters = _counters(expected)
    for name in _MUST_BE_ZERO:
        assert counters[name] == 0, (name, counters)
    for name in _MUST_COUNT.get(scenario, ()):
        assert counters[name] > 0, (name, counters)
    results = expected[:-(len(cf.COUNTERS) + 1)]
    assert all(v not in ("0000bad0", "0000bad1", "ffffffff") for v in results), expected
    # A handler the program registers FIRST heads the chain until the guard
    # re-registers ahead of it; a guarded-page fault dispatched in that window
    # is shown to it before the guard resolves it (documented residual,
    # docs/MEMGUARD_COMPATIBILITY.md). Only the churn scenario registers in a
    # loop while other threads fault, so only its counter may differ.
    masked = script.index(f"counter {cf.COUNTERS['churn_image_av']}")
    for _ in range(2):
        got = _run(native["packed"][mode], script)
        if scenario == "vehchurn":
            print(f"\n{mode}: churn handler shown {int(got[masked], 16)} guarded faults")
            got[masked] = expected[masked]
        assert got == expected, (scenario, mode, list(zip(script, expected, got)))


def _crash(exe: Path, mode_bits: int, dump: Path | None) -> tuple[int, list[str], bool]:
    env = _env(exe)
    if dump is not None:
        env["LETHE_COMPAT_DUMP"] = str(dump)
        if dump.exists():
            dump.unlink()
    done = subprocess.run([str(exe)], cwd=str(exe.parent), input=f"crash {mode_bits}\n".encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                          timeout=120, check=False)
    lines = [ln.strip() for ln in done.stdout.decode("ascii", "replace").splitlines()
             if ln.strip() and not ln.startswith("READY")]
    dumped = dump is not None and dump.is_file() and dump.stat().st_size > 0
    return done.returncode & 0xFFFFFFFF, lines, dumped


@pytest.mark.parametrize("mode", sorted(_MODES))
@pytest.mark.parametrize("bits", [0, 1, 2, 3], ids=["main", "worker", "main+dump", "worker+dump"])
def test_crash_reporter_filter_matches_unprotected_program(native: dict, mode: str,
                                                           bits: int) -> None:
    dump = native["work"] / f"crash_{mode}_{bits}.dmp" if bits & 2 else None
    expected = _crash(native["source"], bits, dump)
    assert expected[0] == 0xC0000005, expected
    assert expected[1][0].startswith("CRASH c0000005 "), expected
    assert expected[1][0].split()[2].endswith("1"), expected   # inside crash_now
    if bits & 2:
        assert expected[1][1] == "DUMP 00000001" and expected[2], expected
    for _ in range(3):
        assert _crash(native["packed"][mode], bits, dump) == expected


def _stress_iters() -> int:
    return int(os.environ.get("LETHE_MEMGUARD_COMPAT_STRESS_ITERS", "12000"))


def _resident_pages(pid: int, original) -> set:
    """RVAs of the program's code pages that are readable right now."""
    from tools import dump_probe
    with dump_probe.RemoteProcess(pid) as rp:
        base = rp.modules()[0][0]
        return {s.rva + off
                for s in original.sections if s.executable
                for off in range(0, max(s.virtual_size, 1), 0x1000)
                if rp.read(base + s.rva + off, 16) is not None}


def _rearm_cycles(samples: list[set]) -> int:
    """Pages that were readable, then unreadable, then readable again across
    consecutive samples (each such return counts once). A page that only
    becomes readable for the first time is not a return."""
    seen: set = set()
    prev: set | None = None
    cycles = 0
    for cur in samples:
        if prev is not None:
            cycles += len((cur - prev) & seen)
        seen |= cur
        prev = cur
    return cycles


def test_rearm_cycles_counts_only_returns() -> None:
    """Runs everywhere: first-time residency is not a re-arm cycle."""
    assert _rearm_cycles([]) == 0
    assert _rearm_cycles([{1}, {1, 2, 3}, {1, 2, 3, 4}]) == 0
    assert _rearm_cycles([{1, 2}, {2}, {1, 2}, {2}, {1}]) == 2
    assert _rearm_cycles([{1}, set(), set(), {1, 5}]) == 1


@pytest.mark.parametrize("mode", sorted(_MODES))
def test_concurrent_stress_matches_unprotected_program(native: dict, mode: str) -> None:
    """All scenarios mixed on 8 threads; two passes with an idle gap so under
    eviction the second pass re-faults pages the sweep re-encrypted.

    The pass/fail evidence for eviction is taken at fixed points, not from a
    timed sample: the readable code pages right after pass 1, after 1.5 s
    idle, and right after the pass-2 stress command. Under eviction the idle
    gap must re-arm pages that pass 1 left readable, and pass 2 must fault at
    least one of them back in (with output identical to the unpacked program).
    Without eviction nothing may leave residency.

    During pass 1 the readable pages are also sampled every 250 ms; the number
    of pages seen coming back after being re-armed while the threads run is
    reported (a lower bound that varies a lot between runs) and only required
    to be non-zero under eviction / zero without it."""
    from tools import dump_probe
    stress = f"stress {_stress_iters()} 8"
    script_a = ["early", stress]
    script_b = _with_counters([stress, "late 20 4", "pool 64"])
    expected = _run(native["source"], script_a + script_b)
    counters = _counters(expected)
    for name in _MUST_BE_ZERO:
        assert counters[name] == 0, (name, counters)
    original = dump_probe.parse_pe(native["source"].read_bytes())
    import threading
    proc = fx.FixtureProcess(native["packed"][mode], env=_env(native["packed"][mode]))
    samples: list[set] = []
    stop = threading.Event()

    def sample() -> None:
        while not stop.wait(0.25):
            try:
                samples.append(_resident_pages(proc.pid, original))
            except Exception:
                return

    sampler = threading.Thread(target=sample, daemon=True)
    start = time.monotonic()
    try:
        sampler.start()
        got = [proc.command(c, timeout=900) for c in script_a]
        stop.set()
        sampler.join(30)
        after_a = _resident_pages(proc.pid, original)
        plain_a = dump_probe.probe(proc.pid, original, page_key_samples=0).plaintext_pages
        proc.command("sleep 1500")
        idle = _resident_pages(proc.pid, original)
        plain_idle = dump_probe.probe(proc.pid, original, page_key_samples=0).plaintext_pages
        got.append(proc.command(script_b[0], timeout=900))
        after_b = _resident_pages(proc.pid, original)
        got += [proc.command(c, timeout=900) for c in script_b[1:]]
        assert proc.quit() == 0
    finally:
        proc.kill()
    elapsed = time.monotonic() - start
    rearmed = after_a - idle
    refaulted = rearmed & after_b
    cycles = _rearm_cycles(samples)
    sizes = [len(s) for s in samples] or [0]
    print(f"\n{mode}: stress wall {elapsed:.1f}s; readable code pages during pass 1: "
          f"min {min(sizes)} max {max(sizes)} over {len(samples)} samples, "
          f"{cycles} came back after being re-armed (sampled); readable after pass 1 = "
          f"{len(after_a)} (plaintext {plain_a}), after 1.5 s idle = {len(idle)} "
          f"(plaintext {plain_idle}); {len(rearmed)} re-armed by the idle sweep, "
          f"{len(refaulted)} of them faulted back in by pass 2 ({len(after_b)} readable)")
    assert got == expected, list(zip(script_a + script_b, expected, got))
    assert samples
    if mode == "evict":
        assert plain_idle < plain_a, (plain_a, plain_idle)
        assert rearmed, (len(after_a), len(idle))
        assert refaulted, (len(rearmed), len(after_b))
        assert cycles > 0, cycles
    else:
        assert after_a <= idle, sorted(after_a - idle)
        assert idle <= after_b, sorted(idle - after_b)
        assert cycles == 0, cycles
