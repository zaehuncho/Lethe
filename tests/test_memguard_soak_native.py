"""Native soak / concurrency fixtures for the memory guard's eviction sweep.

These are the three fixtures docs/MEMGUARD_CYCLING_DESIGN.md §3 calls for plus
the compatibility cases the sweep must not break, all against a REAL packed
first-party binary (tests/memguard_native_fixture.py):

* fixture 1  single-threaded hot/idle: idle pages are re-armed, hot code keeps
             running, results stay exact;
* fixture 2  multi-threaded stress: 8 workers over disjoint ranges, thread
             create/exit churn and concurrent data reads of a guarded
             relocated table, all while the sweeper runs every ~150 ms;
* fixture 3  long soak (opt-in separately): mixed workload for
             LETHE_MEMGUARD_SOAK_SECONDS (default 600), resident plaintext must
             stay bounded instead of climbing to every page;
* a first-in-line VEH registered through a GetProcAddress pointer;
* sixteen threads touching a cold section at once (split scratch lock quota);
* the fail-closed freeze scope: an idle thread the process cannot suspend
  makes the next cold-page decrypt exit 13, the same thread without its DACL
  does not;
* ASLR-relocated input; a GuardCF input must still be refused with memguard;
* a /CETCOMPAT input run with user shadow stacks forced ALWAYS_ON;
* a Rust std program (threads, panics unwound through guarded pages);
* integrity binding: a one-byte patch of the stub's own .text from outside, or
  (with anti-debug) a debugger attached after start, makes the next page
  decrypt fail closed, while the unbound / no-anti-debug control runs on;
* anti-debug clean-launch false-positive count under parallel load
  (LETHE_ANTIDEBUG_FP_RUNS, default 100 per variant).

Opt-in: LETHE_RUN_NATIVE_MEMGUARD_SOAK=1 (and LETHE_RUN_NATIVE_MEMGUARD_LONG_SOAK=1
for fixture 3). Set LETHE_MEMGUARD_SOAK_STUB to test a prebuilt stub DLL.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import struct
import time
from pathlib import Path

import pytest

from tools import dump_probe
from tests import memguard_native_fixture as fx

_GATE = "LETHE_RUN_NATIVE_MEMGUARD_SOAK"
_LONG_GATE = "LETHE_RUN_NATIVE_MEMGUARD_LONG_SOAK"

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")


@pytest.fixture(scope="module")
def native(tmp_path_factory: pytest.TempPathFactory) -> dict:
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to run the native memguard soak fixtures")
    if not fx.toolchain_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    if fx.live_session_running():
        pytest.skip("a live timing-sensitive session is running on this machine")
    work = tmp_path_factory.mktemp("mgsoak")
    override = os.environ.get("LETHE_MEMGUARD_SOAK_STUB")
    stub = Path(override) if override else fx.build_stub(work)
    return {"work": work, "stub": stub, "built": {}}


def _fixture(native: dict, **kind: bool) -> Path:
    key = tuple(sorted(kind.items()))
    if key not in native["built"]:
        native["built"][key] = fx.build_fixture(native["work"], **kind)
    return native["built"][key]


def _reference(exe: Path, script: list[str]) -> list[str]:
    proc = fx.FixtureProcess(exe, env=fx.env_with())
    try:
        out = [proc.command(c) for c in script]
        assert proc.quit() == 0
        return out
    finally:
        proc.kill()


def _packed(native: dict, source: Path, name: str, **options) -> Path:
    out = native["work"] / f"{name}.exe"
    if not out.exists():
        fx.pack(source, native["stub"], out, **options)
    return out


_EVICT = {"memory_guard": True, "memory_guard_evict": True}


def _plaintext(pid: int, original: dump_probe.PeImage) -> int:
    return dump_probe.probe(pid, original, page_key_samples=0).plaintext_pages


def _code_pages(original: dump_probe.PeImage) -> int:
    return sum((max(s.virtual_size, 1) + 0xFFF) // 0x1000
               for s in original.sections if s.executable)


# ---- fixture 1 --------------------------------------------------------------


def test_fixture1_single_thread_idle_pages_rearm_and_hot_code_stays_exact(native: dict) -> None:
    source = _fixture(native)
    original = dump_probe.parse_pe(source.read_bytes())
    script = ["work 0 8 300 1"] * 10
    expected = _reference(source, script)
    packed = _packed(native, source, "f1", **_EVICT)
    proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="200"))
    try:
        assert proc.command("work 0 96 2 1")            # activate everything
        full = _plaintext(proc.pid, original)
        got = []
        deadline = time.monotonic() + 10.0
        for command in script:
            got.append(proc.command(command))
            time.sleep(max(0.0, (deadline - time.monotonic()) / 10))
        hot = _plaintext(proc.pid, original)
        time.sleep(2.0)
        idle = _plaintext(proc.pid, original)
        assert proc.quit() == 0
    finally:
        proc.kill()
    assert got == expected
    assert full >= 80, full
    assert hot < full, (hot, full)          # the cold 88 functions were re-armed
    assert idle <= 2, idle                  # nothing runs -> nothing resident


# ---- fixture 2 --------------------------------------------------------------


def _stress_script() -> list[str]:
    script: list[str] = []
    for round_ in range(6):
        for t in range(8):
            lo = (t * 12 + round_ * 5) % 84
            script.append(f"work {lo} {lo + 12} 30 1")
        script.append("work 0 96 6 8")
        script.append("churn 0 96 12")
        script.append("xrelmt 0 600 6 6")
    return script


@pytest.mark.parametrize("variant", ["fixed", "aslr"])
def test_fixture2_multithreaded_sweep_stress_is_exact_and_crash_free(
        native: dict, variant: str) -> None:
    source = _fixture(native, dynamic_base=(variant == "aslr"))
    script = _stress_script()
    expected = _reference(source, script)
    packed = _packed(native, source, f"f2_{variant}", **_EVICT)
    for _ in range(2):
        proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
        try:
            got = [proc.command(c, timeout=300) for c in script]
            assert proc.quit() == 0
        finally:
            proc.kill()
        assert got == expected


_FAST_FAIL = 0xC0000409


@pytest.mark.parametrize("mode", ["guard", "evict"])
def test_cfg_enforced_input_runs_exactly_under_memory_guard(native: dict, mode: str) -> None:
    """A /guard:cf program under the memory guard: the loader registers the
    exact call-target inventory while the guarded pages are PAGE_NOACCESS, and
    the guard's decrypt/evict cycles bring pages up RX without rewriting the
    CFG bitmap. Indirect calls through the relocated .xrel table land on
    guarded (and, with eviction, re-encrypted) pages and must still pass."""
    source = _fixture(native, cfg=True)
    script = (["cfgcall 5 0", "cfgcall 40 0", "xrel 0 600"]
              + _stress_script()[:30] + ["xrel 0 600", "cfgcall 90 0"])
    expected = _reference(source, script)
    assert expected[0] == expected[1] == expected[-1] == "00000001"
    options = {"memory_guard": True} if mode == "guard" else _EVICT
    packed = _packed(native, source, f"cfg_{mode}", **options)
    for _ in range(2):
        proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
        try:
            got = [proc.command(c, timeout=300) for c in script]
            assert proc.quit() == 0
        finally:
            proc.kill()
        assert got == expected


@pytest.mark.parametrize("mode", ["guard", "evict"])
def test_cfg_stays_enforced_under_memory_guard(native: dict, mode: str) -> None:
    """Lifting the refusal must not weaken CFG: the bitmap may not be widened
    by the guard's RX transitions, so an indirect call into the middle of a
    guarded function still fast-fails in the packed program, as in the input.
    The check runs after the target page has been decrypted and, with
    eviction, re-encrypted."""
    source = _fixture(native, cfg=True)
    options = {"memory_guard": True} if mode == "guard" else _EVICT
    packed = _packed(native, source, f"cfg_{mode}", **options)
    for exe in (source, packed):
        proc = fx.FixtureProcess(exe, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
        try:
            proc.command("work 7 8 3 1", timeout=300)   # bring function 7's page up
            proc.command("sleep 600")                  # long enough to be evicted
            proc.command("work 7 8 3 1", timeout=300)
            with pytest.raises(AssertionError):
                proc.command("cfgcall 7 16", timeout=60)
            assert proc.proc.wait(30) == _FAST_FAIL, exe.name
        finally:
            proc.kill()


def test_cetcompat_input_under_eviction_with_shadow_stacks_forced_on(native: dict) -> None:
    """Shadow stacks are forced on at process creation (ALWAYS_ON creation
    policy), so the fixture runs with hardware return-edge checks whether or not
    the machine's default policy enables them; the sweep's suspend/context/
    resume cycle and the guard's fault-resume path must not trip them."""
    source = _fixture(native, cet=True)
    script = ["cet"] + _stress_script()[:20]
    expected_default = _reference(source, script)
    packed = _packed(native, source, "cet_evict", **_EVICT)
    results = {}
    for label, exe in (("input", source), ("packed", packed)):
        proc = fx.FixtureProcess(exe, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"),
                                 mitigation_policy2=fx.CET_SHADOW_STACKS_ALWAYS_ON)
        try:
            results[label] = [proc.command(c, timeout=300) for c in script]
            assert proc.quit() == 0
        finally:
            proc.kill()
    assert results["packed"] == results["input"]
    assert results["input"][1:] == expected_default[1:]
    shadow = int(results["packed"][0], 16)
    print(f"\nProcessUserShadowStackPolicy flags (forced, packed): {shadow:#x}")
    assert shadow & 1, "user shadow stacks were not enforced"


# ---- VEH registered through GetProcAddress ----------------------------------


def test_first_vectored_handler_via_getprocaddress_keeps_guard_first(native: dict) -> None:
    source = _fixture(native)
    script = ["vehgp", "work 40 96 4 4", "work 0 40 4 4", "xrelmt 0 600 2 4"]
    expected = _reference(source, script)
    packed = _packed(native, source, "vehgp", **_EVICT)
    proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
    try:
        got = [proc.command(script[0])]
        time.sleep(1.0)                    # let the sweeper re-arm the handler page
        got += [proc.command(c, timeout=300) for c in script[1:]]
        assert proc.quit() == 0
    finally:
        proc.kill()
    assert got == expected


# ---- concurrent first touch of a cold section -------------------------------------


def test_concurrent_first_touch_of_a_cold_section_is_not_a_lock_quota_failure(
        native: dict) -> None:
    """Sixteen threads fault into the never-touched .xrel section at once.
    Each thread used to lock its own ~90 KiB split scratch outside the owner
    word, exhausting the working-set lock quota (ERROR_WORKING_SET_QUOTA), and
    the guard failed closed in 2 of 8 fresh processes; the fixture-2 stress
    script failed in 12 of 23 runs once the fixture layout changed. Splits are now prepared one at a time and a quota failure while
    another split is in flight waits for it."""
    source = _fixture(native)
    command = "xrelmt 0 600 1 16"
    expected = _reference(source, [command])
    packed = _packed(native, source, "firsttouch", memory_guard=True)
    failures = []
    for run in range(24):
        proc = fx.FixtureProcess(packed, env=fx.env_with())
        try:
            got = proc.command(command, timeout=60)
            rc = proc.quit()
            if [got] != expected or rc != 0:
                failures.append((run, got, rc))
        except AssertionError as exc:
            failures.append((run, str(exc)[:120], proc.proc.poll()))
        finally:
            proc.kill()
    assert not failures, failures


# ---- fail-closed scope of the freeze ---------------------------------------------


def test_idle_unsuspendable_thread_fails_the_next_activation_closed(native: dict) -> None:
    """Pins the documented scope of the fail-closed freeze (design doc §8 item 4,
    README, STATUS, ``--memory-guard`` help). A restricted thread the process
    owns (``idle 1``) is suspended after the guard grants itself the rights,
    so the program runs on. A thread the process cannot take over (``idle 2``,
    an OWNER RIGHTS ACE removes the owner's right to change the DACL) that is
    outside the guard -- here one that only sleeps -- still refuses every
    freeze, so the next decrypt of a cold page exits 13 after ~5 s."""
    source = _fixture(native)
    script = ["idle 0", "idle 1", "work 48 96 1 1"]
    expected = _reference(source, script)          # unpacked: the DACL is harmless
    assert expected[:2] == ["00000001", "00000001"]
    assert _reference(source, ["idle 2", "work 48 96 1 1"]) == expected[1:]
    packed = _packed(native, source, "idlemg", memory_guard=True)

    proc = fx.FixtureProcess(packed, env=fx.env_with())
    try:
        got = [proc.command("idle 0"), proc.command("idle 1"),
               proc.command(script[2], timeout=60)]
        assert proc.quit() == 0
    finally:
        proc.kill()
    assert got == expected

    proc = fx.FixtureProcess(packed, env=fx.env_with())
    try:
        assert proc.command("idle 0") == "00000001"     # warm the command path
        assert proc.command("idle 2") == "00000001"
        assert proc.proc.stdin is not None
        start = time.monotonic()
        proc.proc.stdin.write((script[2] + "\n").encode("ascii"))
        proc.proc.stdin.flush()
        rc = proc.proc.wait(60)
        elapsed = time.monotonic() - start
        assert proc.proc.stdout is not None
        tail = proc.proc.stdout.read()
    finally:
        proc.kill()
    assert rc == 13, (rc, tail)
    assert b"DONE" not in tail, tail
    assert elapsed >= 4.5, elapsed


# ---- integrity binding ---------------------------------------------------------


def _stub_text_padding(packed: Path, stub: Path) -> int:
    """RVA of an int3 padding byte inside the grafted stub's .text. The packer
    writes stub_text_rva to the output's BaseOfCode; the size is the stub DLL's
    .text VirtualSize (the PackInfo magic is per-pack since marker variance, so
    the record is no longer found by a byte search)."""
    blob = packed.read_bytes()
    image = dump_probe.parse_pe(blob)
    e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    rva = struct.unpack_from("<I", blob, e_lfanew + 24 + 0x14)[0]   # BaseOfCode
    stub_text = next(s for s in dump_probe.parse_pe(stub.read_bytes()).sections
                     if s.name.rstrip("\0") == ".text")
    size = stub_text.virtual_size
    sec = next(s for s in image.sections if s.rva <= rva < s.rva + s.virtual_size)
    assert rva + size <= sec.rva + sec.virtual_size
    start = sec.raw_offset + (rva - sec.rva)
    text = blob[start:start + size]
    idx = text.find(b"\xCC\xCC\xCC\xCC")
    assert idx >= 0
    return rva + idx + 1


def _patch_byte(pid: int, address: int, value: int) -> None:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wt.HANDLE
    k32.VirtualProtectEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                     wt.DWORD, ctypes.POINTER(wt.DWORD)]
    k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    h = k32.OpenProcess(0x0008 | 0x0020 | 0x0010 | 0x0400, False, pid)
    assert h
    try:
        old = wt.DWORD(0)
        assert k32.VirtualProtectEx(h, ctypes.c_void_p(address), 1, 0x40, ctypes.byref(old))
        buf = ctypes.c_ubyte(value)
        n = ctypes.c_size_t(0)
        assert k32.WriteProcessMemory(h, ctypes.c_void_p(address), ctypes.byref(buf), 1,
                                      ctypes.byref(n))
        tmp = wt.DWORD(0)
        assert k32.VirtualProtectEx(h, ctypes.c_void_p(address), 1, old.value,
                                    ctypes.byref(tmp))
    finally:
        k32.CloseHandle(h)


@pytest.mark.parametrize("bind", [False, True])
def test_integrity_binding_turns_stub_patch_into_failed_activation(
        native: dict, bind: bool) -> None:
    source = _fixture(native)
    options = dict(_EVICT)
    if bind:
        options["memory_guard_bind"] = True
    packed = _packed(native, source, f"bind_{int(bind)}", **options)
    expected = _reference(source, ["work 0 8 50 1", "work 50 96 3 2"])
    proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
    try:
        assert proc.command("work 0 8 50 1") == expected[0]
        base = dump_probe.RemoteProcess(proc.pid)
        image_base = base.modules()[0][0]
        base.close()
        _patch_byte(proc.pid, image_base + _stub_text_padding(packed, native["stub"]), 0x90)
        if bind:
            with pytest.raises(AssertionError):
                proc.command("work 50 96 3 2", timeout=60)
            assert proc.proc.wait(30) == 13      # ERROR_INVALID_DATA, fail closed
        else:
            assert proc.command("work 50 96 3 2") == expected[1]
            assert proc.quit() == 0
    finally:
        proc.kill()


def _debug_attach(pid: int):
    """Attach as a debugger from a dedicated thread (debug events go to the
    attaching thread), pass every guard fault back to the debuggee, and return
    (detach, thread)."""
    import threading
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.WaitForDebugEvent.argtypes = [ctypes.c_void_p, wt.DWORD]
    k32.ContinueDebugEvent.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD]
    attached = threading.Event()
    stop = threading.Event()
    state = {"ok": False, "exited": False}

    def loop() -> None:
        if not k32.DebugActiveProcess(pid):
            attached.set()
            return
        k32.DebugSetProcessKillOnExit(False)
        state["ok"] = True
        attached.set()
        ev = ctypes.create_string_buffer(256)
        seen_breakpoint = False
        while not stop.is_set():
            if not k32.WaitForDebugEvent(ev, 100):
                continue
            code, epid, etid = struct.unpack_from("<III", ev.raw, 0)
            status = 0x00010002                       # DBG_CONTINUE
            if code == 1:                             # EXCEPTION_DEBUG_EVENT
                exc = struct.unpack_from("<I", ev.raw, 16)[0]
                if exc == 0x80000003 and not seen_breakpoint:
                    seen_breakpoint = True            # attach break-in
                else:
                    status = 0x80010001               # DBG_EXCEPTION_NOT_HANDLED
            elif code == 5:                           # EXIT_PROCESS_DEBUG_EVENT
                state["exited"] = True
                k32.ContinueDebugEvent(epid, etid, status)
                return
            k32.ContinueDebugEvent(epid, etid, status)
        k32.DebugActiveProcessStop(pid)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    attached.wait(10)
    assert state["ok"], "DebugActiveProcess failed"
    return stop, t, state


@pytest.mark.parametrize("anti_debug", [False, True])
def test_debugger_attach_folds_into_page_keys_only_with_anti_debug(
        native: dict, anti_debug: bool) -> None:
    """With --memory-guard-bind and --anti-debug, attaching a debugger after
    startup makes the next page activation derive a wrong key and fail closed;
    there is no branch to patch. Without --anti-debug the attach changes
    nothing."""
    source = _fixture(native)
    options = dict(_EVICT, memory_guard_bind=True, anti_debug=anti_debug)
    packed = _packed(native, source, f"dbgfold_{int(anti_debug)}", **options)
    expected = _reference(source, ["work 0 8 50 1", "work 50 96 3 2"])
    proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="150"))
    stop = None
    try:
        assert proc.command("work 0 8 50 1") == expected[0]
        stop, thread, state = _debug_attach(proc.pid)
        time.sleep(0.5)
        if anti_debug:
            with pytest.raises(AssertionError):
                proc.command("work 50 96 3 2", timeout=60)
            thread.join(30)
            assert state["exited"]
            assert proc.proc.wait(30) == 13      # ERROR_INVALID_DATA, fail closed
        else:
            assert proc.command("work 50 96 3 2") == expected[1]
            stop.set()
            thread.join(30)
            assert proc.quit() == 0
    finally:
        if stop is not None:
            stop.set()
        proc.kill()


def test_anti_debug_clean_launches_never_false_positive(native: dict) -> None:
    """Clean-machine evidence for the anti-debug battery: N launches with
    --anti-debug on (alone, and with the folded memguard binding) while the
    machine is loaded by parallel copies. Any early exit is a false positive."""
    import subprocess
    runs = int(os.environ.get("LETHE_ANTIDEBUG_FP_RUNS", "100"))
    source = _fixture(native)
    expected = _reference(source, ["work 0 4 5 1"])
    variants = {
        "anti_debug": _packed(native, source, "ad_only", anti_debug=True),
        "anti_debug+bind": _packed(native, source, "ad_bind", anti_debug=True,
                                   memory_guard=True, memory_guard_bind=True),
    }
    failures = {k: 0 for k in variants}
    for label, exe in variants.items():
        for start in range(0, runs, 8):
            batch = []
            for _ in range(min(8, runs - start)):      # 8 concurrent = load
                batch.append(subprocess.Popen(
                    [str(exe)], cwd=str(exe.parent), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            for p in batch:
                try:
                    out, _err = p.communicate(b"work 0 4 5 1\nquit\n", timeout=60)
                except subprocess.TimeoutExpired:
                    p.kill()
                    failures[label] += 1
                    continue
                lines = out.decode("ascii", "replace").split()
                if p.returncode != 0 or f"{expected[0]}" not in lines:
                    failures[label] += 1
    print(f"\nanti-debug clean launches: {runs} per variant, failures={failures}")
    assert all(v == 0 for v in failures.values()), failures


_RUST_MAIN = r"""
use std::panic;
use std::thread;
use std::time::Duration;

fn work(seed: u64, n: u64) -> u64 {
    let mut x = seed;
    for i in 0..n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(i ^ (x >> 33));
    }
    x
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    let rounds: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(24);
    let mut acc = 0u64;
    for r in 0..rounds {
        let handles: Vec<_> = (0..8u64)
            .map(|t| {
                thread::spawn(move || {
                    // Unwinding runs landing pads in guarded pages.
                    let res = panic::catch_unwind(|| {
                        if (r + t) % 5 == 0 {
                            panic!("boom");
                        }
                        work(r * 31 + t, 20000)
                    });
                    res.unwrap_or(7)
                })
            })
            .collect();
        for h in handles {
            acc = acc.wrapping_mul(131).wrapping_add(h.join().unwrap());
        }
        // Long pauses let the sweeper soft- and hard-evict between rounds.
        thread::sleep(Duration::from_millis(if r % 4 == 0 { 700 } else { 40 }));
    }
    println!("{:016x}", acc);
}
"""


def test_rust_std_runtime_threads_and_unwinding_under_eviction(native: dict) -> None:
    import shutil
    import subprocess
    cargo = shutil.which("cargo")
    if not cargo:
        pytest.skip("cargo is not installed")
    proj = native["work"] / "rustfx"
    (proj / "src").mkdir(parents=True, exist_ok=True)
    (proj / "Cargo.toml").write_text(
        '[package]\nname = "rustfx"\nversion = "0.1.0"\nedition = "2021"\n'
        '[profile.release]\npanic = "unwind"\n', encoding="ascii")
    (proj / "src" / "main.rs").write_text(_RUST_MAIN, encoding="ascii")
    fx.run_checked([cargo, "build", "--release", "--quiet"], cwd=proj, timeout=900)
    source = proj / "target" / "release" / "rustfx.exe"
    assert source.is_file()

    def run(exe: Path, env: dict) -> str:
        done = subprocess.run([str(exe), "24"], cwd=str(exe.parent), env=env,
                              capture_output=True, timeout=300, check=False)
        assert done.returncode == 0, (exe.name, done.returncode, done.stderr[-400:])
        return done.stdout.decode("ascii").strip()

    expected = run(source, fx.env_with())
    for name, options in (("rust_mg", {"memory_guard": True}), ("rust_evict", _EVICT)):
        packed = _packed(native, source, name, **options)
        for _ in range(2):
            assert run(packed, fx.env_with(LETHE_MEMGUARD_IDLE_MS="100")) == expected, name


# ---- fixture 3 --------------------------------------------------------------


def test_fixture3_long_soak_resident_plaintext_stays_bounded(native: dict) -> None:
    if os.environ.get(_LONG_GATE) != "1":
        pytest.skip(f"set {_LONG_GATE}=1 for the long soak")
    seconds = int(os.environ.get("LETHE_MEMGUARD_SOAK_SECONDS", "600"))
    source = _fixture(native, dynamic_base=True)
    original = dump_probe.parse_pe(source.read_bytes())
    script = _stress_script()
    expected = _reference(source, script)
    packed = _packed(native, source, "f3", **_EVICT)
    samples: list[int] = []
    proc = fx.FixtureProcess(packed, env=fx.env_with(LETHE_MEMGUARD_IDLE_MS="1000"))
    try:
        start = time.monotonic()
        next_sample = start + 30
        rounds = 0
        while time.monotonic() - start < seconds:
            got = [proc.command(c, timeout=300) for c in script]
            assert got == expected
            rounds += 1
            # a quiet gap after each round, like an interactive program
            time.sleep(8)
            if time.monotonic() >= next_sample:
                # Resident plaintext includes idle pages that are NOACCESS but
                # not yet re-encrypted, so read those too.
                r = dump_probe.probe(proc.pid, original, force_read=True,
                                     page_key_samples=0)
                samples.append(r.plaintext_pages + r.force_read_plaintext)
                next_sample += 30
        assert proc.quit() == 0
    finally:
        proc.kill()
    print(f"\nlong soak: {rounds} rounds, plaintext samples = {samples}")
    assert samples
    # Sampled after a quiet gap: the resident set must have decayed well below
    # the whole image on every sample, not ratcheted up to it.
    assert max(samples) < 0.5 * _code_pages(original), samples
