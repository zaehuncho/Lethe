"""Source and documentation contracts for the runtime-protection fixes from the
runtime red team (RR-4, RR-19, RR-20, RR-40, RR-42, RR-52, RR-53).

The behaviour itself is proven natively in tests/test_tamper_monitor_native.py;
these checks pin the pieces a refactor could silently drop and the documented
limits that must stay stated.
"""
from __future__ import annotations

import re
from pathlib import Path

import lethe

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "stub" / "src"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _struct_body(source: str, name: str) -> str:
    match = re.search(r"typedef struct %s \{(?P<body>.*?)\} %s;" % (name, name),
                      source, re.DOTALL)
    assert match, name
    return match.group("body")


def _code(path: Path) -> str:
    """Source with comments removed, so a doc comment can never satisfy -- or
    violate -- a check that is about code."""
    src = _read(path)
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", src)


# RR-19 -------------------------------------------------------------------

def test_self_integrity_is_keyed_and_its_reference_is_kept_apart() -> None:
    tg = _read(SRC / "tamperguard.c")
    assert "crypto_hkdf_sha256(" in tg
    assert re.search(r"crypto_csprng\(\s*\w+->key", tg)
    ctx = _struct_body(tg, "TamperCtx")
    # The red team found the context by scanning for {image_base, self_base,
    # self_size}; the reference and key must not sit next to those fields.
    assert "self_crc" not in ctx
    assert "ref[" not in ctx and "key[" not in ctx
    state = _struct_body(tg, "TgMacState")
    assert "key[TG_MAC_KEY_LEN]" in state and "ref[TG_MAC_LEN]" in state
    # The worker no longer CRCs the stub (mz_crc32 remains only for the
    # install-time self-test of the memory guard's CRC).
    worker = tg[tg.index("static DWORD WINAPI tg_worker(LPVOID param)\n{"):]
    worker = worker[:worker.index("\n}\n")]
    assert "mz_crc32" not in worker and "tg_crc32" not in worker


def test_only_shutdown_may_stop_the_worker() -> None:
    tg = _read(SRC / "tamperguard.c")
    worker = tg[tg.index("static DWORD WINAPI tg_worker(LPVOID param)\n{"):]
    worker = worker[:worker.index("\n}\n")]
    assert "w == WAIT_OBJECT_0 && g_tg_stopping" in worker
    assert 'tg_fail_closed("tamper monitor stop event signalled")' in worker
    shutdown = tg[tg.index("void tamperguard_shutdown(void)"):]
    assert shutdown.index("InterlockedExchange(&g_tg_stopping, 1)") \
        < shutdown.index("SetEvent(stop_evt)")


def test_fail_closed_runs_once_and_exits_with_the_detection_code() -> None:
    """Two detectors can fire together, and a lifted call that fails because the
    first step revoked the key would fast-fail (0xC0000409) before the exit. One
    thread runs the sequence; the rest wait.

    Since the unification there is exactly ONE implementation of that sequence,
    in failclosed.c, and every detector delegates to it."""
    fc = _read(SRC / "failclosed.c")
    fail = fc[fc.index("__declspec(noreturn) void lethe_fail_closed("):]
    fail = fail[:fail.index("\n}\n")]
    # The atomic is taken before any side effect, so a losing detector cannot
    # wipe twice or re-enter the memory-guard teardown.
    assert fail.index("InterlockedCompareExchange(&g_lf_state, LF_RUNNING, LF_IDLE)") \
        < fail.index("lethe_fail_closed_wipe();")
    assert fail.index("lethe_fail_closed_wipe();") < fail.index("lethe_report_detection(")
    assert fail.index("lethe_report_detection(") < fail.index("memguard_shutdown();")
    assert fail.index("memguard_shutdown();") < fail.index("TerminateProcess(")

    # No DETECTION may end the process on its own. A plain loader failure
    # (ExitProcess(1), or the loader's NTSTATUS for an import that could not
    # be bound) is a different case, and it now waits for a detection already
    # ending the process before exiting, so it cannot race 13 with 1.
    for name in ("stub_main.c", "memguard.c", "tamperguard.c", "antidebug.c"):
        body = _code(SRC / name)
        assert "ExitProcess(LETHE_EXIT_DETECTED)" not in body, name
        assert "TerminateProcess(" not in body, name
    assert fc.count("TerminateProcess(GetCurrentProcess()") == 1
    assert fc.count("__fastfail(FAST_FAIL_FATAL_APP_EXIT)") == 1
    entry = _code(SRC / "stub_main.c")
    assert ("lethe_await_fail_closed_termination();\n"
            "    ExitProcess(status ? status : 1u);") in entry
    assert "lethe_await_fail_closed_termination();\n        ExitProcess(rc);" in entry

    vm = _read(SRC / "daedalus_vm.c")
    result = vm[vm.index("static int dvm_exec_result(int rc, uint64_t env_word)"):]
    result = result[:result.index("\n}\n")]
    # The SHARED flag, not the tamper monitor's: a memory-guard or startup
    # anti-debug detection must give a failing lifted call the same answer.
    assert "lethe_await_fail_closed_termination();" in result
    # A failure under a nonzero environment measurement is the detection
    # itself (keys folded wrong): it ends with 13, not the shim's fast-fail.
    assert result.index("lethe_await_fail_closed_termination();") \
        < result.index("if (env_word != 0)") < result.index("lethe_fail_closed(")
    assert "tamperguard_await_termination" not in _code(SRC / "tamperguard.h")
    for entry in ("int daedalus_vm_exec_x64(", "int daedalus_vm_exec_x64_paged(",
                  "int daedalus_vm_exec_x64_blocks("):
        body = vm[vm.index(entry):]
        body = body[:body.index("\n}\n")]
        assert "return rc;" not in body and "return -1;" not in body.split(
            "dvm_prepare", 1)[1], entry
        assert body.count("dvm_exec_result(") == 2, entry


def test_vm_entry_checks_the_monitor_heartbeat() -> None:
    vm = _read(SRC / "daedalus_vm.c")
    run = vm[vm.index("static int dvm_x64_run("):]
    run = run[:run.index("\n}\n")]
    assert "tamperguard_vm_gate();" in run
    assert run.index("tamperguard_vm_gate();") < run.index("dvm_x64_import(")
    cmake = _read(ROOT / "stub" / "CMakeLists.txt")
    defs = cmake[cmake.index("target_compile_definitions(lethe_stub_x64 PRIVATE"):]
    assert "LETHE_TAMPER_VM_GATE)" in defs[:400]
    tg = _read(SRC / "tamperguard.c")
    gate = tg[tg.index("void tamperguard_vm_gate(void)"):]
    gate = gate[:gate.index("\n}\n")]
    assert "g_tg_beat_ms" in gate and "TG_STALE_MS" in gate
    # Armed before the worker can run, so a worker suspended at creation still
    # goes stale.
    install = tg[tg.index("int tamperguard_install("):]
    assert install.index("InterlockedExchange(&g_tg_armed, 1)") \
        < install.index("ResumeThread(ctx->worker)")


# RR-20 -------------------------------------------------------------------

def test_schedule_check_counts_missed_wakeups() -> None:
    tg = _read(SRC / "tamperguard.c")
    worker = tg[tg.index("static DWORD WINAPI tg_worker(LPVOID param)\n{"):]
    worker = worker[:worker.index("\n}\n")]
    assert "WaitForSingleObject(ctx->stop_evt, TG_SLICE_MS)" in worker
    assert 'tg_fail_closed("tamper monitor schedule frozen")' in worker
    assert "TG_WINDOW_MIN_PERCENT" in worker and "TG_BUSY_PERMILLE" in worker
    gate = tg[tg.index("void tamperguard_vm_gate(void)"):]
    assert "__readgsqword(0x60)" in gate[:gate.index("\n}\n")]


# RR-40 -------------------------------------------------------------------

def test_keyed_check_covers_stub_rdata_but_not_its_iat() -> None:
    """RR-40, narrowed: the keyed check covers the stub's .text and .rdata
    except the IAT, whose span the loader records from the import descriptors
    before antidump clears the import directory. An unrecorded or misplaced
    IAT refuses to arm (fail closed) rather than covering nothing."""
    tg = _code(SRC / "tamperguard.c")
    assert "__imp_CheckRemoteDebuggerPresent" in tg
    create = tg[tg.index("static TgMacState *tg_mac_create("):]
    create = create[:create.index("\n}\n")]
    assert "stub_text_rva" in create
    assert "tg_readonly_section_of(" in create
    assert "g_tg_iat_hi <= g_tg_iat_lo" in create
    assert "anchor < iat_lo || anchor >= iat_hi" in create
    note = tg[tg.index("void tamperguard_note_stub_imports(const void *image_base)"):]
    note = note[:note.index("\n}\n")]
    assert "IMAGE_DIRECTORY_ENTRY_IMPORT" in note
    assert "TG_IAT_MAX_DESCRIPTORS" in note and "TG_IAT_MAX_SLOTS" in note
    # The arrays must form one block, so the exclusion cannot swallow other
    # read-only data.
    assert "hi - lo > 8u * (slots + count)" in note
    loader = _code(SRC / "pe_loader.c")
    note_at = loader.index("tamperguard_note_stub_imports(image_base);")
    assert note_at < loader.index("antidump_erase_headers(image_base, cpi->is_dll)")
    assert "void tamperguard_note_stub_imports(const void *image_base);" in _read(
        SRC / "stub_hooks.h")


def test_tamper_monitor_coverage_is_stated() -> None:
    parser = lethe.build_parser()
    action = next(a for a in parser._actions if "--tamper-monitor" in a.option_strings)
    for phrase in ("import table", "does not cover the program's own code",
                   "code 13"):
        assert phrase in action.help
    assert "VM-page" not in action.help
    readme = _read(ROOT / "README.md")
    assert "| `--tamper-monitor` |" in readme
    status = _read(ROOT / "docs" / "STATUS.md")
    assert "| Tamper monitor |" in status


# RR-42 -------------------------------------------------------------------

def test_loader_heap_flag_checks_are_gone() -> None:
    ad = _read(SRC / "antidebug.c")
    assert "check_ntglobalflag" not in ad
    assert "check_heap_flags" not in ad
    battery = ad[ad.index("int antidbg_check(void)"):]
    battery = battery[:battery.index("\n}\n")]
    assert "0xBC" not in battery and "NtGlobalFlag" not in battery
    tripwire = ad[ad.index("int antidbg_tripwire_ntgf(void)"):]
    tripwire = tripwire[:tripwire.index("\n}\n")]
    assert "check_debug_port()" in tripwire
    assert "0xBC" not in tripwire


# RR-52 -------------------------------------------------------------------

def test_detection_exit_code_is_distinct_and_documented() -> None:
    hooks = _read(SRC / "stub_hooks.h")
    assert re.search(r"#define\s+LETHE_EXIT_DETECTED\s+13u", hooks)
    entry = _read(SRC / "stub_main.c")
    # The EXE entry no longer calls ExitProcess: it hands the detection to the
    # one shared path, which terminates without running DLL detach or TLS
    # callbacks on the way out.
    assert "lethe_fail_closed(source, LETHE_FC_NORMAL)" in entry
    assert 'exit_detected("anti-debug at start-up")' in entry
    fc = _read(SRC / "failclosed.c")
    assert "(LONG)LETHE_EXIT_DETECTED" in fc and "(UINT)LETHE_EXIT_DETECTED" in fc
    ad = _read(SRC / "antidebug.c")
    assert "OutputDebugStringA(" in ad
    design = _read(ROOT / "docs" / "ANTIDEBUG_DESIGN.md")
    assert "exits with code **13**" in design


# RR-53 / RR-4 ------------------------------------------------------------

def test_dead_checks_and_stale_comments_are_gone() -> None:
    strings = _read(SRC / "daedalus_str_data.h") + _read(ROOT / "daedalus_strenc.py")
    assert "x32dbg.dll" not in strings and "x64dbg.dll" not in strings
    ad = _read(SRC / "antidebug.c")
    assert "attach-after-start is caught by the port/object checks" not in ad
    status = _read(ROOT / "docs" / "STATUS.md")
    assert "GetThreadContext(GetCurrentThread())` calls in `antidebug.c` rely" not in status
    cet = _read(SRC / "cet_wrappers.asm")
    assert "landing pads for the three" in cet and "; Both shims" not in cet


# Fail-closed unification --------------------------------------------------

def test_every_detector_routes_through_the_shared_path() -> None:
    """Four detectors used to end the process four ways. None of them may own a
    termination again: they all hand off to failclosed.c."""
    entry = _read(SRC / "stub_main.c")
    assert "lethe_fail_closed(source, LETHE_FC_NORMAL)" in entry
    assert _code(SRC / "stub_main.c").count("lethe_fail_closed_dll(") == 3, \
        "DLL detections: start-up, unpack, pre-OEP"
    tg = _read(SRC / "tamperguard.c")
    assert "lethe_fail_closed(why, LETHE_FC_NORMAL)" in tg
    mg = _read(SRC / "memguard.c")
    assert 'lethe_fail_closed("memory guard", LETHE_FC_IN_MEMGUARD)' in mg
    # The memory guard skips its own teardown; everyone else runs it.
    fc = _read(SRC / "failclosed.c")
    assert "(flags & LETHE_FC_IN_MEMGUARD) == 0u" in fc


def test_dll_load_failure_never_vetoes_a_termination() -> None:
    """A DLL load failure returns to a host that survives, so a terminating
    detector must be able to take the word over (it may otherwise park
    forever), and the load failure must not clear a termination's word."""
    fc = _read(SRC / "failclosed.c")
    assert re.search(r"#define\s+LF_DLL\s+2\b", fc)
    fail = fc[fc.index("__declspec(noreturn) void lethe_fail_closed("):]
    fail = fail[:fail.index("\n}\n")]
    assert "== LF_DLL" in fail and "LF_RUNNING, LF_DLL" in fail
    dll = fc[fc.index("int lethe_fail_closed_dll("):]
    dll = dll[:dll.index("\n}\n")]
    assert "InterlockedCompareExchange(&g_lf_state, LF_DLL, LF_IDLE)" in dll
    # Cleared only if this load failure still owns it.
    assert "InterlockedCompareExchange(&g_lf_state, LF_IDLE, LF_DLL)" in dll
    engaged = fc[fc.index("int lethe_fail_closed_engaged(void)"):]
    engaged = engaged[:engaged.index("\n}\n")]
    assert "== LF_RUNNING" in engaged


def test_timing_gates_are_device_relative_not_absolute() -> None:
    """A guest that traps rdtsc, or a machine throttling under load, used to
    look exactly like a single-stepping debugger. The gates now weigh a
    measured device floor and refuse to fire on a device that has no signal."""
    ad = _read(SRC / "antidebug.c")
    assert "tsc_pair_floor()" in ad
    for name in ("static int check_rdtsc_timing(void)",
                 "static int check_rdtsc_api_timing(void)",
                 "int antidbg_tripwire_rdtsc(void)"):
        body = ad[ad.index(name):]
        body = body[:body.index("\n}\n")]
        assert "rdtsc_limit(tsc_pair_floor()" in body, name
        assert "limit == 0" in body, name
    limit = ad[ad.index("static uint64_t rdtsc_limit("):]
    limit = limit[:limit.index("\n}\n")]
    # Unmeasurable device -> 0 -> the gate never fires.
    assert "if (floor >= RDTSC_UNMEASURABLE)" in limit
    assert "return 0;" in limit


def test_schedule_and_heartbeat_relax_under_load() -> None:
    """Killing a paying user's launch on a busy laptop is worse than missing a
    debugger: a starved window only counts when the machine was idle, and the
    heartbeat deadline is extended once under pressure."""
    tg = _read(SRC / "tamperguard.c")
    worker = tg[tg.index("static DWORD WINAPI tg_worker(LPVOID param)\n{"):]
    worker = worker[:worker.index("\n}\n")]
    assert "tg_idle_permille(" in worker and "TG_SYSTEM_IDLE_MIN" in worker
    assert "few && busy && !loaded" in worker
    assert "TG_FREEZE_WINDOWS     3u" in tg
    slow = tg[tg.index("__declspec(noinline) static void tg_vm_gate_slow(void)"):]
    slow = slow[:slow.index("\n}\n")]
    assert "TG_REVIVE_LOADED_MULT" in slow and "tg_idle_permille(" in slow
    # A worker thread that has exited stays unambiguous at any load.
    assert 'tg_fail_closed("tamper monitor thread ended")' in slow


def test_docs_state_what_runtime_protection_does_not_stop() -> None:
    design = _read(ROOT / "docs" / "ANTIDEBUG_DESIGN.md")
    assert "cannot be cleared from user mode, so it survives" not in design
    assert "check_debugger_documented()" not in design
    assert "not a barrier to\nsomeone with this repository" in design
    assert "RT-8" in design
    # The load-tolerance trade is a documented limit, not a silent behaviour
    # change: the timing checks give up detections on a busy guest.
    assert "What the timing checks no longer stop" in design
    assert "RDTSC_UNMEASURABLE" in design
    assert "starve the monitor\nwithout tripping it" in design
    status = _read(ROOT / "docs" / "STATUS.md")
    assert "RT-8" in status and "RR-4" in status


def test_runtime_battery_claims_the_shared_flag_before_wiping() -> None:
    """A runtime anti-debug hit must not wipe and return: the window before the
    monitor claims the flag lets a lifted call fast-fail ahead of exit 13."""
    ad = _read(SRC / "antidebug.c")
    battery = ad[ad.index("static int antidbg_run_runtime_battery_impl("):]
    battery = battery[:battery.index("\n}\n")]
    assert 'lethe_fail_closed("anti-debug at runtime", LETHE_FC_NORMAL)' in battery
    assert "wipe_master_key()" not in battery


def test_fail_closed_makes_no_loader_call_when_it_fires() -> None:
    fc = _read(SRC / "failclosed.c")
    body = fc[fc.index("__declspec(noreturn) void lethe_fail_closed("):]
    body = body[:body.index("\n}\n")]
    assert "lf_nt_terminate()" not in body and "GetModuleHandle" not in body
    entry = _read(SRC / "stub_main.c")
    exe = entry[entry.index("void __cdecl StubExeEntryImpl(void)"):]
    assert exe.index("lethe_fail_closed_init();") < exe.index("antidbg_check_extended(")


def test_idle_fraction_ignores_a_failed_sample() -> None:
    tg = _read(SRC / "tamperguard.c")
    idle = tg[tg.index("static uint32_t tg_idle_permille("):]
    idle = idle[:idle.index("\n}\n")]
    assert "!from->ok || !to->ok" in idle
