"""Source-level release contracts for the freestanding Lethe stub.

These checks complement the native round-trip harness.  They deliberately pin
the fail-closed ownership and loader-lock rules that are easy to regress while
refactoring code that cannot be unit-injected without changing the stub ABI.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


PACKER_ROOT = Path(__file__).resolve().parents[1]
STUB_ROOT = PACKER_ROOT / "stub"
SRC = STUB_ROOT / "src"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _function_body(source: str, name: str) -> str:
    """Return a C function body, skipping forward declarations."""
    offset = 0
    while True:
        start = source.index(name, offset)
        brace = source.index("{", start)
        semi = source.find(";", start, brace)
        if semi == -1:
            break
        offset = start + len(name)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : pos]
    raise AssertionError(f"unterminated function {name}")


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.is_file():
        return False
    probe = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False)
    return probe.returncode == 0 and bool(probe.stdout.strip())


def test_cmake_sources_exist_and_rng_dependency_is_loader_resolved() -> None:
    """The CSPRNG must be resolved before packed DLL DllMain, from a KnownDLL.

    The stub's imports become the packed EXE's, so they may name only KnownDLLs
    (red-team RR-3): kernel32 and bcryptprimitives (ProcessPrng). bcrypt.dll is
    not a KnownDLL and is bound at run time from System32 (KR2 path only)."""
    cmake = _read(STUB_ROOT / "CMakeLists.txt")
    listed_sources = re.findall(r"\bsrc/[A-Za-z0-9_.-]+\.(?:c|asm)\b", cmake)

    assert listed_sources
    assert all((STUB_ROOT / source).is_file() for source in listed_sources)
    assert "src/stub_junk_imports.c" not in listed_sources
    assert "src/bcrypt_dyn.c" not in listed_sources

    link = re.search(
        r"target_link_libraries\s*\(\s*lethe_stub_x64\s+PRIVATE([^)]*)\)",
        cmake,
        re.DOTALL,
    )
    assert link, "expected target_link_libraries(lethe_stub_x64 PRIVATE ...)"
    linked = [token.strip('"') for token in link.group(1).split()]
    assert "kernel32" in linked
    assert "bcrypt" not in [token.lower() for token in linked]
    assert "${_lethe_prng_lib}" in linked
    assert (STUB_ROOT / "src" / "bcryptprimitives.def").is_file()
    assert "LETHE_CSPRNG_STATIC_PROCESS_PRNG" in cmake

    compiled = "\n".join(
        _read(STUB_ROOT / source)
        for source in listed_sources
        if source.endswith(".c")
    )
    # No source may pull bcrypt in through a link pragma either.
    assert not re.search(
        r'#pragma\s+comment\s*\(\s*lib\s*,\s*"bcrypt',
        compiled,
        re.IGNORECASE,
    )

    # Entropy is a static ProcessPrng import so the OS resolves the dependency
    # before a protected DLL enters DllMain. Decrypt/hash primitives remain local.
    crypto = _read(SRC / "crypto.c")
    assert "bcrypt_dyn_init" not in compiled
    assert "p_BCrypt" not in compiled
    assert "int crypto_csprng(" in crypto
    assert "BCryptGenRandom(" not in crypto
    assert "#include <bcrypt.h>" not in crypto
    static_branch = crypto[crypto.index("#ifdef LETHE_CSPRNG_STATIC_PROCESS_PRNG"):
                           crypto.index("#else", crypto.index(
                               "#ifdef LETHE_CSPRNG_STATIC_PROCESS_PRNG"))]
    assert "__declspec(dllimport) BOOL WINAPI ProcessPrng(" in static_branch
    assert "LoadLibrary" not in static_branch
    assert "GetProcAddress" not in static_branch


def test_memguard_relocation_recipe_is_staged_fail_closed() -> None:
    header = _read(SRC / "stub_hooks.h")
    guard = _read(SRC / "memguard.c")
    loader = _read(SRC / "pe_loader.c")

    assert re.search(r"\bint\s+memguard_set_relocs\s*\(", header)
    assert "if (!s_pending_reloc_blob)\n        return 1;" in guard
    assert "memguard_discard_pending_relocs();" in guard
    assert "if (memguard_set_relocs(" in loader
    assert "if (memguard_install(image_base, cpi, secs) != 0)" in loader
    assert "mg_ok = 1;" in loader
    assert "memguard_discard_pending_relocs();" in loader


def test_memguard_request_never_downgrades_to_eager_plaintext() -> None:
    loader = _read(SRC / "pe_loader.c")
    install = loader[loader.index("/* 10. Mandatory authenticated memguard install."):
                     loader.index("/* Memguard and authenticated VM pages")]

    assert "RELOC_FILTER_NONEXEC" in loader
    assert re.search(
        r"mg_want\s*\?\s*RELOC_FILTER_NONEXEC\s*:\s*RELOC_FILTER_ALL",
        loader,
    )
    assert "decrypt_section(" not in install
    assert "goto fail;" in install


def test_paged_vm_owns_scattered_key_until_module_teardown() -> None:
    loader = _read(SRC / "pe_loader.c")
    entry = _read(SRC / "stub_main.c")

    assert "LETHE_FLAG_PAGED_DVM" in loader
    assert re.search(
        r"if\s*\(!mg_ok\s*&&\s*!\(cpi->flags\s*&\s*"
        r"LETHE_FLAG_PAGED_DVM\)\)\s*key_scatter_destroy\(\);",
        loader,
    )
    assert "release_dll_runtime(hInst, reason, reserved);" in entry
    cleanup = entry[entry.index("static void release_dll_runtime("):
                    entry.index("void __cdecl StubExeEntryImpl(void)")]
    assert "key_scatter_destroy();" in cleanup
    assert re.search(r"fail:.*?key_scatter_destroy\(\);", loader, re.DOTALL)


def test_tls_roundtrip_fixture_exercises_a_new_worker_thread() -> None:
    sample = _read(PACKER_ROOT / "tests" / "sample" / "sample_dll.c")
    host = _read(PACKER_ROOT / "tests" / "sample" / "host.c")

    assert "__declspec(thread)" in sample
    assert "sample_dll_tls_value" in sample
    assert 'allocate(".xreloc")' in sample
    assert "CreateThread" in host
    assert "TLS main=%u worker=%u" in host


def test_tls_capacity_matches_between_builder_and_stub() -> None:
    payload = _read(PACKER_ROOT / "packer" / "payload.py")
    anchor = _read(SRC / "tls_anchor.h")

    py_capacity = re.search(r"^STUB_TLS_CAPACITY\s*=\s*(\d+)", payload, re.MULTILINE)
    c_capacity = re.search(
        r"^#define\s+ORION_STUB_TLS_CAPACITY\s+(\d+)u?",
        anchor,
        re.MULTILINE,
    )
    assert py_capacity and c_capacity
    assert int(py_capacity.group(1)) == int(c_capacity.group(1)) == 4096
    assert "tls_total_size > STUB_TLS_CAPACITY" in payload


def test_oversize_tls_template_is_rejected_before_assembly() -> None:
    sys.path.insert(0, str(PACKER_ROOT))
    try:
        from packer import payload
    finally:
        sys.path.pop(0)

    parsed = SimpleNamespace(
        sections=[],
        imports=[],
        tls=SimpleNamespace(
            index_rva=0x100,
            raw_start_rva=0x200,
            raw_end_rva=0x200 + payload.STUB_TLS_CAPACITY + 1,
            zero_fill=0,
            callback_rvas=[],
        ),
        reloc_blob=b"",
        pdata_count=0,
        oep_rva=0,
        is_dll=True,
        image_base=0x180000000,
        size_of_image=0x1000,
        pdata_rva=0,
        rsrc_rva=0,
        rsrc_bytes=b"",
    )
    with pytest.raises(ValueError, match="TLS template is 4097 bytes"):
        payload.build_payload(parsed, SimpleNamespace())


def test_memguard_dll_does_not_join_a_worker_from_dllmain() -> None:
    """memguard_shutdown may be called from release_dll_runtime (DLL
    PROCESS_DETACH) under the Windows loader lock. An INFINITE join of a
    worker thread from DllMain is a classic deadlock antipattern. The
    opt-in cooperative-sweep worker is allowed, but its shutdown MUST use
    a bounded wait (``WaitForSingleObjectEx(..., 500, FALSE)``) so the
    detach completes even if the worker is momentarily blocked, and the
    worker's loop MUST check ``g_ctx`` on each iteration so it exits on
    its own after the shutdown nulls the context."""
    guard = _read(SRC / "memguard.c")

    # Rejected primitive name from the unsafe re-encryption design.
    assert "reenc_thread" not in guard

    # The only CreateThread is the opt-in sweep worker — exactly one, inside
    # memguard_evict_idle_cooperative, which hosts call explicitly (NEVER
    # from DllMain).
    assert guard.count("CreateThread(") == 1
    assert "mg_sweep_worker" in guard

    # Infinite joins are banned (would deadlock under loader lock); only the
    # bounded alertable wait is permitted.
    assert "WaitForSingleObject(ctx->sweep_worker, INFINITE)" not in guard
    assert "WaitForSingleObject(ctx->sweep_worker, " not in guard
    assert "WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE)" in guard


@pytest.mark.parametrize("option", ["memory_guard", "process_hardening"])
def test_payload_rejects_dll_process_global_options(option) -> None:
    sys.path.insert(0, str(PACKER_ROOT))
    try:
        from packer import payload
    finally:
        sys.path.pop(0)

    parsed = SimpleNamespace(is_dll=True, requires_paged_vm=False)
    with pytest.raises(ValueError, match="DLL|DLLs"):
        payload.build_payload(parsed, SimpleNamespace(**{option: True}))


def test_packed_dll_does_not_mutate_process_wide_loader_policy() -> None:
    antidump = _read(SRC / "antidump.c")
    loader = _read(SRC / "pe_loader.c")

    early = re.search(
        r"int\s+antidump_harden_early\s*\(int\s+is_dll\)\s*\{(?P<body>.*?)\n\}",
        antidump,
        re.DOTALL,
    )
    assert early
    body = early.group("body")
    assert re.search(r"if\s*\(is_dll\)\s*return\s+1\s*;", body)
    assert "harden_process_mitigations() != 0" in body
    assert "return harden_dll_search_order();" in body
    assert "cpi->flags & LETHE_FLAG_PROCESS_HARDENING" in loader
    assert "antidump_harden_early(cpi->is_dll) != 0" in loader
    assert "LETHE_FLAG_MEMGUARD |" in loader
    assert "LETHE_FLAG_PROCESS_HARDENING)))" in loader


def test_dll_antidebug_detection_returns_failure_without_killing_host() -> None:
    antidebug = _read(SRC / "antidebug.c")
    loader = _read(SRC / "pe_loader.c")
    entry = _read(SRC / "stub_main.c")

    tripwire_region = antidebug[antidebug.index("/* Tripwire 1:"):
                                antidebug.index("int antidbg_check(void)")]
    assert "ExitProcess(" not in tripwire_region
    for name in ("peb", "ntgf", "rdtsc", "hwbp"):
        assert f"int antidbg_tripwire_{name}(void)" in antidebug
    assert "ExitProcess(" not in loader
    # The DLL path reports the detection (OutputDebugString only, red-team
    # RR-52) and refuses the load; it never exits the host. Since the
    # unification it reaches the host-safe variant of the shared fail-closed
    # sequence, which wipes and reports but returns instead of terminating.
    assert re.search(
        r"if \(antidebug_on && antidbg_tripwire_rdtsc\(\)\)\s*\{\s*"
        r"\(void\)lethe_fail_closed_dll\([^;]*\);\s*"
        r"return FALSE;",
        entry,
    )
    fc = _read(SRC / "failclosed.c")
    dll = fc[fc.index("int lethe_fail_closed_dll("):]
    dll = dll[:dll.index("\n}\n")]
    for forbidden in ("TerminateProcess(", "ExitProcess(", "__fastfail(",
                      "Sleep(INFINITE"):
        assert forbidden not in dll, forbidden


def test_antidebug_never_reads_its_own_thread_context() -> None:
    """GetThreadContext(GetCurrentThread()) is documented-invalid: a thread
    cannot obtain a valid context for itself. DR0-DR3 must be read through the
    suspended cross-thread probe instead."""
    antidebug = _read(SRC / "antidebug.c")
    cet = _read(SRC / "cet_wrappers.asm")

    assert "GetThreadContext(GetCurrentThread()" not in antidebug
    # The only GetThreadContext reads a *target* handle inside the probe path.
    assert "GetThreadContext(thread, &c)" in antidebug
    assert "antidbg_hwbp_probe_thread" in antidebug
    assert "SuspendThread(thread)" in antidebug
    assert "ResumeThread(thread)" in antidebug
    # The probe start routine escapes to the kernel, so it needs the endbr64
    # shim and a CFG call-target registration, both pinned here.
    assert "antidbg_hwbp_probe_thread PROC" in cet
    assert "ad_allow_probe_call_target" in antidebug
    # DLL mode holds the loader lock: start-and-join would deadlock, so the
    # check must stay absent rather than spawn the probe.
    assert "if (is_dll)" in antidebug


def test_tamperguard_heartbeat_readers_use_the_load_tolerant_monitor() -> None:
    """The VM's readers live on the shard-server monitor (docs/VM_REDESIGN.md,
    "Integration with the shard-server monitor"): staleness is past the gate's
    own loaded deadline, and absence or shutdown is no liveness claim."""
    guard = _read(SRC / "tamperguard.c")
    header = _read(SRC / "tamperguard.h")
    assert "uint64_t tamperguard_heartbeat_tick(void);" in header
    assert "int      tamperguard_heartbeat_stale(uint64_t max_interval_ms);" in header
    stale = _function_body(
        guard, "int tamperguard_heartbeat_stale(uint64_t max_interval_ms)")
    assert "TG_STALE_MS" in stale and "TG_REVIVE_LOADED_MULT" in stale
    assert "!g_tg || !g_tg_armed || g_tg_stopping" in stale
    assert "g_tg_beat_ms" in stale


def test_vm_runs_the_monitor_gate_before_measuring_the_environment() -> None:
    vm = _read(SRC / "daedalus_vm.c")
    assert vm.count("vm->env_word = antidbg_env_word();") == 3
    for m in re.finditer(r"vm->env_word = antidbg_env_word\(\);", vm):
        before = vm[max(0, m.start() - 400):m.start()]
        assert "tamperguard_vm_gate();" in before


def test_tamperguard_suspicion_threshold_fails_closed_in_the_worker() -> None:
    guard = _read(SRC / "tamperguard.c")
    header = _read(SRC / "tamperguard.h")
    assert "uint32_t tamperguard_suspicion_add(uint32_t weight);" in header
    assert "int      tamperguard_suspicion_at_threshold(void);" in header
    assert "#define TG_SUSPICION_THRESHOLD 3u" in guard
    worker = _function_body(
        guard, "static DWORD WINAPI tg_worker(LPVOID param)")
    checks = worker.index("tg_run_checks(ctx, tick)")
    threshold = worker.index("tg_suspicion_exceeded()", checks)
    assert 'tg_fail_closed("tamper monitor suspicion threshold")' in worker[threshold:]
    add = _function_body(guard, "uint32_t tamperguard_suspicion_add(uint32_t weight)")
    assert "InterlockedCompareExchange" in add and "0x7FFFFFFF" in add


def test_antidebug_pool_dr_channel_preserves_probe_semantics() -> None:
    antidebug = _read(SRC / "antidebug.c")
    hooks = _read(SRC / "stub_hooks.h")
    guard = _read(SRC / "tamperguard.c")

    for decl in (
        "void antidbg_hwbp_pool_prewarm(void);",
        "int  antidbg_hwbp_check_via_pool(void *target_thread);",
        "int  antidbg_run_runtime_battery_with_pool(uint32_t seed,",
    ):
        assert decl in hooks

    assert "INIT_ONCE_STATIC_INIT" in antidebug
    assert "CreateThreadpool(NULL)" in antidebug
    assert "SetThreadpoolThreadMaximum(pool, 1u)" in antidebug
    assert "SetThreadpoolThreadMinimum(pool, 1u)" in antidebug
    assert "TrySubmitThreadpoolCallback" in antidebug

    callback = _function_body(
        antidebug,
        "static VOID NTAPI ad_hwbp_pool_callback(PTP_CALLBACK_INSTANCE instance,")
    suspend = callback.index("SuspendThread(read->target_thread)")
    context = callback.index("GetThreadContext(read->target_thread, &c)")
    resume = callback.index("ResumeThread(read->target_thread)")
    # A NULL target is prewarm's marker: it only signals that the pool worker
    # exists. A real read signals after the thread is resumed.
    marker = callback.index("if (!read->target_thread)")
    complete = callback.index("SetEvent(read->completion_evt)", resume)
    assert marker < suspend < context < resume < complete
    assert "g_ad_hwbp_pool_tid" in callback
    for field in ("dr0", "dr1", "dr2", "dr3", "dr7"):
        assert f"read->{field}" in callback
    assert "lethe_fail_closed(" in callback
    assert "ANTIDBG_HWBP_SET : ANTIDBG_HWBP_CLEAN" in callback

    check = _function_body(
        antidebug, "int antidbg_hwbp_check_via_pool(HANDLE target_thread)")
    assert check.index("CreateEventW") < check.index(
        "TrySubmitThreadpoolCallback") < check.index(
        "WaitForSingleObject(read.completion_evt, INFINITE)")
    assert "read.state == ANTIDBG_HWBP_SET" in check

    loader = _read(SRC / "pe_loader.c")
    assert loader.index("antidbg_hwbp_pool_prewarm()") < loader.index(
        "/* 8. TLS */")
    assert "antidbg_run_runtime_battery_with_pool(seed, ctx->oep_thread)" in guard


def test_antidebug_syscall_shapes_and_debug_channels_are_wired() -> None:
    antidebug = _read(SRC / "antidebug.c")
    strings = _read(SRC / "daedalus_str_data.h")
    generator = _read(PACKER_ROOT / "daedalus_strenc.py")

    assert '"plain": "NtQueryInformationThread"' in generator
    assert "_vs_nqit" in strings
    assert "PROCESSDEBUGFLAGS_CLASS         0x1Fu" in antidebug

    shape = _function_body(
        antidebug, "static int ad_syscall_stub_shape_valid(const void *stub)")
    for token in ("0xCCu", "0xE9u", "0xFFu", "0x25u",
                  "0x4Cu", "0x8Bu", "0xD1u", "0xB8u"):
        assert token in shape
    stubs = _function_body(
        antidebug, "static int ad_check_ntdll_stub_shape(void)")
    assert "_vs_nqip" in stubs and "_vs_nqit" in stubs

    agree = _function_body(
        antidebug, "static int antidbg_check_debug_channels_agree(void)")
    port = agree.index("PROCESSDEBUGPORT_CLASS")
    obj = agree.index("PROCESSDEBUGOBJECTHANDLE_CLASS")
    flags = agree.index("PROCESSDEBUGFLAGS_CLASS")
    assert port < obj < flags
    assert agree.index("dirty != 0 && clean != 0") < agree.index(
        "every readable channel agrees")

    battery = _function_body(
        antidebug,
        "static int antidbg_run_runtime_battery_impl(uint32_t seed,")
    assert "antidbg_check_debug_channels_agree()" in battery
    assert "ad_check_ntdll_stub_shape()" in battery
    assert "tamperguard_suspicion_add(AD_STUB_SHAPE_SUSPICION_WEIGHT)" in battery
    assert "detected = ad_check_ntdll_stub_shape" not in battery


def test_antidebug_env_word_assigns_and_measures_channels_in_order() -> None:
    """Stage 4 folds a nonzero environment word into VM block keys. Pin the
    stable channel mask, the evaluation order, and the deliberately cheap
    per-entry channel set; expensive or opt-in checks stay out."""
    antidebug = _read(SRC / "antidebug.c")
    header = _read(SRC / "antidebug.h")
    guard_h = _read(SRC / "tamperguard.h")
    guard_c = _read(SRC / "tamperguard.c")

    assert "uint64_t antidbg_env_word(void);" in header
    constants = {
        "ANTIDBG_ENV_PEB_BEING_DEBUGGED":
            "0x0000000000000001ull /* bit 0 */",
        "ANTIDBG_ENV_PEB_NTGLOBALFLAG":
            "0x0000000000000002ull /* bit 1 */",
        "ANTIDBG_ENV_DEBUG_CHANNEL_AGREE":
            "0x0000000000000004ull /* bit 2 */",
        "ANTIDBG_ENV_NTDLL_SYSCALL_SHAPE":
            "0x0000000000000008ull /* bit 3 */",
        "ANTIDBG_ENV_TG_HEARTBEAT_STALE":
            "0x0000000000000010ull /* bit 4 */",
        "ANTIDBG_ENV_TG_SUSPICION_THRESHOLD":
            "0x0000000000000020ull /* bit 5 */",
    }
    for name, value in constants.items():
        assert re.search(
            rf"#define\s+{name}\s+{re.escape(value)}", header)

    body = _function_body(antidebug, "uint64_t antidbg_env_word(void)")
    channels = [
        ("check_being_debugged(peb)", "ANTIDBG_ENV_PEB_BEING_DEBUGGED"),
        ("antidbg_check_debug_channels_agree()",
         "ANTIDBG_ENV_DEBUG_CHANNEL_AGREE"),
        ("tamperguard_heartbeat_stale(0)",
         "ANTIDBG_ENV_TG_HEARTBEAT_STALE"),
        ("tamperguard_suspicion_at_threshold()",
         "ANTIDBG_ENV_TG_SUSPICION_THRESHOLD"),
    ]
    positions = []
    for call, bit_name in channels:
        call_at = body.index(call)
        bit_at = body.index(f"word |= {bit_name}", call_at)
        positions.append(call_at)
        assert call_at < bit_at
    assert positions == sorted(positions)
    assert "return word;" in body
    # Reserved, not folded (docs/VM_REDESIGN.md, integration section).
    assert "word |= ANTIDBG_ENV_PEB_NTGLOBALFLAG" not in body
    assert "word |= ANTIDBG_ENV_NTDLL_SYSCALL_SHAPE" not in body
    assert "check_ntglobalflag" not in antidebug

    # One cheap measurement function only: no quick/full split, no action path,
    # no per-entry allocation/threadpool/timing/profiling battery. Failure to
    # resolve a channel stays inconclusive inside the reused helpers.
    for forbidden in (
        "check_rdtsc_timing", "check_rdtsc_api_timing", "check_qpc_timing",
        "check_timing_crosscheck", "__rdtsc", "QueryPerformanceCounter",
        "antidbg_hwbp_check_via_pool", "TrySubmitThreadpoolCallback",
        "SuspendThread", "ResumeThread", "CreateThreadpool", "CreateEvent",
        "WaitForSingleObject", "check_remote_debugger", "check_heap_flags",
        "check_instrumentation", "check_parent_process", "VirtualAlloc",
        "HeapAlloc", "malloc", "static ", "wipe_master_key",
        "tamperguard_suspicion_add", "TerminateProcess", "ExitProcess",
        "__fastfail",
    ):
        assert forbidden not in body
    for documented in ("timing gates", "DR0-DR3", "parent-process/name",
                       "instrumentation-module", "heap Flags/ForceFlags"):
        assert documented in header

    # Bit 5 consumes the same threshold the worker checks; monitor absence is
    # still 0, and the reader is additive/no-mutating by construction.
    assert "int      tamperguard_suspicion_at_threshold(void);" in guard_h
    reader = _function_body(
        guard_c, "int tamperguard_suspicion_at_threshold(void)")
    assert "if (!g_tg)" in reader and "return 0" in reader
    assert "tg_suspicion_exceeded()" in reader
    assert "tg_suspicion_add" not in reader


@pytest.mark.skipif(os.name != "nt", reason="PEB mutation is Windows-only")
def test_antidebug_env_word_native_self_dirty_channels(tmp_path: Path) -> None:
    """Compile the real antidebug.c, set this process's own PEB debug bytes,
    and prove the measured bits turn on and restore. Tamperguard's guarded
    context is not installed in this harness, so small reader stubs simulate
    the installed-monitor bits without changing worker behavior."""
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")

    harness = tmp_path / "antidebug_env_word_test.c"
    harness.write_text(r'''
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>

#include "antidebug.h"
#include "pack_info.h"

volatile PackInfo g_packinfo;
static int g_fake_heartbeat_stale;
static int g_fake_suspicion_threshold;

DWORD WINAPI antidbg_hwbp_probe_thread_impl(LPVOID param);
/* The shared fail-closed path (failclosed.c) is not linked into this
 * measurement-only harness: a call would mean a detector fired here. */
void lethe_fail_closed_wipe(void) { }
__declspec(noreturn) void lethe_fail_closed(const char *why, unsigned flags)
{
    (void)why; (void)flags;
    ExitProcess(99);
}
DWORD WINAPI antidbg_hwbp_probe_thread(LPVOID param)
{
    return antidbg_hwbp_probe_thread_impl(param);
}

void key_scatter_invalidate(void)
{
}

uint32_t tamperguard_suspicion_add(uint32_t weight)
{
    (void)weight;
    return 0;
}

int tamperguard_heartbeat_stale(uint64_t max_interval_ms)
{
    (void)max_interval_ms;
    return g_fake_heartbeat_stale;
}

int tamperguard_suspicion_at_threshold(void)
{
    return g_fake_suspicion_threshold;
}

int main(void)
{
    enum { ITERATIONS = 1000 };
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    volatile uint32_t *ntglobal =
        (volatile uint32_t *)(peb + 0x0BCu);
    uint8_t old_debugged = peb[2];
    uint32_t old_ntglobal = *ntglobal;
    uint64_t clean = antidbg_env_word();
    uint64_t peb_dirty;
    uint64_t tg_dirty;
    uint64_t restored;
    LARGE_INTEGER freq, start, end;
    volatile uint64_t sink = 0;
    double ns_per_call;
    int i;

    peb[2] = 1;
    *ntglobal = old_ntglobal | 0x70u;
    peb_dirty = antidbg_env_word();
    peb[2] = old_debugged;
    *ntglobal = old_ntglobal;

    g_fake_heartbeat_stale = 1;
    g_fake_suspicion_threshold = 1;
    tg_dirty = antidbg_env_word();
    g_fake_heartbeat_stale = 0;
    g_fake_suspicion_threshold = 0;
    restored = antidbg_env_word();

    /* BeingDebugged folds; the dirty NtGlobalFlag heap bits must NOT (they
     * outlive a detached debugger and follow heap-debugging settings). */
    if ((peb_dirty & (ANTIDBG_ENV_PEB_BEING_DEBUGGED |
                      ANTIDBG_ENV_PEB_NTGLOBALFLAG)) !=
        ANTIDBG_ENV_PEB_BEING_DEBUGGED) {
        fprintf(stderr, "PEB dirty bits missing: 0x%llx\n",
                (unsigned long long)peb_dirty);
        return 2;
    }
    if ((tg_dirty & (ANTIDBG_ENV_TG_HEARTBEAT_STALE |
                     ANTIDBG_ENV_TG_SUSPICION_THRESHOLD)) !=
        (ANTIDBG_ENV_TG_HEARTBEAT_STALE |
         ANTIDBG_ENV_TG_SUSPICION_THRESHOLD)) {
        fprintf(stderr, "tamperguard dirty bits missing: 0x%llx\n",
                (unsigned long long)tg_dirty);
        return 3;
    }
    if ((restored & (ANTIDBG_ENV_PEB_BEING_DEBUGGED |
                     ANTIDBG_ENV_PEB_NTGLOBALFLAG |
                     ANTIDBG_ENV_TG_HEARTBEAT_STALE |
                     ANTIDBG_ENV_TG_SUSPICION_THRESHOLD)) !=
        (clean & (ANTIDBG_ENV_PEB_BEING_DEBUGGED |
                  ANTIDBG_ENV_PEB_NTGLOBALFLAG |
                  ANTIDBG_ENV_TG_HEARTBEAT_STALE |
                  ANTIDBG_ENV_TG_SUSPICION_THRESHOLD))) {
        fprintf(stderr, "simulated bits failed to restore: 0x%llx\n",
                (unsigned long long)restored);
        return 4;
    }
    if ((peb_dirty & ~0x3full) != 0 ||
        (tg_dirty & ~0x3full) != 0) {
        fprintf(stderr, "unexpected env-word bits\n");
        return 5;
    }

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    for (i = 0; i < ITERATIONS; ++i) {
        sink ^= antidbg_env_word();
    }
    QueryPerformanceCounter(&end);
    ns_per_call = ((double)(end.QuadPart - start.QuadPart) * 1000000000.0) /
                  ((double)freq.QuadPart * (double)ITERATIONS);
    if (ns_per_call >= 500000.0) {
        fprintf(stderr, "env word too slow: %.1f ns/call\n", ns_per_call);
        return 6;
    }

    printf("antidebug env word: PASS clean=0x%llx peb_dirty=0x%llx "
           "tg_dirty=0x%llx peb_bits=0x%llx tg_bits=0x%llx "
           "restored=0x%llx ns_per_call=%.1f sink=0x%llx\n",
           (unsigned long long)clean, (unsigned long long)peb_dirty,
           (unsigned long long)tg_dirty,
           (unsigned long long)(peb_dirty &
               (ANTIDBG_ENV_PEB_BEING_DEBUGGED |
                ANTIDBG_ENV_PEB_NTGLOBALFLAG)),
           (unsigned long long)(tg_dirty &
               (ANTIDBG_ENV_TG_HEARTBEAT_STALE |
                ANTIDBG_ENV_TG_SUSPICION_THRESHOLD)),
           (unsigned long long)restored,
           ns_per_call, (unsigned long long)sink);
    return 0;
}
''', encoding="utf-8")

    antidebug_c = (SRC / "antidebug.c").as_posix()
    src_dir = SRC.as_posix()
    (tmp_path / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(antidebug_env_word_test C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_executable(antidebug_env_word_test
    "{harness.as_posix()}" "{antidebug_c}")
target_include_directories(antidebug_env_word_test PRIVATE "{src_dir}")
target_compile_definitions(antidebug_env_word_test PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(antidebug_env_word_test PRIVATE /W4 /WX /O2 /Gy)
target_link_options(antidebug_env_word_test PRIVATE /OPT:REF /OPT:ICF)
""", encoding="utf-8")

    build = tmp_path / "build"
    for command in (
        ["cmake", "-S", str(tmp_path), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        ["cmake", "--build", str(build), "--config", "Release"],
        [str(build / "Release" / "antidebug_env_word_test.exe")],
    ):
        ran = subprocess.run(command, capture_output=True, text=True,
                             check=False, timeout=120)
        assert ran.returncode == 0, ran.stdout + ran.stderr
    assert "antidebug env word: PASS" in ran.stdout
    assert "peb_bits=0x1" in ran.stdout
    assert "tg_bits=0x30" in ran.stdout


def test_antidump_writes_restore_and_verify_page_protections() -> None:
    antidump = _read(SRC / "antidump.c")
    loader = _read(SRC / "pe_loader.c")

    assert "static int ad_range_has_protection(" in antidump
    assert "#define AD_VIRTUAL_PROTECT VirtualProtect" in antidump
    assert "#define AD_VIRTUAL_QUERY   VirtualQuery" in antidump
    assert "AD_VIRTUAL_QUERY(" in antidump
    assert "mbi.Protect != expected" in antidump
    assert "int antidump_erase_headers(" in antidump
    assert "int antidump_harden(" in antidump
    assert re.search(
        r"if \(!AD_VIRTUAL_PROTECT\(\s*"
        r"image_base, size_of_headers, old_prot, &tmp_prot\)\)\s*return 1;",
        antidump,
    )
    assert re.search(
        r"if \(!AD_VIRTUAL_PROTECT\(\s*"
        r"meta, pi->meta_stored_size, old_prot, &tmp_prot\)\)\s*return 1;",
        antidump,
    )
    assert "if (antidump_erase_headers(image_base, cpi->is_dll) != 0)" in loader
    assert "if (antidump_harden(image_base, cpi) != 0)" in loader
    assert loader.index("antidump_harden(image_base, cpi)") < loader.index(
        "tls_process_attach()")


def test_loader_sensitive_buffers_are_locked_or_startup_fails() -> None:
    loader = _read(SRC / "pe_loader.c")
    run = loader[loader.index("int pe_loader_run("):]
    decrypt = loader[loader.index("static int decrypt_section("):
                     loader.index("static int pl_all_zero(")]

    header = _read(SRC / "lock_quota.h")
    lock = header[header.index("static BOOL lethe_virtual_lock("):
                  header.index("#endif /* LETHE_LOCK_QUOTA_H */")]

    # The helper may only retry after raising the working-set floor on a quota
    # error; every other outcome must surface as a failed lock.
    assert "if (VirtualLock(address, size))" in lock
    assert "if (GetLastError() != ERROR_WORKING_SET_QUOTA)\n        return FALSE;" in lock
    assert ("if (!SetProcessWorkingSetSize(GetCurrentProcess(), new_min, new_max))\n"
            "        return FALSE;") in lock
    assert lock.rstrip().endswith("return VirtualLock(address, size);\n}")
    assert "if (!lethe_virtual_lock(scratch, sd->stored_size))" in decrypt
    assert "VirtualUnlock(scratch, sd->stored_size);" in decrypt
    assert "if (!lethe_virtual_lock(meta_dec, cpi->meta_stored_size))" in run
    assert "if (!lethe_virtual_lock(meta_buf, cpi->meta_uncompressed_size))" in run
    assert "VirtualLock(" not in run.replace("lethe_virtual_lock(", "")
    assert "VirtualUnlock(meta_dec, cpi->meta_stored_size);" in run
    assert "VirtualUnlock(meta_buf, cpi->meta_uncompressed_size);" in run
    assert "if (wipe_stored(base, &secs[i]) != 0)" in run


def test_all_section_descriptors_are_preflighted_before_decryption() -> None:
    loader = _read(SRC / "pe_loader.c")
    validator = loader[loader.index("static int validate_section_desc("):
                       loader.index("static int decrypt_section(")]
    for required in (
        "sd->rva == 0", "sd->virtual_size == 0", "sd->stored_rva == 0",
        "sd->stored_size == 0", "sd->uncompressed_size == 0",
        "sd->uncompressed_size > sd->virtual_size",
        "(uint64_t)sd->rva + sd->virtual_size > target_bound",
        "(uint64_t)sd->stored_rva + sd->stored_size > stored_bound",
    ):
        assert required in validator
    main = loader[loader.index("int pe_loader_run("):]
    preflight = main.index("validate_section_desc(&secs[i]")
    snapshot = main.index("snapshot_preloaded_iat(")
    decrypt = main.index("drc = decrypt_section(")
    assert preflight < snapshot < decrypt


def test_final_section_protection_failure_is_always_fatal() -> None:
    loader = _read(SRC / "pe_loader.c")
    final = loader[loader.index("/* 11. Set every authenticated"):
                   loader.index("DIAG(10);")]
    assert re.search(r"if \(!VirtualProtect\(.*?\)\)\s*goto fail;", final,
                     re.DOTALL)
    assert "non-fatal" not in final


def test_integrity_verification_is_keyed_everywhere() -> None:
    """RR-24/PK-3: unkeyed CRC32 integrity checks are forgeable (patch the
    bytes, repair the linear checksum through dead bytes). Every runtime
    integrity verification in memguard/tamperguard must go through the keyed
    crypto_integrity_mac/verify construction, keyed by a per-boot CSPRNG key
    that lives only inside the locked, guard-page-flanked monitor contexts."""
    guard = _read(SRC / "memguard.c")
    tamper = _read(SRC / "tamperguard.c")
    crypto_c = _read(SRC / "crypto.c")
    crypto_h = _read(SRC / "crypto.h")

    # The construction: SHA256(key16 || len64le || bytes)[0:8], constant-time
    # whole-width compare in verify.
    assert "uint64_t crypto_integrity_mac(const uint8_t key[16]" in crypto_h
    assert "int crypto_integrity_verify(const uint8_t key[16]" in crypto_h
    mac_body = _function_body(
        crypto_c, "uint64_t crypto_integrity_mac(const uint8_t key[16]")
    assert mac_body.index("key, 16") < mac_body.index("lenle, 8")
    assert "crypto_sha256_feed(&s, data, len)" in mac_body
    verify_body = _function_body(
        crypto_c, "int crypto_integrity_verify(const uint8_t key[16]")
    assert "actual ^ expected" in verify_body

    # No unkeyed CRC32 verify survives in either module: the mz_crc32 wrapper
    # helpers are gone entirely, and no crc-named field remains on the page or
    # monitor state.
    assert "mz_crc32" not in guard
    assert "mg_crc32" not in guard
    assert "mz_crc32" not in tamper
    assert "tg_crc32" not in tamper
    assert "self_crc" not in tamper
    assert "->crc" not in guard

    # Memguard keys its pages with truncated HMAC-SHA256 under per-run keys
    # (shard-server design, RR-24): ciphertext tags and plaintext tags.
    assert "uint8_t          pt_mac_key[32];" in guard
    assert "crypto_hmac_sha256_2(mac_key, 32" in guard
    assert "crypto_hmac_sha256_2(ctx->pt_mac_key, 32" in guard

    # Tamperguard's own .text check is keyed and its reference kept apart
    # (pinned in detail by tests/test_tamper_monitor_contracts.py).
    assert "crypto_hkdf_sha256(" in tamper


def test_tamperguard_kat_selftest_is_keyed_and_not_an_integrity_check() -> None:
    """The boot-time vector proves the MAC pipeline computes what the builder
    pinned. It is a crypto sanity check, not an integrity check: the vector
    carries its own per-pack key material (input[0:16] keys the MAC), so no
    fixed key bytes ship in the .text."""
    tamper = _read(SRC / "tamperguard.c")
    header = _read(SRC / "tamperguard.h")
    markers_h = _read(SRC / "markers.h")

    assert "TG_MAC_KAT_INPUT" in header
    assert "TG_MAC_KAT_VALUE" in header
    assert "NOT an integrity check" in header
    kat = _function_body(tamper, "static int tg_mac_kat_passes(void)")
    assert "crypto_integrity_mac(input, input + 16" in kat
    assert "g_lethe_markers.tg_kat" in kat
    assert "uint32_t tg_kat;" in markers_h
    install = _function_body(tamper, "int tamperguard_install(void *image_base,")
    assert install.index("tg_mac_kat_passes()") < install.index("VirtualAlloc")


def test_returning_custom_exe_entry_status_reaches_exitprocess() -> None:
    stub_main = _read(SRC / "stub_main.c")
    build = _read(PACKER_ROOT / "tests" / "build_samples.ps1")
    fixture = _read(PACKER_ROOT / "tests" / "sample" / "return_entry_exe.c")
    assert "typedef uint32_t (__cdecl *ExeEntry_t)(void);" in stub_main
    # The returned status still reaches ExitProcess; it is captured first so a
    # detector ending the process keeps exit code 13.
    assert "uint32_t rc = invoke_exe_oep();" in stub_main
    assert "ExitProcess(rc);" in stub_main
    assert "return 37u;" in fixture
    assert "/NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:return_37" in build


def test_env_word_folds_unconditionally_into_every_indexed_derivation() -> None:
    """Decision 5 wire contract, pinned at the source level: both C envelope
    implementations append u64le(env_word) inside the indexed branch of the
    HKDF info and consume the cache copy at every fault-in derive, with no
    conditional anywhere on the value. The metadata derivation is indexless
    and envless by design -- it authenticates the header before any
    execution decision."""
    for name, cache_type, no_slot in (
        ("bytecode_blocks.c", "DvmBlockCache", "DVM_BLOCK_NO_BLOCK"),
        ("bytecode_pages.c", "DvmPageCache", "DVM_PAGE_NO_CACHE"),
    ):
        source = _read(SRC / name)
        derive = _function_body(source, "static int dvm_derive_material(")
        # The env slot rides inside the indexed branch and only there.
        indexed = derive.index("if (include_index)")
        close = derive.index("}", indexed)
        branch = derive[indexed:close]
        assert "dvm_wr64(info + info_size, env_word);" in branch
        assert "info_size += sizeof(uint64_t);" in branch
        # Nothing in the whole derivation compares or branches on the value.
        assert "if (env_word" not in derive
        assert "env_word ==" not in derive
        # Every fault-in derive consumes the cache copy unconditionally:
        # between the eviction and the derivation the only conditional is
        # the derivation's own error check -- nothing tests the word.
        assert "cache->env_word, material))" in source
        faultin = source.index("cache->env_word, material))")
        evict = source.rindex("dvm_evict(cache);", 0, faultin)
        between = source[evict:faultin].replace("if (!dvm_derive_material", "", 1)
        assert "if" not in between
        header = _read(SRC / name.replace(".c", ".h"))
        assert "uint64_t env_word;" in header


def test_env_word_is_measured_once_per_vm_entry_and_scored_not_branched() -> None:
    """The VM entry measures the environment before the first derivation of
    the run, copies it into the cache the fault-in path reads, and feeds a
    nonzero measurement to the monitor at the documented low-signal weight.
    The only effect on execution is through key material: no return, abort,
    or status depends on the word."""
    vm = _read(SRC / "daedalus_vm.c")
    for prepare in ("dvm_prepare_paged(", "dvm_prepare_blocks("):
        body = _function_body(vm, f"static int {prepare}")
        measure = body.index("vm->env_word = antidbg_env_word();")
        feed = body.index(
            "(void)tamperguard_suspicion_add(DVM_ENV_SUSPICION_WEIGHT);")
        first_derive = body.index("dvm_page_cache_init(") if "paged" in prepare \
            else body.index("dvm_block_cache_init(")
        assert measure < first_derive
        assert measure < feed
        # The cache copy is what the fault-in path consumes, set before any
        # use of the cache.
        cache_field = "page_cache" if "paged" in prepare else "block_cache"
        copy = body.index(f"vm->{cache_field}.env_word = vm->env_word;")
        assert first_derive < copy
        # No conditional control flow depends on the measurement: the word
        # appears in exactly three roles -- measure, feed guard, copy.
        assert "if (vm->env_word != 0)" in body
        assert body.count("env_word") <= 8
    # All three prepare paths measure: the two sealed entries fold it, the
    # flat entry has nothing to bind but still feeds the scoring.
    assert vm.count("vm->env_word = antidbg_env_word();") == 3
    flat = _function_body(vm, "static int dvm_prepare(")
    assert "vm->env_word = antidbg_env_word();" in flat
    assert "block_cache.env_word" not in flat and "page_cache.env_word" not in flat
    # The harness-facing fallback contract: unit vectors are sealed for the
    # zero environment, so the fallback is the constant clean measurement.
    assert "/alternatename:antidbg_env_word=dvm_env_word_unavailable" in vm
    assert "#define DVM_ENV_SUSPICION_WEIGHT 1u" in vm
    layout = _read(PACKER_ROOT / "daedalus" / "vm_layout.py")
    assert '"env_word"' in layout


def test_env_word_fold_python_wire_layout_is_pinned() -> None:
    """The packer side of the wire: u64le(env_word) is the trailing HKDF info
    slot of both indexed derivations, always encoded zero when sealing."""
    pages_src = _read(PACKER_ROOT / "packer" / "bytecode_pages.py")
    assert pages_src.count('struct.pack("<Q", _checked_env_word(env_word))') >= 1
    assert 'struct.pack("<Q", env_word)' in pages_src or \
        'struct.pack("<Q", _checked_env_word(env_word))' in pages_src
    # Both public derivations accept the word and default it to the clean
    # environment zero.
    assert "def derive_page_key_nonce(" in pages_src
    assert "def derive_block_key_nonce(" in pages_src
    for derive in ("derive_page_key_nonce", "derive_block_key_nonce"):
        start = pages_src.index(f"def {derive}(")
        signature = pages_src[start:pages_src.index(")", start)]
        assert "env_word: int = 0" in signature


def test_memguard_exec_transitions_keep_the_cfg_bitmap() -> None:
    """Guard CF + memory guard: every page the guard brings up executable
    uses g_mg_exec_prot, which carries PAGE_TARGETS_NO_UPDATE whenever the
    image has a load config, so decrypt/evict cycles never let the kernel
    rewrite the call-target bitmap the loader registered."""
    mg = _read(SRC / "memguard.c")
    assert "MG_PAGE_SIZE, PAGE_EXECUTE_READ," not in mg
    assert mg.count("MG_PAGE_SIZE, g_mg_exec_prot, &old)") == 3
    install = mg[mg.index("auto_evict = (pi->flags & LETHE_FLAG_MEMGUARD_EVICT) != 0;"):]
    install = install[:install.index("\n\n")]
    assert "if (pi->flags & LETHE_FLAG_LOAD_CONFIG)" in install
    assert "g_mg_exec_prot |= PAGE_TARGETS_NO_UPDATE;" in install
