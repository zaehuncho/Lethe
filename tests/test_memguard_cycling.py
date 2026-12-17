"""Structural checks for memguard cooperative page-cycling sweep.

See ``docs/MEMGUARD_CYCLING_DESIGN.md`` for the implementation plan. These
tests pin the properties the sweep MUST have for correctness: thread
suspension before protection flipping, lock-free owner-word transitions, slew limiter,
Rip quiescence check, shutdown ordering. The native soak harness that runs
the sweep against a real packed binary is tracked as a follow-up (requires
rebuilding the full stub-dep tree in a side CMakeLists); the structural
assertions here are the pre-flight gate that catches regressions in the
sweep's design-level invariants without the native-build cost.
"""

from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MEMGUARD = ROOT / "stub" / "src" / "memguard.c"
STUB_HOOKS = ROOT / "stub" / "src" / "stub_hooks.h"


def _memguard() -> str:
    return MEMGUARD.read_text(encoding="utf-8")


def _hooks() -> str:
    return STUB_HOOKS.read_text(encoding="utf-8")


def _function_body(source: str, name: str) -> str:
    """Extract the body of a function by its declaration prefix.

    Searches for ``name`` and then advances to the first ``{`` that is NOT
    terminated by ``;`` on the same construct (skipping forward declarations
    and comments). Matches on the DEFINITION, not any earlier reference.
    """
    offset = 0
    while True:
        start = source.index(name, offset)
        brace = source.index("{", start)
        semi = source.find(";", start, brace)
        if semi == -1:
            break
        offset = brace + 1
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : pos]
    raise AssertionError(f"unterminated function {name}")


# ---- API surface ------------------------------------------------------------


def test_sweep_api_decls_are_in_stub_hooks() -> None:
    hooks = _hooks()
    assert "MEMGUARD_SWEEP_DEFAULT" in hooks
    assert "MEMGUARD_SWEEP_SOAK" in hooks
    assert "memguard_evict_idle_cooperative(uint32_t ms_threshold, uint32_t mode)" in hooks


def test_sweep_mode_constants_match_implementation() -> None:
    hooks = _hooks()
    assert "#define MEMGUARD_SWEEP_DEFAULT  0u" in hooks
    assert "#define MEMGUARD_SWEEP_SOAK     1u" in hooks


# ---- GuardPage last_touch stamping -----------------------------------------


def test_guardpage_carries_last_touch_timestamp() -> None:
    source = _memguard()
    # Match the field inside the GuardPage struct declaration.
    guardpage = re.search(
        r"typedef struct GuardPage\s*\{([^}]+)\}\s*GuardPage",
        source,
        re.DOTALL,
    )
    assert guardpage is not None
    body = guardpage.group(1)
    assert "volatile LONG64 last_touch" in body, (
        "GuardPage must carry a volatile LONG64 last_touch for the sweep "
        "to pick idle candidates."
    )


def test_veh_activation_sites_stamp_last_touch_atomically() -> None:
    source = _memguard()
    activate = _function_body(source, "mg_activate_page(")
    decrypt = _function_body(source, "mg_decrypt_section(")
    # mg_activate_page sets PG_ACTIVE and must stamp.
    assert "g->state = PG_ACTIVE;" in activate
    assert "InterlockedExchange64" in activate
    assert "&g->last_touch" in activate
    # mg_decrypt_section sets PG_ACTIVE on the faulting page and must stamp.
    assert "ga->state = PG_ACTIVE;" in decrypt
    assert "InterlockedExchange64" in decrypt
    assert "&ga->last_touch" in decrypt


# ---- MemGuardCtx worker state ----------------------------------------------


def test_memguard_ctx_carries_sweep_worker_state() -> None:
    source = _memguard()
    ctx_struct = re.search(
        r"typedef struct MemGuardCtx\s*\{(.+?)\}\s*MemGuardCtx",
        source,
        re.DOTALL,
    )
    assert ctx_struct is not None
    body = ctx_struct.group(1)
    assert "HANDLE           sweep_worker" in body
    assert "HANDLE           sweep_stop_event" in body
    assert "volatile LONG    sweep_worker_running" in body


# ---- Sweep inner correctness ------------------------------------------------


def test_sweep_takes_no_lock_the_fault_handler_uses() -> None:
    """RR-5: the sweep never holds anything the fault handler blocks on. The
    soft phase is lock-free (compare-exchange on the page state, then a claim
    check); keys are derived BEFORE the owner word is taken (key_scatter takes
    an SRW lock a frozen thread could own); the owner word is taken, the world
    frozen, pages parked, the world thawed and the word released, in that
    order. Callers must not be inside the guard."""
    source = _memguard()
    assert "CRITICAL_SECTION" not in source
    assert "EnterCriticalSection" not in source
    body = _function_body(source, "memguard_evict_idle_cooperative(")
    assert "mg_sweep_inner(ctx, ms_threshold)" in body
    inner = _function_body(source, "mg_sweep_inner(")
    soften = inner.index("InterlockedCompareExchange(&g->state, PG_TRANSITION, PG_ACTIVE)")
    keys = inner.index("mg_key_page(master, salt")
    own = inner.index("mg_own_acquire(tid, &mine)")
    freeze = inner.index("mg_freeze(&fz, &mine)")
    park = inner.index("mg_park_plain_page(ctx, gp,")
    thaw = inner.index("mg_thaw(fz, &mine)")
    release = inner.index("mg_own_release(mine)")
    assert soften < keys < own < freeze < park < thaw < release


def test_sweep_inner_suspends_before_protection_flipping() -> None:
    # The freeze primitive orders: enumerate (which suspends and reads each
    # Rip) -> enter the FROZEN phase -> walk again -> check parked threads;
    # the sweep re-arms only between mg_freeze and mg_thaw, and mg_thaw is
    # where every suspended thread is resumed.
    source = _memguard()
    one = _function_body(source, "static int mg_freeze_one(")
    assert one.index("g_nt.suspend(e->h, &prev)") < one.index(
        "g_nt.get_context(e->h, &fz->cx)")
    freeze = _function_body(source, "static int mg_freeze(")
    enum = freeze.index("mg_enumerate_other_threads(fz, *mine, self)")
    frozen = freeze.index("InterlockedCompareExchange64(&g_op, frozen, *mine)")
    again = freeze.index("mg_enumerate_other_threads(fz, frozen, self)")
    parked = freeze.index("mg_denied_all_parked(fz)")
    assert enum < frozen < again < parked
    body = _function_body(source, "mg_sweep_inner(")
    frozen = body.index("mg_freeze(&fz, &mine)")
    park = body.index("mg_park_plain_page(ctx, gp,")
    resume = body.index("mg_thaw(fz, &mine)")
    assert frozen < park < resume, (
        f"sweep phase ordering is invalid: freeze={frozen}, park={park}, "
        f"thaw={resume}")
    thaw = _function_body(source, "static void mg_thaw(")
    assert "mg_freeze_release(fz)" in thaw
    release = _function_body(source, "static void mg_freeze_release(")
    assert "g_nt.resume(e->h, &prev)" in release


def test_sweep_inner_uses_slew_limiter() -> None:
    source = _memguard()
    assert "mg_sweep_slew_cap" in source
    slew = _function_body(source, "mg_sweep_slew_cap(")
    assert "cap = total_pages / 10u" in slew
    assert "cap < 1u" in slew  # floor at 1
    assert "cap > 64u" in slew  # ceiling at 64


def test_sweep_inner_checks_rip_against_page_extent() -> None:
    source = _memguard()
    body = _function_body(source, "mg_sweep_inner(")
    # Range check must use [va, va+size): rip >= lo && rip < hi.
    assert "rip >= lo && rip < hi" in body
    # Unknown-Rip sentinel must cover the page (defensive).
    assert "(ULONG_PTR)-1" in body


def test_sweep_inner_skips_candidates_that_raced_the_veh() -> None:
    source = _memguard()
    body = _function_body(source, "mg_sweep_inner(")
    # After the candidate list is built the sweep re-checks state == PG_ACTIVE
    # inside the per-page loop: the VEH could have transitioned the page out
    # of PG_ACTIVE between candidate selection and the actual re-arm.
    assert body.count("state != PG_ACTIVE") >= 1 or body.count("state == PG_ACTIVE") >= 1
    # Candidate rebuild step is explicit.
    assert "if (g->state != PG_ACTIVE)" in body


def test_sweep_inner_reuses_mg_park_plain_page_for_rearm() -> None:
    """mg_park_plain_page already does RW -> XOR -> NOACCESS with PG_TRANSITION
    + PG_FAILED semantics. Reusing it keeps every page transition on the single
    audited path and prevents the sweep from inventing a divergent re-arm."""
    source = _memguard()
    body = _function_body(source, "mg_sweep_inner(")
    assert "mg_park_plain_page(ctx, gp, ctx->sweep_keys[k])" in body


def test_sweep_inner_resets_last_touch_after_rearm() -> None:
    source = _memguard()
    body = _function_body(source, "mg_sweep_inner(")
    # When a page is successfully re-armed, last_touch is cleared so a future
    # activation starts a fresh clock (otherwise the next sweep could re-arm
    # immediately on a stale timestamp).
    assert "InterlockedExchange64((volatile LONG64 *)&g->last_touch, 0)" in body


def test_sweep_resumes_and_closes_every_handle() -> None:
    source = _memguard()
    body = _function_body(source, "static void mg_freeze_release(")
    # Every thread THIS freeze suspended is resumed exactly once (and only
    # those: a failed suspend must never decrement another owner's suspend
    # count; a successor that took the word over may have released some
    # already); every opened handle is closed.
    assert ("InterlockedCompareExchange(&e->state, MG_TS_NONE,\n"
            "                                       MG_TS_SUSPENDED) == MG_TS_SUSPENDED"
            in body)
    assert "g_nt.resume(e->h, &prev)" in body
    assert "g_nt.close(e->h)" in body
    one = _function_body(source, "static int mg_freeze_one(")
    assert "MG_TS_SUSPENDED" in one
    # A thread that cannot be suspended is not skipped: it is recorded and
    # the freeze is refused unless it is parked inside the guard.
    assert "e->kind = MG_TK_DENIED;" in one
    assert "if (rc == 0 && !mg_denied_all_parked(fz))" in _function_body(
        source, "static int mg_freeze(")


# ---- Soak worker ------------------------------------------------------------


def test_soak_worker_uses_jittered_waitforsingleobject() -> None:
    source = _memguard()
    body = _function_body(source, "mg_sweep_worker(")
    assert "WaitForSingleObjectEx(ctx->sweep_stop_event" in body
    assert "mg_sweep_jittered_interval" in body
    # Clean exit on stop event signal.
    assert "WAIT_OBJECT_0" in body


def test_jittered_interval_falls_back_on_csprng_failure() -> None:
    source = _memguard()
    body = _function_body(source, "mg_sweep_jittered_interval(")
    assert "crypto_csprng" in body
    # Fallback path returns the unjittered interval.
    assert "return (DWORD)interval_ms" in body


def test_soak_startup_is_idempotent() -> None:
    source = _memguard()
    body = _function_body(source, "memguard_evict_idle_cooperative(")
    assert "mg_start_sweeper(" in body
    # CAS on sweep_worker_running returns 0 (no-op) if a worker already runs.
    start = _function_body(source, "static int mg_start_sweeper(")
    assert "InterlockedCompareExchange(&ctx->sweep_worker_running, 1, 0)" in start


def test_soak_env_var_parses_without_crt() -> None:
    source = _memguard()
    body = _function_body(source, "memguard_evict_idle_cooperative(")
    parser = _function_body(source, "static uint32_t mg_env_interval_ms(")
    # The env-var name is a per-pack marker value, not a literal; env_name[0]==0
    # disables the override entirely.
    assert "g_lethe_markers.env_name[0] == 0" in parser
    assert "GetEnvironmentVariableA(env_name" in parser
    assert "c < '0' || c > '9'" in parser
    # The soak API rejects short intervals (< 100 ms).
    assert "v >= 100u" in body


def test_zero_threshold_is_refused() -> None:
    source = _memguard()
    body = _function_body(source, "memguard_evict_idle_cooperative(")
    # A zero threshold would cause every active page to re-arm every sweep;
    # explicitly rejected.
    assert "ms_threshold == 0" in body


# ---- Shutdown ordering ------------------------------------------------------


def test_shutdown_signals_worker_before_removing_veh() -> None:
    """memguard_shutdown runs under the loader lock when called from
    release_dll_runtime, so the worker join is a BOUNDED wait (not INFINITE)
    and the worker's own loop checks g_ctx to exit on its own if the wait
    times out. Order: signal -> bounded wait -> close worker handle -> close
    stop event -> remove VEH -> null g_ctx -> free region."""
    source = _memguard()
    body = _function_body(source, "memguard_shutdown(")
    stop = body.index("SetEvent(ctx->sweep_stop_event)")
    wait = body.index("WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE)")
    close_worker = body.index("CloseHandle(ctx->sweep_worker)")
    veh_remove = body.index("RemoveVectoredExceptionHandler(ctx->veh)")
    free_region = body.index("mg_free_region(ctx)")
    g_ctx_null = body.index("g_ctx = NULL")
    assert stop < wait < close_worker < veh_remove < g_ctx_null < free_region, (
        f"shutdown ordering is invalid: "
        f"stop={stop}, wait={wait}, close_worker={close_worker}, "
        f"veh_remove={veh_remove}, g_ctx_null={g_ctx_null}, "
        f"free_region={free_region}"
    )


def test_shutdown_closes_stop_event_after_worker_handle() -> None:
    source = _memguard()
    body = _function_body(source, "memguard_shutdown(")
    close_worker = body.index("CloseHandle(ctx->sweep_worker)")
    close_event = body.index("CloseHandle(ctx->sweep_stop_event)")
    assert close_worker < close_event


def test_shutdown_wait_is_bounded_not_infinite() -> None:
    """A WaitForSingleObject with INFINITE from DllMain is a loader-lock
    deadlock bug. The bounded alertable wait is the only shape allowed.
    (The ``INFINITE`` identifier may appear in prose; what matters is that
    no API call passes it as a timeout.)"""
    source = _memguard()
    body = _function_body(source, "memguard_shutdown(")
    assert ", INFINITE)" not in body
    assert "WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE)" in body


# ---- Thread enumeration ----------------------------------------------------


def test_enumeration_filters_current_thread_and_other_processes() -> None:
    source = _memguard()
    nt = _function_body(source, "static int mg_walk_round_nt(")
    # Self is recognised by thread id, or by object identity when the id
    # cannot be read.
    assert "tid == self_tid" in nt
    assert "g_nt.compare(next, MG_SELF_THREAD) == 0" in nt
    th = _function_body(source, "static int mg_walk_round_toolhelp(")
    assert "GetCurrentProcessId()" in th
    assert "entry.th32OwnerProcessID != process_id" in th
    assert "entry.th32ThreadID == current_thread_id" in th
    # RR-51: an id reused by another process's thread is rejected.
    assert "GetProcessIdOfThread(th) != process_id" in th


def test_enumeration_requests_suspend_and_context_access_rights() -> None:
    source = _memguard()
    nt = _function_body(source, "static int mg_walk_round_nt(")
    # RR-15: MAXIMUM_ALLOWED returns every thread the process can open at
    # all, so a thread whose DACL denies suspend access is seen, not skipped.
    assert "MAXIMUM_ALLOWED" in nt
    th = _function_body(source, "static int mg_walk_round_toolhelp(")
    assert "THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT" in th


def test_enumeration_cleans_up_on_oom() -> None:
    """OOM mid-grow must refuse the freeze and release every handle collected
    so far; no process heap is used (a frozen thread may own its lock)."""
    source = _memguard()
    assert "HeapAlloc" not in source
    assert "GetProcessHeap" not in source
    nt = _function_body(source, "static int mg_walk_round_nt(")
    assert "e = mg_freeze_add(fz, next, tid);\n        if (!e) {\n            rc = -1;" in nt
    freeze = _function_body(source, "static int mg_freeze(")
    assert "mg_freeze_release(fz);" in freeze
    # The per-process walk is used whenever it exists; Toolhelp is the fallback.
    enum = _function_body(source, "static int mg_enumerate_other_threads(")
    assert enum.index("mg_walk_round_nt(") < enum.index("mg_walk_round_toolhelp(")


# ---- Design-doc alignment --------------------------------------------------


def test_design_doc_rejects_approach_b_still_cited() -> None:
    """Approach B (downgrade-then-encrypt) is explicitly rejected in the design
    doc. If someone ever lands a code path that only VirtualProtects to
    PAGE_READONLY (0x02) instead of going through the SuspendThread cooperative
    path, this test flags it. The current sweep uses mg_park_plain_page which
    goes RW -> XOR -> NOACCESS, never READONLY-first."""
    source = _memguard()
    body = _function_body(source, "mg_sweep_inner(")
    # The sweep must not reach for PAGE_READONLY directly.
    assert "PAGE_READONLY" not in body
