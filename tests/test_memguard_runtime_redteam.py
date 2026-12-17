"""Regression pins for the memory-guard runtime red-team findings (RR-5, RR-15,
RR-16, RR-18, RR-24, RR-28, RR-36, RR-41, RR-50, RR-51).

These are source-level contracts on stub/src/memguard.c: each one fails on the
pre-fix source and holds after it. The behaviour itself was checked with the
red-team reproductions (suspend-deadlock, freeze races, re-entrant hook, page
forge, program page traps); the native soak fixtures in
tests/test_memguard_soak_native.py keep exercising the sweep end to end.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "stub" / "src"


def _memguard() -> str:
    return (SRC / "memguard.c").read_text(encoding="utf-8")


def _body(source: str, name: str) -> str:
    start = source.index(name)
    brace = source.index("{", start)
    depth = 0
    for offset in range(brace, len(source)):
        if source[offset] == "{":
            depth += 1
        elif source[offset] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1:offset]
    raise AssertionError(f"unterminated function {name}")


# ---- RR-5: no lock a suspended thread can hold -------------------------------


def test_rr5_fault_handler_takes_no_lock_a_suspended_thread_can_own() -> None:
    """A program that suspends a thread while it is inside the guard must not
    deadlock every later fault. The guard keeps no critical section; the owner
    word is taken by compare-exchange and taken over from an owner that has
    been suspended (or died) for MG_STEAL_MS while not frozen."""
    mg = _memguard()
    assert "CRITICAL_SECTION" not in mg
    assert "EnterCriticalSection" not in mg
    assert "TryEnterCriticalSection" not in mg
    acquire = _body(mg, "static int mg_own_acquire(")
    assert "InterlockedCompareExchange64(&g_op, w, 0) == 0" in acquire
    assert "mg_owner_stalled(MG_OP_TID(cur), &dead)" in acquire
    assert "now - stall_at >= MG_STEAL_MS" in acquire
    assert "InterlockedCompareExchange64(&g_op, w, cur) == cur" in acquire
    assert "mg_adopt_stolen(cur, dead)" in acquire
    # A frozen owner is never taken over (everything else is suspended, so
    # nothing in the process can be what stopped it).
    assert acquire.index("MG_PH_FROZEN") < acquire.index("mg_owner_stalled(")
    stalled = _body(mg, "static int mg_owner_stalled(")
    assert "MG_THREAD_SUSPEND_COUNT" in stalled
    assert "count > 0" in stalled
    adopt = _body(mg, "static void mg_adopt_stolen(")
    # The successor releases the stalled owner's suspensions exactly once.
    assert "MG_TS_SUSPENDED) == MG_TS_SUSPENDED" in adopt
    assert "g_nt.resume(e->h, &prev)" in adopt


def test_rr5_no_allocation_or_key_derivation_under_the_owner_word() -> None:
    mg = _memguard()
    assert "HeapAlloc" not in mg and "GetProcessHeap" not in mg
    activate = _body(mg, "static int mg_frozen_activate_page(")
    assert activate.index("mg_derive_page_key(ctx, gp, key)") < activate.index(
        "mg_own_and_freeze(")
    split = _body(mg, "static int mg_decrypt_section(")
    assert split.index("mg_key_begin(ctx, sc->master, sc->salt)") < split.index(
        "mg_own_and_freeze(")
    alloc = _body(mg, "static MgFreeze *mg_freeze_alloc(")
    assert "g_nt.alloc_vm(" in alloc


def test_rr5_concurrent_splits_do_not_exhaust_the_lock_quota() -> None:
    """Moving the split scratch out of the old lock let every thread that
    faulted into one cold section lock its own ~90 KiB scratch at once; the
    working-set lock quota ran out and the guard failed closed. Preparation is
    gated (with a bounded patience, so a suspended preparer cannot block the
    others), and a quota failure while another split is in flight retries."""
    mg = _memguard()
    split = _body(mg, "static int mg_decrypt_section(")
    gate = split.index("InterlockedIncrement(&g_split_preparing) > 1 && patient")
    assert gate < split.index("VirtualAlloc(NULL, scratch_bytes")
    assert "GetLastError() == ERROR_WORKING_SET_QUOTA" in split
    assert "? MG_RETRY : -1" in split
    # Every path that incremented the count releases it.
    assert split.count("InterlockedDecrement(&g_split_preparing)") == 4
    veh = _body(mg, "LONG NTAPI memguard_veh_impl(")
    assert "mg_now_ms() - wait_start < MG_SPLIT_PATIENCE_MS" in veh


def test_rr5_eviction_is_based_on_measured_idleness() -> None:
    """A soft restore re-stamps last_touch, so a page in use is not softened
    again until it really idled for the threshold."""
    mg = _memguard()
    restore = _body(mg, "static int mg_restore_soft(")
    assert "InterlockedCompareExchange(&g->state, PG_ACTIVE, PG_SOFT) == PG_SOFT" in restore
    assert restore.index("PG_ACTIVE, PG_SOFT") < restore.index("&g->last_touch")
    sweep = _body(mg, "static int mg_sweep_inner(")
    assert "now - (uint64_t)touched < (uint64_t)ms_threshold" in sweep
    assert "GetTickCount64" not in mg


# ---- RR-15 / RR-50 / RR-16: the freeze -----------------------------------------


def test_rr15_walk_sees_threads_it_may_not_suspend() -> None:
    mg = _memguard()
    walk = _body(mg, "static int mg_walk_round_nt(")
    assert "g_nt.next_thread(MG_SELF_PROCESS, cur, MAXIMUM_ALLOWED" in walk
    one = _body(mg, "static int mg_freeze_one(")
    # A thread that cannot be suspended is recorded, not skipped ...
    assert "e->kind = MG_TK_DENIED;" in one
    freeze = _body(mg, "static int mg_freeze(")
    # ... and the freeze is refused unless it is parked inside the guard.
    assert "if (rc == 0 && !mg_denied_all_parked(fz))" in freeze
    parked = _body(mg, "static int mg_denied_all_parked(")
    assert "g_claims[k]" in parked


def test_rr50_walk_repeats_until_a_round_finds_nothing_new() -> None:
    mg = _memguard()
    enum = _body(mg, "static int mg_enumerate_other_threads(")
    assert "for (round = 0; round < MG_WALK_ROUNDS; ++round)" in enum
    assert "if (n <= 0)" in enum
    assert "return -1;      /* never converged: refuse */" in enum
    freeze = _body(mg, "static int mg_freeze(")
    # After the FROZEN phase is entered, walk again: threads created by a
    # creator that was not yet frozen are caught.
    first = freeze.index("mg_enumerate_other_threads(fz, *mine, self)")
    phase = freeze.index("InterlockedCompareExchange64(&g_op, frozen, *mine)")
    again = freeze.index("mg_enumerate_other_threads(fz, frozen, self)")
    assert first < phase < again


def test_rr15_a_refused_freeze_never_runs_the_transition_unfrozen() -> None:
    mg = _memguard()
    own = _body(mg, "static int mg_own_and_freeze(")
    assert "mg_now_ms() - start > MG_FREEZE_DEADLINE_MS" in own
    assert "return MG_FAIL;" in own
    for name in ("static int mg_frozen_activate_page(", "static int mg_decrypt_section("):
        body = _body(mg, name)
        call = body.index("mg_own_and_freeze(")
        assert "MG_OK" in body[call:call + 200], name
    veh = _body(mg, "LONG NTAPI memguard_veh_impl(")
    assert "managed_failure = 1;" in veh
    assert "mg_fail_closed();" in veh


def test_rr15_docs_state_the_real_fail_closed_scope() -> None:
    """mg_denied_all_parked refuses the freeze for ANY unsuspendable thread
    that holds no claim -- its Rip is never read, so an idle thread counts too.
    The docs and --help must say so (behaviour pinned natively by
    test_idle_unsuspendable_thread_fails_the_next_activation_closed) and must
    not narrow it to threads that keep running guarded code."""
    parked = _body(_memguard(), "static int mg_denied_all_parked(")
    assert "rip" not in parked.replace("e->rip = 0;", "").lower()
    texts = {
        "design": (ROOT / "docs" / "MEMGUARD_CYCLING_DESIGN.md").read_text(encoding="utf-8"),
        "readme": (ROOT / "README.md").read_text(encoding="utf-8"),
        "status": (ROOT / "docs" / "STATUS.md").read_text(encoding="utf-8"),
        "changelog": (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
        "help": (ROOT / "lethe.py").read_text(encoding="utf-8"),
    }
    for name, text in texts.items():
        flat = " ".join(text.split())
        assert "keeps executing guarded code" not in flat, name
        assert "keeps running guarded code without faulting" not in flat, name
        assert "without faulting into the guard" not in flat, name
        assert ("even an idle" in flat or "even if it is idle" in flat
                or "even one that only" in flat), name


def test_rr16_terminating_thread_is_waited_on_not_a_freeze_failure() -> None:
    mg = _memguard()
    one = _body(mg, "static int mg_freeze_one(")
    assert "st != MG_STATUS_THREAD_IS_TERMINATING" in one
    assert "g_nt.wait(e->h, FALSE, &to)" in one
    assert "MG_EXIT_WAIT_MS" in one
    assert "e->kind = MG_TK_EXITED;" in one


def test_rr51_toolhelp_fallback_checks_owner_and_empty_enumeration() -> None:
    mg = _memguard()
    th = _body(mg, "static int mg_walk_round_toolhelp(")
    assert "GetProcessIdOfThread(th) != process_id" in th
    assert "if (!Thread32First(snapshot, &entry)) {" in th
    assert "if (rc == 0 && !saw_self) {" in th
    # An unopenable thread is recorded (as unsuspendable), not dropped.
    assert "e = mg_freeze_add(fz, th, entry.th32ThreadID);" in th


# ---- RR-18: re-entry and the services used while frozen ------------------------


def test_rr18_reentry_on_the_same_thread_fails_closed() -> None:
    mg = _memguard()
    enter = _body(mg, "static int mg_claim_enter(")
    assert "g_nt.compare(h, MG_SELF_THREAD) == 0" in enter
    assert "return 1;" in enter
    veh = _body(mg, "LONG NTAPI memguard_veh_impl(")
    assert "if (mg_claim_enter(tid, &claim) != 0) {\n            mg_fail_closed();" in veh
    acquire = _body(mg, "static int mg_own_acquire(")
    assert "if (MG_OP_TID(cur) == tid) {\n            return 1;" in acquire


def test_rr18_frozen_window_calls_ntdll_services_only() -> None:
    """A program hook on a kernelbase/kernel32 export (VirtualProtect,
    SuspendThread, CloseHandle, HeapAlloc ...) placed in a cold guarded page
    must not be reached while the world is frozen."""
    mg = _memguard()
    banned = ("VirtualProtect(", "SuspendThread(", "ResumeThread(", "GetThreadContext(",
              "CloseHandle(", "HeapAlloc(", "HeapFree(", "WaitForSingleObject(",
              "FlushInstructionCache(", "Sleep(")
    for name in ("static int mg_freeze_one(", "static int mg_walk_round_nt(",
                 "static void mg_freeze_release(", "static int mg_freeze(",
                 "static void mg_thaw(", "static int mg_activate_page(",
                 "static int mg_park_plain_page(", "static int mg_split_emit_page(",
                 "static int mg_restore_soft(", "static int mg_active_fault(",
                 "static void mg_adopt_stolen(", "static int mg_own_acquire("):
        body = _body(mg, name)
        for call in banned:
            assert call not in body, (name, call)
    resolve = _body(mg, "static int mg_resolve_nt(")
    for svc in ("NtProtectVirtualMemory", "NtSuspendThread", "NtResumeThread",
                "NtGetContextThread", "NtGetNextThread", "NtClose"):
        assert f'"{svc}"' in resolve, svc


# ---- RR-24 / RR-41 / RR-28: integrity --------------------------------------------


def test_rr24_page_checks_are_keyed_macs_not_crc() -> None:
    mg = _memguard()
    assert "crc32" not in mg.lower()
    page = _body(mg, "typedef struct GuardPage")
    assert "uint8_t         ct_tag[MG_MAC_LEN];" in page or "ct_tag[MG_MAC_LEN]" in page
    assert "pt_tag[MG_MAC_LEN]" in page
    assert "gen;" in page
    activate = _body(mg, "static int mg_activate_page(")
    ct = activate.index("mg_ct_tag(key + 32, gp, g->gen, g->va, g->size, tag)")
    dec = activate.index("mg_xor_page(g->va, key, g->size, g->gen);")
    pt = activate.index("mg_pt_tag(ctx, gp, g->va, g->size, tag)")
    assert ct < dec < pt
    assert "!mg_tag_eq(tag, g->ct_tag)" in activate
    assert "!mg_tag_eq(tag, g->pt_tag)" in activate
    park = _body(mg, "static int mg_park_plain_page(")
    # Every encryption gets its own generation (nonce) and its own tag.
    assert park.index("g->gen += 1u;") < park.index("mg_xor_page(") < park.index(
        "mg_ct_tag(key + 32, gp, g->gen")
    verify = _body(mg, "int memguard_verify_active_pages(")
    assert "mg_pt_tag(ctx, i, g->va, g->size, tag)" in verify
    eq = _body(mg, "static int mg_tag_eq(")
    assert "d | (a[i] ^ b[i])" in eq           # constant time
    hdr = (SRC / "crypto.h").read_text(encoding="utf-8")
    assert "int crypto_hmac_sha256_2(" in hdr


def test_rr41_changed_witness_refuses_to_re_encrypt() -> None:
    mg = _memguard()
    salt = _body(mg, "static int mg_page_salt(")
    assert "mg_tag_eq(check, ctx->wit_check)" in salt
    assert "return MG_WITNESS_MISMATCH;" in salt
    begin = _body(mg, "static int mg_key_begin(")
    assert "rc = mg_page_salt(ctx, salt);" in begin
    install = _body(mg, "int memguard_install(")
    assert "mg_witness_check(ctx, w0, ctx->wit_check)" in install
    sweep = _body(mg, "static int mg_sweep_inner(")
    assert sweep.index("krc == MG_WITNESS_MISMATCH") < sweep.index("mg_fail_closed();") \
        < sweep.index("mg_park_plain_page(")


def test_rr28_every_stored_section_is_authenticated_at_install() -> None:
    mg = _memguard()
    verify = _body(mg, "static int mg_verify_stored_sections(")
    assert "crypto_aes256gcm_stream_begin(&st, skey, S->nonce, S->stored," in verify
    assert "crypto_aes256gcm_stream_xor(" not in verify    # verify only: lazy decrypt
    install = _body(mg, "int memguard_install(")
    assert "if (mg_verify_stored_sections(ctx) != 0) {" in install


# ---- RR-36: the program's own protection on its own pages --------------------------


def test_rr36_program_protection_on_resident_page_is_forwarded() -> None:
    mg = _memguard()
    fault = _body(mg, "static int mg_active_fault(")
    assert "g_nt.query_vm(MG_SELF_PROCESS, g->va" in fault
    assert "return MG_FORWARD;" in fault
    assert "PAGE_EXECUTE_READ" not in fault     # never re-opens the program's trap
    sweep = _body(mg, "static int mg_sweep_inner(")
    # PG_SOFT is published only once the page really is NOACCESS.
    trans = sweep.index("InterlockedCompareExchange(&g->state, PG_TRANSITION, PG_ACTIVE)")
    prot = sweep.index("!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)")
    soft = sweep.index("InterlockedExchange(&g->state, PG_SOFT);")
    assert trans < prot < soft


def test_rr39_freeze_context_is_not_on_the_faulting_threads_stack() -> None:
    mg = _memguard()
    one = _body(mg, "static int mg_freeze_one(")
    assert "g_nt.get_context(e->h, &fz->cx)" in one
    assert "CONTEXT ctx" not in mg and "CONTEXT cx;" not in one
