from __future__ import annotations

import re
from pathlib import Path


MEMGUARD = (
    Path(__file__).resolve().parents[1] / "stub" / "src" / "memguard.c"
)


def _source() -> str:
    return MEMGUARD.read_text(encoding="utf-8")


def _function_body(source: str, name: str) -> str:
    start = source.index(name)
    brace = source.index("{", start)
    depth = 0
    for offset in range(brace, len(source)):
        if source[offset] == "{":
            depth += 1
        elif source[offset] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : offset]
    raise AssertionError(f"unterminated function {name}")


def test_write_access_violation_is_forwarded_before_resident_fast_path() -> None:
    body = _function_body(_source(), "memguard_veh(")

    classify = body.index("access = er->ExceptionInformation[0]")
    reject = body.index("access != 0u && access != 8u")
    resident = body.index("state == PG_ACTIVE")

    assert classify < reject < resident
    assert body[reject:resident].count("EXCEPTION_CONTINUE_SEARCH") == 1


def test_fault_handler_accepts_only_read_and_execute_access_kinds() -> None:
    body = _function_body(_source(), "memguard_veh(")

    assert "access != 0u && access != 8u" in body
    assert "access != 1u" not in body


def test_every_memguard_virtualprotect_result_is_inspected() -> None:
    source = _source()

    # A bare call silently discards the only indication that a protection
    # transition failed. Calls used as an if condition are explicitly checked.
    assert not re.search(r"(?m)^\s*VirtualProtect\s*\(", source)
    assert source.count("VirtualProtect(") == source.count("if (!VirtualProtect(") + source.count(
        "if (VirtualProtect("
    )


def test_failed_page_and_section_states_are_not_retried_as_valid_ciphertext() -> None:
    source = _source()
    activate = _function_body(source, "mg_activate_page(")
    veh = _function_body(source, "memguard_veh(")

    assert "g->state != PG_XOR_ENC" in activate
    assert "S->state == SEC_ENCRYPTED" in veh
    assert "S->state == SEC_SPLIT" in veh
    assert "result = EXCEPTION_CONTINUE_SEARCH" in veh


def test_managed_transition_failure_terminates_only_after_unlock() -> None:
    veh = _function_body(_source(), "memguard_veh(")

    unlock = veh.index("LeaveCriticalSection(&g_lock);")
    terminate = veh.index("TerminateProcess(GetCurrentProcess(), ERROR_INVALID_DATA)")
    fast_fail = veh.index("__fastfail(FAST_FAIL_FATAL_APP_EXIT)")
    assert "managed_failure = 1;" in veh
    assert unlock < terminate < fast_fail


def test_native_page_activation_is_monotonic_and_race_free() -> None:
    """The default activation path remains race-free monotonic. The opt-in
    cooperative sweep (``memguard_evict_idle_cooperative``) is the ONLY path
    that re-encrypts a native page, and it does so via the suspend-every-
    other-thread + Rip-quiescence model documented in
    ``docs/MEMGUARD_CYCLING_DESIGN.md``. The rejected ``static int
    mg_reencrypt_page`` / ``mg_evict_lru`` / ``memguard_reencrypt_thread``
    primitive names were the shape of an UNSAFE re-encryption design and
    stay banned."""
    source = _source()

    assert "race-free monotonic per-page activation" in source
    # The rejected primitive names remain banned (they described the unsafe
    # downgrade-then-encrypt design, not the cooperative sweep).
    assert "static int mg_reencrypt_page(" not in source
    assert "static int mg_evict_lru(" not in source
    assert "memguard_reencrypt_thread" not in source
    # The only CreateThread in memguard.c belongs to the opt-in cooperative
    # sweep worker, and it is immediately paired with the SuspendThread-based
    # sweep that owns every page transition.
    assert source.count("CreateThread(") == 1
    assert "mg_sweep_worker" in source
    assert "SuspendThread" in source


def test_memguard_page_counts_and_layout_use_checked_arithmetic() -> None:
    source = _source()
    install = _function_body(source, "int memguard_install(")

    assert "virtual_size + MG_PAGE_SIZE - 1u" not in install
    assert "page_count > UINT32_MAX - pages" in install
    assert "mg_size_add(" in install
    assert "mg_size_mul(" in install
    assert "mg_size_align(" in install
    assert "mg_align8(" not in source
    assert "mg_align_page(" not in source


def test_memguard_relocation_range_math_is_64_bit_checked() -> None:
    source = _source()
    apply_relocs = _function_body(source, "mg_apply_relocs_in_range(")

    assert "uint64_t sec_end_rva" in apply_relocs
    assert "uint64_t rva" in apply_relocs
    assert "rva + 8u <= sec_end_rva" in apply_relocs


def test_memguard_key_region_lock_failure_is_fatal() -> None:
    source = _source()
    install = _function_body(source, "int memguard_install(")

    assert "if (!lethe_virtual_lock(data, data_bytes))" in install
    lock_failure = install[install.index("if (!lethe_virtual_lock(data, data_bytes))"):
                           install.index("ctx = (MemGuardCtx *)data")]
    assert "VirtualFree(region, 0, MEM_RELEASE);" in lock_failure
    assert "return 1;" in lock_failure


def test_memguard_decryption_scratch_lock_failure_is_fatal() -> None:
    # The streamed split keeps a bounded plaintext window (inflate dictionary +
    # one burst) in ONE locked scratch: a lock failure is fatal before any key
    # is reassembled, and every later exit funnels through the single wipe +
    # unlock + release at `out:`.
    source = _source()
    decrypt = _function_body(source, "mg_decrypt_section(")

    assert "if (!lethe_virtual_lock(sc, scratch_bytes))" in decrypt
    lock_failure = decrypt[
        decrypt.index("if (!lethe_virtual_lock(sc, scratch_bytes))"):
        decrypt.index("/* Prefer the scattered key")
    ]
    assert "VirtualFree(sc, 0, MEM_RELEASE);" in lock_failure
    assert "return -1;" in lock_failure
    cleanup = decrypt[decrypt.index("out:"):]
    assert "mg_zero(sc, scratch_bytes);" in cleanup
    assert "VirtualUnlock(sc, scratch_bytes);" in cleanup
    assert decrypt.count("VirtualUnlock(sc, scratch_bytes);") == 1
    assert "mz_uncompress" not in decrypt       # never inflate a whole section


def test_guard_keeps_its_exception_and_continue_handlers_first() -> None:
    # Go and Node register their own first-in-line vectored handlers after
    # startup. The loader must route those registrations through the guard so
    # it stays ahead of them, and the guard must end the continue chain for
    # the faults it resolved (Go's continue handler rewrites R8/R9 otherwise).
    source = _source()
    loader = (Path(__file__).resolve().parents[1] / "stub" / "src" / "pe_loader.c").read_text(encoding="utf-8")
    install = _function_body(source, "int memguard_install(")
    keep_veh = _function_body(source, "mg_add_veh_keep_guard_first(")
    keep_vch = _function_body(source, "mg_add_vch_keep_guard_first(")
    claim = _function_body(source, "mg_continue_handler(")
    import_filter = _function_body(source, "void *memguard_filter_import(")

    assert "AddVectoredContinueHandler(1 /* first */" in install
    assert install.index("AddVectoredExceptionHandler(1") < install.index(
        "AddVectoredContinueHandler(1")
    for body, add, remove in (
            (keep_veh, "AddVectoredExceptionHandler(1", "RemoveVectoredExceptionHandler(old)"),
            (keep_vch, "AddVectoredContinueHandler(1", "RemoveVectoredContinueHandler(old)")):
        assert "if (!handle || !first)" in body
        # The replacement is registered before the old one is dropped.
        assert body.index(add) < body.index(remove)
    assert "state == PG_ACTIVE" in claim
    assert "EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH" in claim
    assert "resolved == (void *)g_real_add_veh" in import_filter
    assert "resolved == (void *)g_real_add_vch" in import_filter
    assert "s_guard_filters_imports = mg_want;" in loader
    assert "proc = (FARPROC)memguard_filter_import((void *)proc);" in loader
    # Removed on install rollback (eviction start failure, arming failure) and
    # on shutdown.
    assert source.count("RemoveVectoredContinueHandler(ctx->vch);") == 3


def test_tamper_monitor_worker_is_a_valid_call_target_and_invisible_to_tls() -> None:
    # A CFG-enforcing process starts threads through a guarded call, so the
    # worker must be registered as a valid target (else 0xC0000409 at start),
    # and the program's thread TLS callbacks must not see the stub's thread.
    stub = Path(__file__).resolve().parents[1] / "stub" / "src"
    guard = (stub / "tamperguard.c").read_text(encoding="utf-8")
    loader = (stub / "pe_loader.c").read_text(encoding="utf-8")
    allow = _function_body(guard, "static int tg_allow_worker_call_target(")
    install = _function_body(guard, "int tamperguard_install(")
    dispatch = _function_body(loader, "void pe_loader_tls_anchor_dispatch(")

    assert "!policy.EnableControlFlowGuard" in allow
    assert "SetProcessValidCallTargets" in allow
    assert "info.Flags = CFG_CALL_TARGET_VALID;" in allow
    assert "tg_allow_worker_call_target() == 0" in install
    assert "CREATE_SUSPENDED" in install
    # The thread id is published before the worker can run its TLS attach.
    assert install.index("InterlockedExchange(&g_tg_worker_tid, (LONG)worker_tid)") \
        < install.index("ResumeThread(ctx->worker)")
    assert "tamperguard_owns_current_thread()" in dispatch
    assert dispatch.index("tamperguard_owns_current_thread()") < dispatch.index(
        "tls_thread_attach();")
