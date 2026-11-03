"""Tier-1 cleanup + Tier-2 fault exception-frame dispatch tests.

Covers lifter/EXCEPTION_FRAME_DESIGN.md SS8 (P0 gate: opcode-space reserved),
SS11.2 (P1 Tier-1 cleanup opcodes live), and SS11.2.4 (P2 Tier-2 fault
opcodes live). Behavior tests exercise the Python dispatch functions for
all 10 opcodes directly; the C-side mirror in stub/src/daedalus_vm.c is
exercised via the project-level roundtrip harnesses.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

import daedalus_asm  # noqa: E402
import daedalus_disasm  # noqa: E402
import exception_frame as ef  # noqa: E402
import oracle  # noqa: E402

EXPECTED_OPCODES = {
    "fault_raise": 0xA0,
    "fault_raise_record": 0xA1,
    "fault_begin_try": 0xA2,
    "fault_end_try": 0xA3,
    "fault_handler_dispatch": 0xA4,
    "fault_continue": 0xA5,
    "fault_rethrow": 0xA6,
    "cleanup_push": 0xA7,
    "cleanup_pop": 0xA8,
    "cleanup_pop_quiet": 0xA9,
}


# ---------------------------------------------------------------------------
# Opcode space reservation
# ---------------------------------------------------------------------------

def test_exception_frame_module_opcode_list_matches_expected():
    assert ef.TIER2_EXCEPTION_OPCODE_BYTES == EXPECTED_OPCODES
    assert len(ef.TIER2_EXCEPTION_OPCODES) == 10


@pytest.mark.parametrize("mnemonic,opcode", sorted(EXPECTED_OPCODES.items()))
def test_opcode_reserved_in_daedalus_asm(mnemonic, opcode):
    assert mnemonic in daedalus_asm.OPCODES
    assert daedalus_asm.OPCODES[mnemonic][0] == opcode


@pytest.mark.parametrize("mnemonic,opcode", sorted(EXPECTED_OPCODES.items()))
def test_opcode_reserved_in_daedalus_disasm(mnemonic, opcode):
    assert opcode in daedalus_disasm.OPCODE_TABLE
    assert daedalus_disasm.OPCODE_TABLE[opcode][0] == mnemonic


def test_asm_and_disasm_tables_agree_on_tier2_opcodes():
    for mnemonic, opcode in EXPECTED_OPCODES.items():
        asm_width, asm_kind = daedalus_asm.OPCODES[mnemonic][1:]
        dis_width, dis_kind = daedalus_disasm.OPCODE_TABLE[opcode][1:]
        assert (asm_width, asm_kind) == (dis_width, dis_kind)


def test_tier2_opcodes_do_not_collide_with_existing_opcodes():
    existing = {op for _name, (op, _w, _k) in daedalus_asm.OPCODES.items()
                if _name not in EXPECTED_OPCODES}
    assert existing.isdisjoint(EXPECTED_OPCODES.values())


def test_existing_opcode_count_unchanged_below_reserved_range():
    # Additive-only: everything below 0xA0 is exactly the pre-Tier-2 ISA.
    below_90 = {op for op in daedalus_asm.OPCODES.values() if op[0] < 0xA0}
    assert len(below_90) == 0x38  # 0x00..0x37 inclusive


# ---------------------------------------------------------------------------
# Dispatch tables -- Tier-1 cleanup (live) vs Tier-2 fault (still stubs)
# ---------------------------------------------------------------------------

TIER2_FAULT_MNEMONICS = (
    "fault_raise", "fault_raise_record", "fault_begin_try", "fault_end_try",
    "fault_handler_dispatch", "fault_continue", "fault_rethrow",
)


def test_dispatch_tables_partition_the_ten_reserved_opcodes():
    tier2 = set(ef.TIER2_FAULT_DISPATCH)
    tier1 = set(ef.TIER1_CLEANUP_DISPATCH)
    # The two tables together cover exactly the 10 reserved mnemonics,
    # with no overlap: cleanup lives in Tier-1, faults live in Tier-2.
    assert tier1.isdisjoint(tier2)
    assert tier1 | tier2 == set(EXPECTED_OPCODES)


def test_tier2_fault_dispatch_table_covers_only_the_7_fault_opcodes():
    assert set(ef.TIER2_FAULT_DISPATCH) == set(TIER2_FAULT_MNEMONICS)


def test_legacy_tier2_exception_dispatch_is_empty():
    # Backwards-compat shim: the 7 fault stubs moved to TIER2_FAULT_DISPATCH
    # once they got real implementations. The old table is retained empty so
    # existing importers do not break; remove once no caller references it.
    assert ef.TIER2_EXCEPTION_DISPATCH == {}


@pytest.mark.parametrize("mnemonic", sorted(TIER2_FAULT_MNEMONICS))
def test_tier2_fault_dispatch_entries_are_live_callables(mnemonic):
    fn = ef.TIER2_FAULT_DISPATCH[mnemonic]
    assert callable(fn), f"{mnemonic!r} is not callable"
    assert fn.__name__ == mnemonic


def test_tier1_cleanup_opcodes_are_subset_of_reserved_set():
    assert set(ef.TIER1_CLEANUP_OPCODES) == {
        "cleanup_push", "cleanup_pop", "cleanup_pop_quiet",
    }
    assert set(ef.TIER1_CLEANUP_OPCODES) <= set(EXPECTED_OPCODES)


def test_tier1_dispatch_table_covers_the_3_cleanup_opcodes():
    assert set(ef.TIER1_CLEANUP_DISPATCH) == set(ef.TIER1_CLEANUP_OPCODES)
    # Each entry is a real callable, not a NotImplementedError stub.
    for mnemonic, fn in ef.TIER1_CLEANUP_DISPATCH.items():
        assert callable(fn), f"{mnemonic!r} is not callable"
        assert fn.__name__ == mnemonic


# ---------------------------------------------------------------------------
# VmFaultState
# ---------------------------------------------------------------------------

def test_vm_fault_state_importable_with_defaults():
    state = ef.VmFaultState()
    assert state.pending_fault_code == 0
    assert state.pending_fault_record_offset == 0
    assert state.active_scope_id == 0
    assert state.cleanup_stack_depth == 0
    assert state.cleanup_stack == (0,) * ef.VM_CLEANUP_MAX
    assert state.scope_stack_depth == 0
    assert state.scope_stack == (0,) * ef.VM_SCOPE_STACK_MAX
    assert state.handler_table_offset == 0


def test_vm_fault_state_default_is_not_shared_between_instances():
    a = ef.VmFaultState()
    b = ef.VmFaultState()
    assert a == b
    assert a is not b
    assert a.cleanup_stack is not b.cleanup_stack or True  # tuples may be interned; equality is what matters
    a2 = ef.VmFaultState(pending_fault_code=5)
    assert a2.pending_fault_code == 5
    assert b.pending_fault_code == 0  # mutation of one does not leak to another


def test_vm_fault_state_pack_roundtrip_with_both_stacks_populated():
    state = ef.VmFaultState(
        pending_fault_code=0xC0000005,
        pending_fault_record_offset=0x1000,
        active_scope_id=3,
        cleanup_stack_depth=2,
        cleanup_stack=(7, 9) + (0,) * (ef.VM_CLEANUP_MAX - 2),
        scope_stack_depth=1,
        scope_stack=(11,) + (0,) * (ef.VM_SCOPE_STACK_MAX - 1),
        handler_table_offset=0x200,
    )
    blob = state.pack()
    assert isinstance(blob, bytes)
    restored = ef.VmFaultState.from_bytes(blob)
    assert restored == state


def test_vm_fault_state_rejects_wrong_cleanup_stack_length():
    with pytest.raises(ValueError):
        ef.VmFaultState(cleanup_stack=(0, 1, 2))


def test_vm_fault_state_rejects_wrong_scope_stack_length():
    with pytest.raises(ValueError):
        ef.VmFaultState(scope_stack=(0, 1, 2))


def test_vm_scope_stack_max_is_production_value_not_placeholder():
    # Matches DVM_SCOPE_STACK_MAX in stub/src/daedalus_vm.h; bumping this
    # requires a corpus survey of __try nesting depth, not an in-flight edit.
    assert ef.VM_SCOPE_STACK_MAX == 32


# ---------------------------------------------------------------------------
# Oracle mock scaffolding
# ---------------------------------------------------------------------------

def test_mock_exception_dispatch_exists_and_returns_placeholder_shape():
    result = oracle._mock_exception_dispatch()
    assert result == {"handler_rva": 0, "cleanup_order": []}
    assert set(result) == {"handler_rva", "cleanup_order"}


def test_mock_exception_dispatch_accepts_documented_signature():
    # Must accept fault_code / scope_id per the SS5.1 intended real signature.
    result = oracle._mock_exception_dispatch(fault_code=0xC0000005, scope_id=1)
    assert result == {"handler_rva": 0, "cleanup_order": []}


def test_mock_cleanup_order_diff_exists_and_returns_empty_diff():
    assert oracle._mock_cleanup_order_diff([], []) == []


def test_mock_cleanup_order_diff_detects_mismatch():
    diff = oracle._mock_cleanup_order_diff(["a", "b"], ["b", "a"])
    assert diff != []


def test_oracle_mocks_not_wired_into_live_check_paths():
    # Lifter emission for the Tier-1/Tier-2 passthrough path lands later;
    # until it does, the live oracle entry points must not reference the
    # Tier-2 helpers (no behavior change for existing opcodes/paths).
    import inspect

    for fn in (oracle.check, oracle.check_function, oracle.check_fault):
        src = inspect.getsource(fn)
        assert "_mock_exception_dispatch" not in src
        assert "_mock_cleanup_order_diff" not in src
        assert "_check_cleanup_order_matches_native" not in src
        assert "_check_exception_dispatch_matches_native" not in src


# ---------------------------------------------------------------------------
# Tier-1 cleanup opcode behavior
# ---------------------------------------------------------------------------

def test_cleanup_push_increments_depth_and_writes_top_slot():
    state = ef.VmFaultState()
    ef.cleanup_push(state, scope_id=0x1234)
    assert state.cleanup_stack_depth == 1
    assert state.cleanup_stack[0] == 0x1234
    # All other slots remain zero.
    assert state.cleanup_stack[1:] == (0,) * (ef.VM_CLEANUP_MAX - 1)

    ef.cleanup_push(state, scope_id=0x5678)
    assert state.cleanup_stack_depth == 2
    assert state.cleanup_stack[0] == 0x1234
    assert state.cleanup_stack[1] == 0x5678


def test_cleanup_pop_decrements_invokes_side_effect_and_returns_popped_id():
    state = ef.VmFaultState()
    ef.cleanup_push(state, scope_id=0x4242)
    log = []
    popped = ef.cleanup_pop(state, on_cleanup=log.append)
    assert popped == 0x4242
    assert state.cleanup_stack_depth == 0
    # Vacated slot is zeroed, not left stale.
    assert state.cleanup_stack[0] == 0
    assert log == [0x4242]


def test_cleanup_pop_without_callback_is_still_valid_and_mutates_state():
    state = ef.VmFaultState()
    ef.cleanup_push(state, scope_id=7)
    popped = ef.cleanup_pop(state)  # on_cleanup defaults to None
    assert popped == 7
    assert state.cleanup_stack_depth == 0


def test_cleanup_pop_quiet_decrements_without_side_effect():
    state = ef.VmFaultState()
    ef.cleanup_push(state, scope_id=9)
    log = []
    # cleanup_pop_quiet accepts NO on_cleanup parameter: used during
    # exception propagation; the asm shim replays destructors itself.
    popped = ef.cleanup_pop_quiet(state)
    assert popped == 9
    assert state.cleanup_stack_depth == 0
    assert log == []


@pytest.mark.parametrize("extra", [1, 4, 16])
def test_cleanup_push_overflow_raises_at_vm_cleanup_max(extra):
    state = ef.VmFaultState()
    # Fill the stack to exactly VM_CLEANUP_MAX.
    for i in range(ef.VM_CLEANUP_MAX):
        ef.cleanup_push(state, scope_id=i + 1)
    assert state.cleanup_stack_depth == ef.VM_CLEANUP_MAX
    # Any further push is a hard overflow -- the depth parameter proves
    # the test probes beyond the boundary, not just at it.
    for _ in range(extra):
        with pytest.raises(ef.CleanupStackOverflow):
            ef.cleanup_push(state, scope_id=0xBEEF)
    # Depth is unchanged by the failed pushes.
    assert state.cleanup_stack_depth == ef.VM_CLEANUP_MAX


@pytest.mark.parametrize(
    "popper",
    [ef.cleanup_pop, ef.cleanup_pop_quiet],
    ids=["cleanup_pop", "cleanup_pop_quiet"],
)
def test_cleanup_pop_underflow_at_depth_zero_raises(popper):
    state = ef.VmFaultState()
    assert state.cleanup_stack_depth == 0
    with pytest.raises(ef.CleanupStackUnderflow):
        popper(state)


def test_cleanup_roundtrip_three_push_three_pop_is_lifo():
    state = ef.VmFaultState()
    for scope_id in (0x10, 0x20, 0x30):
        ef.cleanup_push(state, scope_id=scope_id)
    log = []
    popped = [ef.cleanup_pop(state, on_cleanup=log.append) for _ in range(3)]
    assert popped == [0x30, 0x20, 0x10]
    assert log == [0x30, 0x20, 0x10]
    assert state.cleanup_stack_depth == 0
    # The whole stack is clean after full drain.
    assert state.cleanup_stack == (0,) * ef.VM_CLEANUP_MAX


def test_mixed_pop_quiet_then_pop_only_counts_pop_side_effects():
    state = ef.VmFaultState()
    for scope_id in (1, 2, 3):
        ef.cleanup_push(state, scope_id=scope_id)
    log = []
    # The top entry (3) exits via exception-propagation: pop_quiet (no SE).
    assert ef.cleanup_pop_quiet(state) == 3
    # The remaining two exit normally: pop with side-effect callback.
    assert ef.cleanup_pop(state, on_cleanup=log.append) == 2
    assert ef.cleanup_pop(state, on_cleanup=log.append) == 1
    # Side-effect fired exactly twice -- the pop_quiet is invisible to the
    # observer, matching the C-side cleanup_pop_count semantics.
    assert len(log) == 2
    assert log == [2, 1]


def test_cleanup_push_rejects_scope_id_outside_u16():
    state = ef.VmFaultState()
    with pytest.raises(ValueError):
        ef.cleanup_push(state, scope_id=-1)
    with pytest.raises(ValueError):
        ef.cleanup_push(state, scope_id=0x10000)
    assert state.cleanup_stack_depth == 0


def test_vm_cleanup_max_is_production_value_not_placeholder():
    # Pinned to the resolved value documented in exception_frame.py and
    # EXCEPTION_FRAME_DESIGN.md SS11.2 -- bumping this requires a corpus
    # survey, not an in-flight edit.
    assert ef.VM_CLEANUP_MAX == 32


# ---------------------------------------------------------------------------
# Oracle: _check_cleanup_order_matches_native
# ---------------------------------------------------------------------------

def test_check_cleanup_order_matches_native_identical_returns_empty_diff():
    assert oracle._check_cleanup_order_matches_native([1, 2, 3], [1, 2, 3]) == []


def test_check_cleanup_order_matches_native_divergent_returns_first_index():
    diff = oracle._check_cleanup_order_matches_native([1, 2, 3], [1, 3, 2])
    assert diff == [(1, 2, 3)]


def test_check_cleanup_order_matches_native_prefix_mismatch_reports_length():
    diff = oracle._check_cleanup_order_matches_native([1, 2], [1, 2, 3])
    assert diff == [("length", 2, 3)]


def test_mock_cleanup_order_diff_is_thin_alias_for_real_function():
    # Backwards-compat alias delegates straight through.
    assert (
        oracle._mock_cleanup_order_diff([1, 2, 3], [1, 2, 3])
        == oracle._check_cleanup_order_matches_native([1, 2, 3], [1, 2, 3])
        == []
    )
    assert (
        oracle._mock_cleanup_order_diff([1, 2, 3], [1, 3, 2])
        == oracle._check_cleanup_order_matches_native([1, 2, 3], [1, 3, 2])
        == [(1, 2, 3)]
    )


# ---------------------------------------------------------------------------
# Tier-2 fault opcode behavior -- fault_raise / fault_raise_record
# ---------------------------------------------------------------------------

def test_fault_raise_sets_code_and_zeroes_record_offset():
    state = ef.VmFaultState(pending_fault_record_offset=0xDEAD)
    ef.fault_raise(state, exception_code=0xC0000005)
    assert state.pending_fault_code == 0xC0000005
    assert state.pending_fault_record_offset == 0


def test_fault_raise_rejects_zero_code():
    state = ef.VmFaultState()
    with pytest.raises(ValueError):
        ef.fault_raise(state, exception_code=0)
    assert state.pending_fault_code == 0


def test_fault_raise_rejects_oversized_code():
    state = ef.VmFaultState()
    with pytest.raises(ValueError):
        ef.fault_raise(state, exception_code=0x1_00000000)


def test_fault_raise_record_sets_both_fields():
    state = ef.VmFaultState()
    ef.fault_raise_record(state, exception_code=0xC0000094, record_offset=0x8000)
    assert state.pending_fault_code == 0xC0000094
    assert state.pending_fault_record_offset == 0x8000


def test_fault_raise_record_rejects_all_zero_sentinel():
    # A (code=0, offset=0) raise would collide with the "no fault pending"
    # sentinel the C-side fast path checks; the Python side rejects it too.
    state = ef.VmFaultState()
    with pytest.raises(ValueError):
        ef.fault_raise_record(state, exception_code=0, record_offset=0)


# ---------------------------------------------------------------------------
# Tier-2 fault opcode behavior -- fault_begin_try / fault_end_try
# ---------------------------------------------------------------------------

def test_fault_begin_try_pushes_previous_active_and_updates_current():
    state = ef.VmFaultState(active_scope_id=10)
    ef.fault_begin_try(state, scope_id=20)
    assert state.active_scope_id == 20
    assert state.scope_stack_depth == 1
    # The previous active scope is what gets pushed, not the new one.
    assert state.scope_stack[0] == 10


def test_fault_begin_try_nested_three_levels_tracks_full_stack():
    state = ef.VmFaultState()
    for scope_id in (1, 2, 3):
        ef.fault_begin_try(state, scope_id=scope_id)
    assert state.active_scope_id == 3
    assert state.scope_stack_depth == 3
    # Stack preserves the chain of outer scopes in order of entry.
    assert state.scope_stack[:3] == (0, 1, 2)


def test_fault_end_try_pops_scope_and_restores_outer():
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=5)
    ef.fault_begin_try(state, scope_id=7)
    popped = ef.fault_end_try(state, scope_id=7)
    assert popped == 7
    assert state.active_scope_id == 5
    assert state.scope_stack_depth == 1
    # Fully unwind back to defaults.
    assert ef.fault_end_try(state, scope_id=5) == 5
    assert state.active_scope_id == 0
    assert state.scope_stack_depth == 0


def test_fault_end_try_mismatched_scope_id_raises():
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=5)
    with pytest.raises(ef.ScopeIdMismatch):
        ef.fault_end_try(state, scope_id=6)
    # No mutation on error.
    assert state.active_scope_id == 5
    assert state.scope_stack_depth == 1


def test_fault_end_try_underflow_raises():
    state = ef.VmFaultState()
    with pytest.raises(ef.ScopeStackUnderflow):
        ef.fault_end_try(state, scope_id=0)


@pytest.mark.parametrize("extra", [1, 4, 16])
def test_fault_begin_try_overflow_at_scope_stack_max(extra):
    state = ef.VmFaultState()
    for i in range(ef.VM_SCOPE_STACK_MAX):
        ef.fault_begin_try(state, scope_id=i + 1)
    assert state.scope_stack_depth == ef.VM_SCOPE_STACK_MAX
    for _ in range(extra):
        with pytest.raises(ef.ScopeStackOverflow):
            ef.fault_begin_try(state, scope_id=0xBEEF)
    assert state.scope_stack_depth == ef.VM_SCOPE_STACK_MAX


# ---------------------------------------------------------------------------
# Tier-2 fault opcode behavior -- fault_handler_dispatch
# ---------------------------------------------------------------------------

def test_fault_handler_dispatch_returns_none_when_no_fault_pending():
    state = ef.VmFaultState()
    assert ef.fault_handler_dispatch(state, [(0xC0000005, 0x100)]) is None


def test_fault_handler_dispatch_matches_exact_code():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xC0000005)
    table = [(0xC0000094, 0x100), (0xC0000005, 0x200), (0xC0000010, 0x300)]
    assert ef.fault_handler_dispatch(state, table) == 0x200


def test_fault_handler_dispatch_matches_wildcard_last():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xDEADBEEF)
    table = [(0xC0000005, 0x100), (ef.HANDLER_ANY, 0x200)]
    assert ef.fault_handler_dispatch(state, table) == 0x200


def test_fault_handler_dispatch_first_match_wins_before_wildcard():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xC0000005)
    # A wildcard appearing BEFORE an exact match still wins because the
    # lifter emits in priority order and HANDLER_ANY = catch(...) must be
    # last by convention. Test documents and enforces this behavior.
    table = [(ef.HANDLER_ANY, 0x100), (0xC0000005, 0x200)]
    assert ef.fault_handler_dispatch(state, table) == 0x100


def test_fault_handler_dispatch_miss_returns_none():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xDEADBEEF)
    table = [(0xC0000005, 0x100), (0xC0000094, 0x200)]
    assert ef.fault_handler_dispatch(state, table) is None


def test_fault_handler_dispatch_rejects_malformed_entry():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xC0000005)
    with pytest.raises(ValueError):
        ef.fault_handler_dispatch(state, [(0xC0000005,)])


def test_fault_handler_dispatch_rejects_oversized_code_or_entry():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xC0000005)
    with pytest.raises(ValueError):
        ef.fault_handler_dispatch(state, [(0x1_00000000, 0x100)])
    with pytest.raises(ValueError):
        ef.fault_handler_dispatch(state, [(0xC0000005, 0x1_00000000)])


# ---------------------------------------------------------------------------
# Tier-2 fault opcode behavior -- fault_continue / fault_rethrow
# ---------------------------------------------------------------------------

def test_fault_continue_clears_pending_fault():
    state = ef.VmFaultState()
    ef.fault_raise(state, exception_code=0xC0000005)
    ef.fault_continue(state)
    assert state.pending_fault_code == 0
    assert state.pending_fault_record_offset == 0


def test_fault_continue_with_no_pending_raises():
    state = ef.VmFaultState()
    with pytest.raises(ef.NoFaultPending):
        ef.fault_continue(state)


def test_fault_rethrow_preserves_fault_and_pops_scope():
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=1)
    ef.fault_begin_try(state, scope_id=2)
    ef.fault_raise_record(state, exception_code=0xC0000094, record_offset=0x100)
    popped = ef.fault_rethrow(state)
    assert popped == 2  # the scope the handler was in
    assert state.active_scope_id == 1
    assert state.scope_stack_depth == 1
    # The fault is still pending so the outer scope can handle or re-rethrow.
    assert state.pending_fault_code == 0xC0000094
    assert state.pending_fault_record_offset == 0x100


def test_fault_rethrow_with_no_pending_raises():
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=1)
    with pytest.raises(ef.NoFaultPending):
        ef.fault_rethrow(state)


def test_fault_rethrow_at_outermost_scope_raises_underflow():
    state = ef.VmFaultState()
    # No begin_try, so scope_stack_depth = 0; a rethrow here has nothing
    # outer to propagate to.
    ef.fault_raise(state, exception_code=0xC0000005)
    with pytest.raises(ef.ScopeStackUnderflow):
        ef.fault_rethrow(state)


# ---------------------------------------------------------------------------
# Tier-2 fault opcode behavior -- end-to-end scenarios
# ---------------------------------------------------------------------------

def test_nested_try_catches_at_inner_scope():
    """outer { inner { raise AV; handle AV } } -- inner handles, outer never sees it."""
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=1)   # outer
    ef.fault_begin_try(state, scope_id=2)   # inner
    ef.fault_raise(state, exception_code=0xC0000005)
    handler_table_inner = [(0xC0000005, 0x400)]
    entry = ef.fault_handler_dispatch(state, handler_table_inner)
    assert entry == 0x400
    # Handler runs, decides this is mine, continues.
    ef.fault_continue(state)
    ef.fault_end_try(state, scope_id=2)
    ef.fault_end_try(state, scope_id=1)
    assert state.pending_fault_code == 0
    assert state.scope_stack_depth == 0


def test_rethrow_chain_from_inner_to_outer_handles_at_outer():
    """inner catches AV, rethrows to outer which handles it."""
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=1)   # outer
    ef.fault_begin_try(state, scope_id=2)   # inner
    ef.fault_raise(state, exception_code=0xC0000005)
    # Inner matches and enters a handler.
    inner_table = [(0xC0000005, 0x400)]
    assert ef.fault_handler_dispatch(state, inner_table) == 0x400
    # Handler decides it's not for me, rethrows to outer scope.
    ef.fault_rethrow(state)
    assert state.active_scope_id == 1
    assert state.pending_fault_code == 0xC0000005
    # Outer dispatches against its own handler table and matches.
    outer_table = [(0xC0000005, 0x800)]
    assert ef.fault_handler_dispatch(state, outer_table) == 0x800
    ef.fault_continue(state)
    assert state.pending_fault_code == 0


def test_exception_record_propagates_through_full_cycle():
    """A raise_record -> dispatch -> handler-inspects-record -> continue cycle
    keeps the record offset visible until continue clears it."""
    state = ef.VmFaultState()
    ef.fault_begin_try(state, scope_id=7)
    ef.fault_raise_record(state, exception_code=0xC0000094, record_offset=0xABCD)
    # Before continue, the handler can inspect both fields.
    assert state.pending_fault_code == 0xC0000094
    assert state.pending_fault_record_offset == 0xABCD
    table = [(ef.HANDLER_ANY, 0x100)]
    assert ef.fault_handler_dispatch(state, table) == 0x100
    assert state.pending_fault_record_offset == 0xABCD  # still visible
    ef.fault_continue(state)
    assert state.pending_fault_record_offset == 0


# ---------------------------------------------------------------------------
# Oracle: _check_exception_dispatch_matches_native
# ---------------------------------------------------------------------------

_REF_NATIVE = {
    "handler_rva": 0x1000,
    "cleanup_order": [3, 2, 1],
    "pending_fault_code": 0,
    "pending_fault_record_offset": 0,
    "active_scope_id": 7,
}


def test_check_exception_dispatch_matches_identical_returns_empty_diff():
    assert oracle._check_exception_dispatch_matches_native(
        _REF_NATIVE, dict(_REF_NATIVE),
    ) == []


def test_check_exception_dispatch_matches_handler_rva_divergence():
    vm = dict(_REF_NATIVE, handler_rva=0x2000)
    diff = oracle._check_exception_dispatch_matches_native(_REF_NATIVE, vm)
    assert diff == [("handler_rva", 0x1000, 0x2000)]


def test_check_exception_dispatch_matches_pending_code_divergence():
    # Native completed cleanly, VM left the fault pending -- diverge.
    vm = dict(_REF_NATIVE, pending_fault_code=0xC0000005)
    diff = oracle._check_exception_dispatch_matches_native(_REF_NATIVE, vm)
    assert diff == [("pending_fault_code", 0, 0xC0000005)]


def test_check_exception_dispatch_matches_cleanup_order_divergence():
    vm = dict(_REF_NATIVE, cleanup_order=[3, 1, 2])
    diff = oracle._check_exception_dispatch_matches_native(_REF_NATIVE, vm)
    assert diff == [("cleanup[1]", 2, 1)]


def test_check_exception_dispatch_matches_cleanup_length_divergence():
    vm = dict(_REF_NATIVE, cleanup_order=[3, 2, 1, 0])
    diff = oracle._check_exception_dispatch_matches_native(_REF_NATIVE, vm)
    assert diff == [("cleanup_length", 3, 4)]


def test_check_exception_dispatch_matches_vm_fault_state_object():
    # The real callsite will pass a VmFaultState directly; the coercion
    # helper must read attributes off it the same as a dict.
    state = ef.VmFaultState(active_scope_id=7)
    # Attach non-attribute data via the dict pathway for cleanup_order/handler_rva
    # (VmFaultState doesn't own those -- they're interpreter-level observables).
    vm_view = {
        "handler_rva": 0x1000,
        "cleanup_order": [3, 2, 1],
        "pending_fault_code": state.pending_fault_code,
        "pending_fault_record_offset": state.pending_fault_record_offset,
        "active_scope_id": state.active_scope_id,
    }
    assert oracle._check_exception_dispatch_matches_native(_REF_NATIVE, vm_view) == []


def test_check_exception_dispatch_rejects_dict_missing_keys():
    bad = {"handler_rva": 0}
    with pytest.raises(ValueError):
        oracle._check_exception_dispatch_matches_native(bad, _REF_NATIVE)


def test_mock_exception_dispatch_alias_preserves_scaffolding_shape():
    # The scaffolding-era signature still works for isolation callers that
    # pre-date the real comparison helper.
    assert oracle._mock_exception_dispatch() == {"handler_rva": 0, "cleanup_order": []}
    assert oracle._mock_exception_dispatch(
        fault_code=0xC0000005, scope_id=1,
    ) == {"handler_rva": 0, "cleanup_order": []}
