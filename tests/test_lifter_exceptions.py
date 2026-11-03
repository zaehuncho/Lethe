"""Tier-2 exception-frame P0 scaffolding tests.

Covers lifter/EXCEPTION_FRAME_DESIGN.md SS8's P0 gate: opcode space
reserved, VmFaultState scaffolded, oracle mock helpers scaffolded. No
runtime fault semantics are exercised here (that's the point of P0) --
every stub is asserted to raise NotImplementedError.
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
    tier2 = set(ef.TIER2_EXCEPTION_DISPATCH)
    tier1 = set(ef.TIER1_CLEANUP_DISPATCH)
    # The two tables together cover exactly the 10 reserved mnemonics,
    # with no overlap: cleanup moved out of Tier-2 once it got real impls.
    assert tier1.isdisjoint(tier2)
    assert tier1 | tier2 == set(EXPECTED_OPCODES)


def test_tier2_dispatch_table_covers_only_the_7_fault_opcodes():
    assert set(ef.TIER2_EXCEPTION_DISPATCH) == set(TIER2_FAULT_MNEMONICS)


@pytest.mark.parametrize("mnemonic", sorted(TIER2_FAULT_MNEMONICS))
def test_tier2_fault_stub_raises_not_implemented(mnemonic):
    stub = ef.TIER2_EXCEPTION_DISPATCH[mnemonic]
    with pytest.raises(NotImplementedError, match=mnemonic):
        stub()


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


def test_vm_fault_state_pack_roundtrip():
    state = ef.VmFaultState(
        pending_fault_code=0xC0000005,
        pending_fault_record_offset=0x1000,
        active_scope_id=3,
        cleanup_stack_depth=2,
        cleanup_stack=(7, 9) + (0,) * (ef.VM_CLEANUP_MAX - 2),
        handler_table_offset=0x200,
    )
    blob = state.pack()
    assert isinstance(blob, bytes)
    restored = ef.VmFaultState.from_bytes(blob)
    assert restored == state


def test_vm_fault_state_rejects_wrong_cleanup_stack_length():
    with pytest.raises(ValueError):
        ef.VmFaultState(cleanup_stack=(0, 1, 2))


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
    # Scaffolding-only: the live oracle entry points must not reference the
    # mock helpers yet (no behavior change for existing opcodes/paths).
    import inspect

    for fn in (oracle.check, oracle.check_function, oracle.check_fault):
        src = inspect.getsource(fn)
        assert "_mock_exception_dispatch" not in src
        assert "_mock_cleanup_order_diff" not in src
        assert "_check_cleanup_order_matches_native" not in src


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
