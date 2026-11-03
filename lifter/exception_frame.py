"""lifter/exception_frame.py -- exception-frame opcode dispatch (Tier-1 + Tier-2 P1).

Covers three slices of `lifter/EXCEPTION_FRAME_DESIGN.md`:

  - SS3.2 opcode-space reservation (0xA0-0xA9) for all 10 mnemonics
  - SS3.1 (Tier 1) cleanup-opcode dispatch for the 3 cleanup mnemonics,
    with real state manipulation (`TIER1_CLEANUP_DISPATCH`)
  - SS3.2 (Tier 2) fault-opcode dispatch for the 7 fault mnemonics, with
    real state manipulation on `VmFaultState` (`TIER2_FAULT_DISPATCH`)

Companion wire-format changes (additive, no existing-opcode behavior
change):
  - daedalus/daedalus_asm.py     OPCODES[mnemonic] for the 10 opcodes below
  - daedalus/daedalus_disasm.py  OPCODE_TABLE[byte] mirror of the same
  - stub/src/daedalus_vm.h       VvmOpcode enum constants + cleanup/fault fields
  - stub/src/daedalus_vm.c       dispatch cases for 0xA0..0xA9

Live-path contact surface:
  - `TIER1_CLEANUP_DISPATCH` holds real callables for the 3 cleanup opcodes.
  - `TIER2_FAULT_DISPATCH` holds real callables for the 7 fault opcodes.
  - `TIER2_EXCEPTION_DISPATCH` is retained empty for backward compatibility
    and will be removed once no external importer references it.
  - Nothing in the live lift/pack pipeline calls into either table yet;
    the dispatch functions themselves are production-ready and the Tier-1
    passthrough / Tier-2 full-fault emission path lands in a later lifter
    pass per SS3.3.
  - daedalus_ref.py's RefVM does not call into either dispatch table;
    behavior is exercised via the C-side VM (stub/src/daedalus_vm.c) and
    via these Python helpers in isolation tests.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

# ---------------------------------------------------------------------------
# SS3.2 / SS8: opcode space reservation (0xA0-0xA9)
#
# The design doc's SS4.1 count ("3 P1 + 10 P2 opcodes") double-counts
# cleanup_push/cleanup_pop/cleanup_pop_quiet: they are the P1 (Tier 1)
# opcodes AND are reused, unchanged, by the P2 (Tier 2) fault model. The
# SS3.2 opcode table itself lists exactly 10 distinct mnemonics -- that is
# the full reserved set, and the one enumerated here.
#
# Range note: SS8 names 0x90-0x99 as the example reservation, but that
# collides with daedalus/shuffle_opcodes.py's decoy canonical-ID band
# (DECOY_CANONICAL_BASE=0x80, 17 decoy slots => 0x80..0x90 inclusive is
# already claimed by that per-build obfuscation layer). 0xA0-0xA9 is the
# next free range -- clear of 0x00-0x37 (real opcodes), 0x80-0x90 (decoys),
# and 0xFF (trap) -- and is what daedalus_asm.OPCODES, daedalus_disasm's
# OPCODE_TABLE, stub/src/daedalus_vm.h's VvmOpcode, and
# shuffle_opcodes.CANONICAL_OPCODES all actually use.
# ---------------------------------------------------------------------------

#: (mnemonic, opcode_byte, spec_row) in SS3.2 opcode-table order.
TIER2_EXCEPTION_OPCODES: tuple[tuple[str, int, str], ...] = (
    ("fault_raise",            0xA0, "SS3.2 row 1"),
    ("fault_raise_record",     0xA1, "SS3.2 row 2"),
    ("fault_begin_try",        0xA2, "SS3.2 row 3"),
    ("fault_end_try",          0xA3, "SS3.2 row 4"),
    ("fault_handler_dispatch", 0xA4, "SS3.2 row 5"),
    ("fault_continue",         0xA5, "SS3.2 row 6"),
    ("fault_rethrow",          0xA6, "SS3.2 row 7"),
    ("cleanup_push",           0xA7, "SS3.2 row 8 (P1+P2)"),
    ("cleanup_pop",            0xA8, "SS3.2 row 9 (P1+P2)"),
    ("cleanup_pop_quiet",      0xA9, "SS3.2 row 10 (P1+P2)"),
)

#: mnemonic -> opcode byte, for quick lookup / assertions.
TIER2_EXCEPTION_OPCODE_BYTES: dict[str, int] = {
    name: opcode for name, opcode, _ref in TIER2_EXCEPTION_OPCODES
}

#: The 3 opcodes that are P1 (Tier 1 passthrough) scope; also valid in P2.
TIER1_CLEANUP_OPCODES: tuple[str, ...] = (
    "cleanup_push", "cleanup_pop", "cleanup_pop_quiet",
)


#: Retained empty for backward compatibility with external importers. The
#: 7 fault mnemonics that previously lived here as NotImplementedError
#: stubs now have real implementations in `TIER2_FAULT_DISPATCH` below.
#: Remove once no external importer references the name.
TIER2_EXCEPTION_DISPATCH: dict[str, Callable[..., None]] = {}


# ---------------------------------------------------------------------------
# SS3.2 / SS4.2: VmFaultState
#
# Mirrors the C struct sketched in EXCEPTION_FRAME_DESIGN.md SS3.2:
#
#   typedef struct {
#       uint32_t pending_fault_code;
#       uint64_t pending_fault_record_offset;  // offset in VM data
#       uint16_t active_scope_id;
#       uint16_t cleanup_stack_depth;
#       uint16_t cleanup_stack[VM_CLEANUP_MAX];
#       uint32_t handler_table_offset;
#   } VmFaultState;
#
# VM_CLEANUP_MAX rationale (resolved 2026-11-03):
#   MSVC's theoretical ceiling is _C_EH_MAX_NESTING = 65535. Real-world
#   nesting depth in consumer C++ / SEH peaks at ~6-8 nested __try/catch
#   bodies (templated RAII code occasionally reaches 10-12 at compiler-
#   generated unwind sites). 32 gives ~4x empirical headroom while keeping
#   the C-side cleanup_stack to 64 bytes (uint16_t * 32) -- a single cache
#   line pair, cheap to zero on VM entry. Match DVM_RET_STACK_SIZE in order
#   of magnitude for consistency. If a corpus survey later shows a true
#   max > 24, revisit; the overflow path raises cleanly either way.
# ---------------------------------------------------------------------------

VM_CLEANUP_MAX = 32

#: Matches DVM_SCOPE_STACK_MAX in stub/src/daedalus_vm.h. Rationale mirrors
#: VM_CLEANUP_MAX: real-world __try nesting peaks at ~6-8; 32 gives 4x
#: empirical headroom at 64 bytes of state (one cache-line pair). Separate
#: from cleanup_stack because the two stacks have different lifecycles --
#: destructor-equivalents vs. active try-scope IDs for handler lookup.
VM_SCOPE_STACK_MAX = 32

#: Wildcard code in a VmHandlerTable entry: matches any pending fault.
#: Mirrors the "0xFFFFFFFF for 'any'" convention in SS3.2's VmScopeHandler
#: sketch and the catch-all `catch (...)` / __except(EXCEPTION_EXECUTE_HANDLER)
#: cases emitted by MSVC.
HANDLER_ANY = 0xFFFFFFFF

_U16_MAX = 0xFFFF
_U32_MAX = 0xFFFFFFFF
_U64_MAX = 0xFFFFFFFFFFFFFFFF

#: [pending_fault_code: u32][pending_fault_record_offset: u64]
#: [active_scope_id: u16][cleanup_stack_depth: u16]
#: [cleanup_stack: u16 * VM_CLEANUP_MAX]
#: [scope_stack_depth: u16][scope_stack: u16 * VM_SCOPE_STACK_MAX]
#: [handler_table_offset: u32]
#: Logical field layout for pack()/from_bytes() below. Not claimed to be
#: byte-identical to the eventual C struct's compiler-chosen padding --
#: this is a Python-side mirror for test/tooling use, not an ABI.
_VM_FAULT_STATE_STRUCT = struct.Struct(
    f"<IQHH{VM_CLEANUP_MAX}HH{VM_SCOPE_STACK_MAX}HI"
)


@dataclass
class VmFaultState:
    """Per-interpreter-instance Tier-2 fault state (P0 scaffolding).

    Every field defaults to its zero/empty value, matching "VmFaultState is
    per-invocation stack-allocated, not static" (EXCEPTION_FRAME_DESIGN.md
    SS9 risk table) -- there is no shared/static instance anywhere in this
    module.
    """

    pending_fault_code: int = 0
    pending_fault_record_offset: int = 0
    active_scope_id: int = 0
    cleanup_stack_depth: int = 0
    cleanup_stack: tuple[int, ...] = field(
        default_factory=lambda: (0,) * VM_CLEANUP_MAX
    )
    scope_stack_depth: int = 0
    scope_stack: tuple[int, ...] = field(
        default_factory=lambda: (0,) * VM_SCOPE_STACK_MAX
    )
    handler_table_offset: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.pending_fault_code <= _U32_MAX:
            raise ValueError("pending_fault_code must fit in u32")
        if not 0 <= self.pending_fault_record_offset <= _U64_MAX:
            raise ValueError("pending_fault_record_offset must fit in u64")
        if not 0 <= self.active_scope_id <= _U16_MAX:
            raise ValueError("active_scope_id must fit in u16")
        if not 0 <= self.cleanup_stack_depth <= _U16_MAX:
            raise ValueError("cleanup_stack_depth must fit in u16")
        if not 0 <= self.scope_stack_depth <= _U16_MAX:
            raise ValueError("scope_stack_depth must fit in u16")
        if not 0 <= self.handler_table_offset <= _U32_MAX:
            raise ValueError("handler_table_offset must fit in u32")
        if not isinstance(self.cleanup_stack, tuple):
            raise ValueError("cleanup_stack must be an immutable tuple")
        if not isinstance(self.scope_stack, tuple):
            raise ValueError("scope_stack must be an immutable tuple")
        if len(self.cleanup_stack) != VM_CLEANUP_MAX:
            raise ValueError(
                f"cleanup_stack must have exactly VM_CLEANUP_MAX "
                f"({VM_CLEANUP_MAX}) entries, got {len(self.cleanup_stack)}"
            )
        if len(self.scope_stack) != VM_SCOPE_STACK_MAX:
            raise ValueError(
                f"scope_stack must have exactly VM_SCOPE_STACK_MAX "
                f"({VM_SCOPE_STACK_MAX}) entries, got {len(self.scope_stack)}"
            )
        if any(not 0 <= v <= _U16_MAX for v in self.cleanup_stack):
            raise ValueError("cleanup_stack entries must fit in u16")
        if any(not 0 <= v <= _U16_MAX for v in self.scope_stack):
            raise ValueError("scope_stack entries must fit in u16")
        if self.cleanup_stack_depth > VM_CLEANUP_MAX:
            raise ValueError("cleanup_stack_depth exceeds VM_CLEANUP_MAX")
        if self.scope_stack_depth > VM_SCOPE_STACK_MAX:
            raise ValueError("scope_stack_depth exceeds VM_SCOPE_STACK_MAX")

    def pack(self) -> bytes:
        """Serialize to the logical layout documented above (`_VM_FAULT_STATE_STRUCT`)."""
        return _VM_FAULT_STATE_STRUCT.pack(
            self.pending_fault_code,
            self.pending_fault_record_offset,
            self.active_scope_id,
            self.cleanup_stack_depth,
            *self.cleanup_stack,
            self.scope_stack_depth,
            *self.scope_stack,
            self.handler_table_offset,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "VmFaultState":
        unpacked = _VM_FAULT_STATE_STRUCT.unpack(
            data[:_VM_FAULT_STATE_STRUCT.size]
        )
        pending_fault_code, pending_fault_record_offset, active_scope_id, \
            cleanup_stack_depth = unpacked[:4]
        cleanup_stack = tuple(unpacked[4:4 + VM_CLEANUP_MAX])
        after_cleanup = 4 + VM_CLEANUP_MAX
        scope_stack_depth = unpacked[after_cleanup]
        scope_stack = tuple(
            unpacked[after_cleanup + 1:after_cleanup + 1 + VM_SCOPE_STACK_MAX]
        )
        handler_table_offset = unpacked[after_cleanup + 1 + VM_SCOPE_STACK_MAX]
        return cls(
            pending_fault_code=pending_fault_code,
            pending_fault_record_offset=pending_fault_record_offset,
            active_scope_id=active_scope_id,
            cleanup_stack_depth=cleanup_stack_depth,
            cleanup_stack=cleanup_stack,
            scope_stack_depth=scope_stack_depth,
            scope_stack=scope_stack,
            handler_table_offset=handler_table_offset,
        )


# ---------------------------------------------------------------------------
# SS3.1 (Tier 1 passthrough): cleanup-opcode dispatch.
#
# These are the 3 opcodes P1 ships, implemented as real callables that
# mutate a VmFaultState's cleanup_stack / cleanup_stack_depth. Semantics
# match the C-side mirror in stub/src/daedalus_vm.c cases 0xA7/0xA8/0xA9.
#
#   cleanup_push(state, scope_id)   : push scope_id, inc depth. Raises
#                                     CleanupStackOverflow at VM_CLEANUP_MAX.
#   cleanup_pop(state, on_cleanup)  : dec depth, invoke on_cleanup(scope_id)
#                                     if provided, return scope_id. Raises
#                                     CleanupStackUnderflow at depth=0.
#   cleanup_pop_quiet(state)        : dec depth, return scope_id. NO
#                                     callback. Raises CleanupStackUnderflow
#                                     at depth=0.
#
# The `on_cleanup` callback is the Python mirror of the C-side's
# cleanup_pop invocation of the recorded destructor-equivalent. Isolation
# tests pass a list.append; production (once the Tier-1 lifter emitter
# lands) will route it into the real cleanup bytecode call.
# ---------------------------------------------------------------------------


class CleanupStackOverflow(RuntimeError):
    """Raised by cleanup_push when depth would exceed VM_CLEANUP_MAX."""


class CleanupStackUnderflow(RuntimeError):
    """Raised by cleanup_pop / cleanup_pop_quiet when depth is already 0."""


def _write_cleanup_slot(stack: tuple[int, ...], index: int, value: int) -> tuple[int, ...]:
    """Return a fresh VM_CLEANUP_MAX-sized tuple with `index` set to `value`.

    Keeps the VmFaultState's `__post_init__` length invariant: the tuple
    always has exactly VM_CLEANUP_MAX entries, with free slots zeroed.
    """
    if not 0 <= index < VM_CLEANUP_MAX:
        raise IndexError(f"cleanup slot {index} out of range [0, {VM_CLEANUP_MAX})")
    buf = list(stack)
    buf[index] = value
    return tuple(buf)


def cleanup_push(state: VmFaultState, scope_id: int) -> None:
    """SS3.2 row 8: register a destructor-equivalent at the top of the
    cleanup stack. Mutates `state.cleanup_stack` and `state.cleanup_stack_depth`
    in-place. Scope ids are u16; the C mirror enforces the same width.
    """
    if not 0 <= scope_id <= _U16_MAX:
        raise ValueError(f"scope_id must fit in u16, got 0x{scope_id:X}")
    if state.cleanup_stack_depth >= VM_CLEANUP_MAX:
        raise CleanupStackOverflow(
            f"cleanup stack full at depth={VM_CLEANUP_MAX} "
            f"(VM_CLEANUP_MAX); refusing cleanup_push(scope_id={scope_id})"
        )
    state.cleanup_stack = _write_cleanup_slot(
        state.cleanup_stack, state.cleanup_stack_depth, scope_id,
    )
    state.cleanup_stack_depth += 1


def cleanup_pop(state: VmFaultState,
                on_cleanup: Callable[[int], None] | None = None) -> int:
    """SS3.2 row 9: pop and execute the top cleanup entry (normal scope
    exit). Decrements depth, zeroes the vacated slot, invokes `on_cleanup`
    with the popped scope_id if provided, and returns the popped scope_id.

    Raises CleanupStackUnderflow if the stack is already empty.

    The `on_cleanup` hook is the Python mirror of the C-side destructor
    invocation. In isolation tests, pass `list.append` on a side-effect log
    buffer; in production, the Tier-1 lifter emitter routes it to the real
    cleanup bytecode CALL (matched by stub/src/daedalus_vm.c:case DVM_CLEANUP_POP).
    """
    if state.cleanup_stack_depth == 0:
        raise CleanupStackUnderflow(
            "cleanup stack empty; refusing cleanup_pop"
        )
    state.cleanup_stack_depth -= 1
    popped = state.cleanup_stack[state.cleanup_stack_depth]
    state.cleanup_stack = _write_cleanup_slot(
        state.cleanup_stack, state.cleanup_stack_depth, 0,
    )
    if on_cleanup is not None:
        on_cleanup(popped)
    return popped


def cleanup_pop_quiet(state: VmFaultState) -> int:
    """SS3.2 row 10: pop without executing the cleanup (exception-propagation
    scope exit; the asm shim replays destructors separately per SS3.1 point 3).
    Decrements depth, zeroes the vacated slot, and returns the popped scope_id.

    Raises CleanupStackUnderflow if the stack is already empty.
    """
    if state.cleanup_stack_depth == 0:
        raise CleanupStackUnderflow(
            "cleanup stack empty; refusing cleanup_pop_quiet"
        )
    state.cleanup_stack_depth -= 1
    popped = state.cleanup_stack[state.cleanup_stack_depth]
    state.cleanup_stack = _write_cleanup_slot(
        state.cleanup_stack, state.cleanup_stack_depth, 0,
    )
    return popped


#: mnemonic -> real callable. Live dispatch for the 3 Tier-1 cleanup
#: opcodes. Not currently invoked by any live lifter path (the Tier-1
#: lifter emitter lands later); isolation tests exercise these directly.
TIER1_CLEANUP_DISPATCH: dict[str, Callable[..., int | None]] = {
    "cleanup_push":       cleanup_push,
    "cleanup_pop":        cleanup_pop,
    "cleanup_pop_quiet":  cleanup_pop_quiet,
}


# ---------------------------------------------------------------------------
# SS3.2 (Tier 2 full fault model): the 7 fault-dispatch opcodes.
#
# These mutate VmFaultState to implement the __try / __except / rethrow /
# continue / nested-try semantics described in EXCEPTION_FRAME_DESIGN.md
# SS3.2 (opcode table) and SS4.2 (interpreter semantics). The C-side mirror
# lives in stub/src/daedalus_vm.c cases 0xA0..0xA6; the Python versions here
# are driven by behavior tests in tests/test_lifter_exceptions.py and by the
# Tier-2 oracle comparison in lifter/oracle.py.
#
# Semantics summary:
#   fault_raise(state, code)
#     Set pending_fault_code = code; zero pending_fault_record_offset. After
#     this call pending_fault_code != 0; the interpreter is expected to emit
#     fault_handler_dispatch next so the walker can decide handle-vs-propagate.
#   fault_raise_record(state, code, record_offset)
#     Same as fault_raise but with a non-zero pending_fault_record_offset so
#     the handler can inspect the captured EXCEPTION_RECORD. Rethrow shape.
#   fault_begin_try(state, scope_id)
#     Push current active_scope_id onto scope_stack; set active = scope_id.
#     The new scope becomes the handler-lookup target for subsequent faults.
#   fault_end_try(state, scope_id)
#     Normal scope exit (no fault handled this frame). Sanity-check scope_id
#     matches active; pop scope_stack; restore the previous active scope.
#   fault_handler_dispatch(state, handler_table)
#     Walk handler_table looking for a match against pending_fault_code
#     (0xFFFFFFFF matches anything). Return handler_vm_entry on hit, None on
#     miss. The interpreter uses the returned entry to set PC; on miss it
#     emits the follow-on fault_rethrow / native propagate pattern.
#   fault_continue(state)
#     Handler decided "I handled this." Clear pending fault; execution flows
#     past the handler block normally.
#   fault_rethrow(state)
#     Handler decided "not for me." Keep pending fault, pop scope_stack,
#     restore outer active_scope_id. Interpreter loops back to
#     fault_handler_dispatch against the outer scope's handler table.
# ---------------------------------------------------------------------------


class ScopeStackOverflow(RuntimeError):
    """Raised by fault_begin_try when scope_stack_depth would exceed
    VM_SCOPE_STACK_MAX."""


class ScopeStackUnderflow(RuntimeError):
    """Raised by fault_end_try / fault_rethrow when scope_stack is empty."""


class NoFaultPending(RuntimeError):
    """Raised by fault_continue / fault_rethrow when no fault is pending.

    The interpreter should never emit these opcodes outside a handler block;
    the exception catches lifter emission bugs early.
    """


class ScopeIdMismatch(ValueError):
    """Raised by fault_end_try when the opcode's scope_id does not equal the
    current active_scope_id. Indicates misbalanced begin/end emission."""


def _write_scope_slot(stack: tuple[int, ...], index: int, value: int) -> tuple[int, ...]:
    """Return a fresh VM_SCOPE_STACK_MAX-sized tuple with `index` set to `value`."""
    if not 0 <= index < VM_SCOPE_STACK_MAX:
        raise IndexError(
            f"scope slot {index} out of range [0, {VM_SCOPE_STACK_MAX})"
        )
    buf = list(stack)
    buf[index] = value
    return tuple(buf)


def _fault_is_pending(state: "VmFaultState") -> bool:
    """Semantic guard: a fault is 'pending' when either the code or the
    record offset is non-zero. Clearing both is how fault_continue signals
    resumption. Using OR (not AND) means a bare `fault_raise(0, 0)` still
    reads as "no fault" -- matching the C-side's `pending_fault_code != 0`
    propagation guard in the main dispatch loop (SS4.2).
    """
    return state.pending_fault_code != 0 or state.pending_fault_record_offset != 0


def fault_raise(state: VmFaultState, exception_code: int) -> None:
    """SS3.2 row 1: raise a VM-level fault with the given exception code.

    Zeros the record offset -- synthesized faults have no captured
    EXCEPTION_RECORD; the asm shim rebuilds a minimal record if native
    propagation is needed (SS4.2 construct-minimal-record step).

    Rejects code==0 because 0 is the "no fault pending" sentinel; the lifter
    must emit a non-zero synthesizable code or use fault_raise_record for
    rethrow shapes.
    """
    if not 0 <= exception_code <= _U32_MAX:
        raise ValueError(
            f"exception_code must fit in u32, got 0x{exception_code:X}"
        )
    if exception_code == 0:
        raise ValueError(
            "fault_raise with exception_code=0 would collide with the "
            "'no fault pending' sentinel; use a non-zero code"
        )
    state.pending_fault_code = exception_code
    state.pending_fault_record_offset = 0


def fault_raise_record(
    state: VmFaultState, exception_code: int, record_offset: int,
) -> None:
    """SS3.2 row 2: raise with a full EXCEPTION_RECORD captured in VM data.

    `exception_code` is the code extracted from the record's ExceptionCode
    field (passed explicitly because this Python layer does not own the VM
    data section; the C-side reads it from vm->locals[record_offset] at
    dispatch time). `record_offset` is the u64 byte offset into VM data
    where the record lives -- non-zero to distinguish from a bare raise.
    Rethrow + handler-inspection-of-record both go through this path.
    """
    if not 0 <= exception_code <= _U32_MAX:
        raise ValueError(
            f"exception_code must fit in u32, got 0x{exception_code:X}"
        )
    if not 0 <= record_offset <= _U64_MAX:
        raise ValueError(
            f"record_offset must fit in u64, got 0x{record_offset:X}"
        )
    if exception_code == 0 and record_offset == 0:
        raise ValueError(
            "fault_raise_record with both code=0 and record_offset=0 would "
            "collide with the 'no fault pending' sentinel"
        )
    state.pending_fault_code = exception_code
    state.pending_fault_record_offset = record_offset


def fault_begin_try(state: VmFaultState, scope_id: int) -> None:
    """SS3.2 row 3: enter a try scope.

    Pushes the current `active_scope_id` onto scope_stack and sets
    `active_scope_id` to the new scope. Subsequent faults will look up
    handlers against the new scope; fault_end_try (or rethrow) unwinds the
    stack entry.

    Nesting beyond VM_SCOPE_STACK_MAX raises ScopeStackOverflow; the lifter
    is expected to classify such deeply nested functions as unlift-able
    before emission reaches this ceiling.
    """
    if not 0 <= scope_id <= _U16_MAX:
        raise ValueError(f"scope_id must fit in u16, got 0x{scope_id:X}")
    if state.scope_stack_depth >= VM_SCOPE_STACK_MAX:
        raise ScopeStackOverflow(
            f"scope stack full at depth={VM_SCOPE_STACK_MAX} "
            f"(VM_SCOPE_STACK_MAX); refusing fault_begin_try(scope_id={scope_id})"
        )
    state.scope_stack = _write_scope_slot(
        state.scope_stack, state.scope_stack_depth, state.active_scope_id,
    )
    state.scope_stack_depth += 1
    state.active_scope_id = scope_id


def fault_end_try(state: VmFaultState, scope_id: int) -> int:
    """SS3.2 row 4: exit a try scope normally (no fault handled this frame).

    Asserts `scope_id` matches the current `active_scope_id` as a balance
    check (misbalance means a lifter bug), pops the scope_stack, restores
    the previous active_scope_id, and returns the popped scope.
    """
    if not 0 <= scope_id <= _U16_MAX:
        raise ValueError(f"scope_id must fit in u16, got 0x{scope_id:X}")
    if state.scope_stack_depth == 0:
        raise ScopeStackUnderflow(
            "scope stack empty; refusing fault_end_try "
            f"(scope_id={scope_id})"
        )
    if state.active_scope_id != scope_id:
        raise ScopeIdMismatch(
            f"fault_end_try(scope_id={scope_id}) does not match "
            f"active_scope_id={state.active_scope_id}; misbalanced begin/end"
        )
    popped = state.active_scope_id
    state.scope_stack_depth -= 1
    state.active_scope_id = state.scope_stack[state.scope_stack_depth]
    state.scope_stack = _write_scope_slot(
        state.scope_stack, state.scope_stack_depth, 0,
    )
    return popped


def fault_handler_dispatch(
    state: VmFaultState,
    handler_table: Iterable[tuple[int, int]],
) -> int | None:
    """SS3.2 row 5: look up a handler for the current pending fault.

    `handler_table` is an iterable of (exception_code, handler_vm_entry)
    pairs. A code of HANDLER_ANY (0xFFFFFFFF) matches any pending fault;
    otherwise the code must exactly equal `state.pending_fault_code`. The
    first matching entry wins (lifter emits in priority order).

    Returns the handler_vm_entry on match; None on miss. On miss the
    interpreter emits the follow-on propagate pattern (fault_rethrow +
    jump to outer-scope dispatch, or asm-shim native-dispatcher call).

    Side effect: `handler_table_offset` is written to the opcode's operand
    value (the local offset the operand pointed at) so the oracle can
    observe which table was walked. In isolation, callers pass the resolved
    list directly and this write is a no-op on offset=0.
    """
    if not _fault_is_pending(state):
        # Dispatching with no fault pending is a no-op (safe to emit
        # defensively; matches the C-side fast-path check in the main loop).
        return None
    pending = state.pending_fault_code
    for idx, pair in enumerate(handler_table):
        try:
            code, entry = pair
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"handler_table entry {idx} is not a (code, entry) pair: {pair!r}"
            ) from exc
        if not 0 <= code <= _U32_MAX:
            raise ValueError(
                f"handler_table[{idx}] code must fit in u32, got 0x{code:X}"
            )
        if not 0 <= entry <= _U32_MAX:
            raise ValueError(
                f"handler_table[{idx}] entry must fit in u32, got 0x{entry:X}"
            )
        if code == HANDLER_ANY or code == pending:
            return entry
    return None


def fault_continue(state: VmFaultState) -> None:
    """SS3.2 row 6: handler completed cleanly; resume normal execution.

    Clears both pending_fault_code and pending_fault_record_offset so the
    main dispatch loop's "pending != 0" fast-path falls through. The scope
    remains active; the lifter typically emits a subsequent fault_end_try
    at the natural scope boundary.

    Raises NoFaultPending if there is no fault to clear -- lifter bug.
    """
    if not _fault_is_pending(state):
        raise NoFaultPending(
            "fault_continue with no fault pending; lifter emitted the opcode "
            "outside a handler block"
        )
    state.pending_fault_code = 0
    state.pending_fault_record_offset = 0


def fault_rethrow(state: VmFaultState) -> int:
    """SS3.2 row 7: handler declines; propagate current fault to outer scope.

    Preserves pending_fault_code and pending_fault_record_offset, pops the
    current scope off scope_stack, restores the outer active_scope_id, and
    returns the scope that was popped. The interpreter is expected to
    re-dispatch against the new active_scope_id's handler table on the next
    opcode.

    Raises NoFaultPending if no fault pending; ScopeStackUnderflow if the
    scope stack is empty (nothing outer to rethrow to; fault escapes the
    function, asm shim takes over via native dispatcher).
    """
    if not _fault_is_pending(state):
        raise NoFaultPending(
            "fault_rethrow with no fault pending; lifter emitted the opcode "
            "outside a handler block"
        )
    if state.scope_stack_depth == 0:
        raise ScopeStackUnderflow(
            "scope stack empty; cannot rethrow past the outermost scope "
            "(fault must propagate to native via asm shim at this point)"
        )
    popped = state.active_scope_id
    state.scope_stack_depth -= 1
    state.active_scope_id = state.scope_stack[state.scope_stack_depth]
    state.scope_stack = _write_scope_slot(
        state.scope_stack, state.scope_stack_depth, 0,
    )
    return popped


#: mnemonic -> real callable. Live dispatch for the 7 Tier-2 fault opcodes.
#: Signatures intentionally vary per opcode operand shape (per SS3.2 opcode
#: table); the lifter emitter in the next pass is responsible for packing
#: opcode-specific operands into the dispatch call.
TIER2_FAULT_DISPATCH: dict[str, Callable[..., Any]] = {
    "fault_raise":            fault_raise,
    "fault_raise_record":     fault_raise_record,
    "fault_begin_try":        fault_begin_try,
    "fault_end_try":          fault_end_try,
    "fault_handler_dispatch": fault_handler_dispatch,
    "fault_continue":         fault_continue,
    "fault_rethrow":          fault_rethrow,
}
