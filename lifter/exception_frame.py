"""lifter/exception_frame.py -- exception-frame opcode scaffolding + Tier-1 dispatch.

Covers two slices of `lifter/EXCEPTION_FRAME_DESIGN.md`:

  - SS3.2 opcode-space reservation (0xA0-0xA9) for all 10 mnemonics
  - SS3.1 (Tier 1) cleanup-opcode dispatch for the 3 cleanup mnemonics,
    with REAL state manipulation (no more NotImplementedError stubs)
  - SS3.2 (Tier 2) fault-opcode dispatch -- still NotImplementedError
    stubs; the 7 fault mnemonics are the next round

Companion wire-format changes (additive, no existing-opcode behavior
change):
  - daedalus/daedalus_asm.py     OPCODES[mnemonic] for the 10 opcodes below
  - daedalus/daedalus_disasm.py  OPCODE_TABLE[byte] mirror of the same
  - stub/src/daedalus_vm.h       VvmOpcode enum constants + cleanup fields
  - stub/src/daedalus_vm.c       dispatch cases for 0xA7/0xA8/0xA9

Live-path contact surface:
  - `TIER1_CLEANUP_DISPATCH` holds real callables; nothing in the live
    lift/pack pipeline calls into it yet (lifter emission for the Tier-1
    passthrough path lands in a later pass per SS3.3), but the dispatch
    functions themselves are production-ready.
  - `TIER2_EXCEPTION_DISPATCH` still has the 7 fault stubs raising
    NotImplementedError; the 3 cleanup entries are removed (they moved
    to TIER1_CLEANUP_DISPATCH).
  - daedalus_ref.py's RefVM does not call into either dispatch table;
    Tier-1 cleanup is exercised via the C-side VM (stub/src/daedalus_vm.c)
    and via these Python helpers in isolation tests.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable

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


def _make_stub(mnemonic: str) -> Callable[..., None]:
    """Build a dispatch-table stub for `mnemonic` that raises NotImplementedError.

    Matches the project's existing fault convention (DaedalusError /
    NativeOpUnsupported in daedalus_ref.py raise rather than silently no-op)
    without claiming any Tier-2 semantics -- that is the whole point of this
    being P0 scaffolding.
    """

    def _stub(*args, **kwargs):
        raise NotImplementedError(
            f"tier2 exception opcode {mnemonic} not yet implemented"
        )

    _stub.__name__ = f"_stub_{mnemonic}"
    _stub.__qualname__ = f"_stub_{mnemonic}"
    _stub.__doc__ = (
        f"P0 scaffolding stub for `{mnemonic}` "
        f"(lifter/EXCEPTION_FRAME_DESIGN.md SS3.2). Not implemented."
    )
    return _stub


#: Tier-2 fault opcodes still waiting for behavior. 7 of the 10 reserved
#: mnemonics live here as NotImplementedError-raising stubs; the 3 cleanup
#: mnemonics moved to TIER1_CLEANUP_DISPATCH below once they got real
#: implementations. A later agent replaces each stub with the real Tier-2
#: handler; nothing in this pass calls into this table from a live code
#: path.
TIER2_EXCEPTION_DISPATCH: dict[str, Callable[..., None]] = {
    name: _make_stub(name)
    for name, _opcode, _ref in TIER2_EXCEPTION_OPCODES
    if name not in TIER1_CLEANUP_OPCODES
}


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

_U16_MAX = 0xFFFF
_U32_MAX = 0xFFFFFFFF
_U64_MAX = 0xFFFFFFFFFFFFFFFF

#: [pending_fault_code: u32][pending_fault_record_offset: u64]
#: [active_scope_id: u16][cleanup_stack_depth: u16]
#: [cleanup_stack: u16 * VM_CLEANUP_MAX][handler_table_offset: u32]
#: Logical field layout for pack()/from_bytes() below. Not claimed to be
#: byte-identical to the eventual C struct's compiler-chosen padding --
#: this is a Python-side mirror for test/tooling use, not an ABI.
_VM_FAULT_STATE_STRUCT = struct.Struct(
    f"<IQHH{VM_CLEANUP_MAX}HI"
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
        if not 0 <= self.handler_table_offset <= _U32_MAX:
            raise ValueError("handler_table_offset must fit in u32")
        if not isinstance(self.cleanup_stack, tuple):
            raise ValueError("cleanup_stack must be an immutable tuple")
        if len(self.cleanup_stack) != VM_CLEANUP_MAX:
            raise ValueError(
                f"cleanup_stack must have exactly VM_CLEANUP_MAX "
                f"({VM_CLEANUP_MAX}) entries, got {len(self.cleanup_stack)}"
            )
        if any(not 0 <= v <= _U16_MAX for v in self.cleanup_stack):
            raise ValueError("cleanup_stack entries must fit in u16")
        if self.cleanup_stack_depth > VM_CLEANUP_MAX:
            raise ValueError("cleanup_stack_depth exceeds VM_CLEANUP_MAX")

    def pack(self) -> bytes:
        """Serialize to the logical layout documented above (`_VM_FAULT_STATE_STRUCT`)."""
        return _VM_FAULT_STATE_STRUCT.pack(
            self.pending_fault_code,
            self.pending_fault_record_offset,
            self.active_scope_id,
            self.cleanup_stack_depth,
            *self.cleanup_stack,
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
        handler_table_offset = unpacked[4 + VM_CLEANUP_MAX]
        return cls(
            pending_fault_code=pending_fault_code,
            pending_fault_record_offset=pending_fault_record_offset,
            active_scope_id=active_scope_id,
            cleanup_stack_depth=cleanup_stack_depth,
            cleanup_stack=cleanup_stack,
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
