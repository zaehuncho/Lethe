"""lifter/import_dispatch.py -- RIP-displacement IAT indirect-call P0 scaffolding.

This module is SCAFFOLDING ONLY (no runtime import-resolution semantics). It
gives a later agent the opcode-space reservation, descriptor struct, and
dispatch-table stub described in `lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md`
SS3.2/SS3.3/SS8, so P1 can be turned on without reshaping the VM.

Companion wire-format changes (additive, no existing-opcode behavior
change):
  - daedalus/daedalus_asm.py     OPCODES[mnemonic] for the 2 opcodes below
  - daedalus/daedalus_disasm.py  OPCODE_TABLE[byte] mirror of the same
  - daedalus/shuffle_opcodes.py  CANONICAL_OPCODES mirror of the same
  - stub/src/daedalus_vm.h       VvmOpcode enum constants (not dispatched)

Superseded for `call_import` (2026-11-16): the lifter now emits
`call_import <window_qwords>` for native call-outs with a different operand
meaning (argument-window size, not an import index), implemented in
daedalus_ref.py (RefVM `callout=` hook), lifter/oracle.py (UnicornCallout),
stub/src/daedalus_vm.c (DVM_CALL_IMPORT) and stub/src/daedalus_x64_callout.asm;
see INDIRECT_CALL_RIP_DISP_DESIGN.md SS11.1. Nothing in this module is used by
that path: IMPORT_DISPATCH and ImportDescriptor remain unused scaffolding, and
`jmp_import` is still not emitted or dispatched.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable

# ---------------------------------------------------------------------------
# SS3.2 / SS8: opcode space reservation (0xB0-0xB1)
#
# Range note: SS3.2 names 0x2B/0x2C as the example reservation ("0x2B is
# already seeded in the current opcode table as n_call_ptr per the lifter
# audit; this track formalizes its ABI and adds 0x2C"). That plan is stale:
#   - 0x2B (n_call_ptr) is defined with operand kind 'none' (pops the function
#     pointer and argc from the stack). The P1 design requires `import_index:
#     u16` (operand kind 'imm', width 2). Re-defining 0x2B would break the
#     existing n_call_ptr wire-format round-trip.
#   - 0x2C is defined as `div` with operand kind 'none'. Same problem.
# Both would be ABI-breaking repurposings. The directive's "pick next free
# range starting at 0xB0" is applied here: 0xB0 and 0xB1 are both free in
# daedalus_asm.OPCODES, daedalus_disasm's OPCODE_TABLE, stub/src/
# daedalus_vm.h's VvmOpcode, and shuffle_opcodes.CANONICAL_OPCODES. The
# range is immediately above the Tier-2 exception block (0xA0-0xA9, per
# lifter/EXCEPTION_FRAME_DESIGN.md SS8) and clear of 0x00-0x37 real
# opcodes, 0x80-0x90 decoys, and 0xFF trap.
# ---------------------------------------------------------------------------

#: (mnemonic, opcode_byte, spec_row) in SS3.2 opcode-table order.
IMPORT_OPCODES: tuple[tuple[str, int, str], ...] = (
    ("call_import", 0xB0, "SS3.2 row 1"),
    ("jmp_import",  0xB1, "SS3.2 row 2"),
)

#: mnemonic -> opcode byte, for quick lookup / assertions.
IMPORT_OPCODE_BYTES: dict[str, int] = {
    name: opcode for name, opcode, _ref in IMPORT_OPCODES
}


def _make_stub(mnemonic: str) -> Callable[..., None]:
    """Build a dispatch-table stub for `mnemonic` that raises NotImplementedError.

    Matches the project's existing fault convention (DaedalusError /
    NativeOpUnsupported in daedalus_ref.py raise rather than silently no-op)
    and the Tier-2 exception scaffolding pattern (lifter/exception_frame.py)
    without claiming any P1 semantics -- that is the whole point of this
    being P0 scaffolding.
    """

    def _stub(*args, **kwargs):
        raise NotImplementedError(
            f"indirect-call opcode {mnemonic} not yet implemented"
        )

    _stub.__name__ = f"_stub_{mnemonic}"
    _stub.__qualname__ = f"_stub_{mnemonic}"
    _stub.__doc__ = (
        f"P0 scaffolding stub for `{mnemonic}` "
        f"(lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md SS3.2). Not implemented."
    )
    return _stub


#: mnemonic -> stub callable. A later agent replaces each entry's target
#: with the real P1 handler; nothing in this pass calls into this table
#: from a live code path.
IMPORT_DISPATCH: dict[str, Callable[..., None]] = {
    name: _make_stub(name) for name, _opcode, _ref in IMPORT_OPCODES
}


# ---------------------------------------------------------------------------
# SS3.3: ImportDescriptor
#
# Mirrors the C struct sketched in INDIRECT_CALL_RIP_DISP_DESIGN.md SS3.3:
#
#   typedef struct {
#       uint32_t iat_rva;        // RVA of the IAT slot in the OUTPUT image
#       uint32_t name_hash;      // hash of "DLL!Symbol" for integrity check
#       uint16_t flags;          // e.g. IS_FORWARDED, IS_ORDINAL
#       uint16_t reserved;
#   } ImportDescriptor;
#
# Total size: 12 bytes (<IIHH). flags carries IS_FORWARDED and IS_ORDINAL
# per the spec; additional bits reserved for future (e.g. API_SET), zero
# for now. `reserved` is explicit padding to keep the C and Python layouts
# byte-identical.
# ---------------------------------------------------------------------------

#: Flag: this import resolves via a forwarded entry at runtime.
#: Triggers runtime re-resolution via GetProcAddress path per SS10 risk row.
IMPORT_FLAG_IS_FORWARDED: int = 1 << 0

#: Flag: this import is bound by ordinal rather than by name hash.
#: `name_hash` is ignored when this bit is set.
IMPORT_FLAG_IS_ORDINAL: int = 1 << 1

_U16_MAX = 0xFFFF
_U32_MAX = 0xFFFFFFFF

#: [iat_rva: u32][name_hash: u32][flags: u16][reserved: u16]
#: Logical field layout for pack()/from_bytes() below. Byte-identical to the
#: eventual C struct per SS3.3's natural alignment (12 bytes, no padding).
_IMPORT_DESCRIPTOR_STRUCT = struct.Struct("<IIHH")

IMPORT_DESCRIPTOR_SIZE: int = _IMPORT_DESCRIPTOR_STRUCT.size
assert IMPORT_DESCRIPTOR_SIZE == 12, (
    f"ImportDescriptor must be 12 bytes, got {IMPORT_DESCRIPTOR_SIZE}"
)


@dataclass
class ImportDescriptor:
    """Per-virtualized-function import descriptor entry (P0 scaffolding).

    Emitted in the function's descriptor data section at pack time per
    SS3.3; the VM interpreter reads it to resolve the actual call target at
    runtime. In P0 nothing emits or consumes these -- the dataclass exists
    so a later agent writing the P1 emitter and interpreter path has a
    stable Python mirror with the finalized field order and sizes.
    """

    iat_rva: int = 0
    name_hash: int = 0
    flags: int = 0
    reserved: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.iat_rva <= _U32_MAX:
            raise ValueError("iat_rva must fit in u32")
        if not 0 <= self.name_hash <= _U32_MAX:
            raise ValueError("name_hash must fit in u32")
        if not 0 <= self.flags <= _U16_MAX:
            raise ValueError("flags must fit in u16")
        if not 0 <= self.reserved <= _U16_MAX:
            raise ValueError("reserved must fit in u16")

    def pack(self) -> bytes:
        """Serialize to the SS3.3 wire layout (`_IMPORT_DESCRIPTOR_STRUCT`)."""
        return _IMPORT_DESCRIPTOR_STRUCT.pack(
            self.iat_rva,
            self.name_hash,
            self.flags,
            self.reserved,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "ImportDescriptor":
        return cls(*_IMPORT_DESCRIPTOR_STRUCT.unpack(data[:IMPORT_DESCRIPTOR_SIZE]))
