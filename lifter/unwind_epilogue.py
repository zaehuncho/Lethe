"""Byte-level model of the x64 unwinder's epilogue test (UNWIND_INFO version 1).

`RtlVirtualUnwind` decides whether a control PC is inside an epilogue by
decoding the code bytes at that PC, not by consulting unwind data: an optional
`add rsp, imm` or `lea rsp, [frame register + disp]`, any number of one-byte or
REX-prefixed register pops, an optional REPNE prefix, then a return or a jump
that leaves the function. When it is, the language handler is not called and
the frame is unwound by simulating those instructions. The test runs inside
the prolog as well; ntdll 10.0.26100 skips it only for an unchained range
without unwind codes.

`scan` reproduces that decision byte for byte, including the cases where the
unwinder's fixed-length skips disagree with a real decode (it takes the fourth
byte of `lea rsp, [r12 + index + disp8]` for the end of the instruction).
tests/test_lifter_unwind_epilogue_model.py compares it with ntdll on the
running system.

`strict_ret_epilogue` is the much narrower shape whose original bytes the
packer may keep at a native call's return address (lifter/exception_policy.py).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Sequence

#: Upper bound for one kept epilogue: `add rsp, imm32`, sixteen REX pops, ret.
MAX_PRESERVED_BYTES = 40
#: The Win64 home space every callee may overwrite above its return address.
HOME_SPACE_BYTES = 0x20


@dataclass(frozen=True)
class Scan:
    """`in_epilogue` is None when the decision needs bytes past the supplied
    range (the unwinder would keep reading whatever follows). `examined` is one
    past the last offset the decision read."""

    in_epilogue: bool | None
    examined: int


class _OutOfRange(Exception):
    pass


def scan(code: Sequence[int], offset: int, *, frame_register: int = 0,
         chained: bool = False,
         leaves_function: Callable[[int], bool] | None = None) -> Scan:
    """The unwinder's epilogue decision for a PC at `offset` of `code`, the
    bytes of one RUNTIME_FUNCTION range.

    `frame_register` and `chained` come from that range's own UNWIND_INFO.
    A jump whose target lies outside the range is an epilogue unless
    `leaves_function(target offset)` says it stays in the function (a sibling
    fragment other than at the primary's first byte); without the callback
    every such jump leaves."""
    size = len(code)
    examined = offset

    def at(index: int) -> int:
        nonlocal examined
        if not 0 <= index < size:
            raise _OutOfRange
        examined = max(examined, index + 1)
        return code[index]

    def decide() -> bool:
        cursor = offset
        first = at(cursor)
        if first == 0x48 and at(cursor + 1) == 0x83 and at(cursor + 2) == 0xC4:
            cursor += 4
        elif first == 0x48 and at(cursor + 1) == 0x81 and at(cursor + 2) == 0xC4:
            cursor += 7
        elif (first & 0xFE) == 0x48 and at(cursor + 1) == 0x8D:
            modrm = at(cursor + 2)
            register = ((first & 1) << 3) | (modrm & 7)
            if register and register == frame_register:
                if (modrm & 0xF8) == 0x60:
                    cursor += 4
                elif (modrm & 0xF8) == 0xA0:
                    cursor += 7
        while True:
            byte = at(cursor)
            if (byte & 0xF8) == 0x58:
                cursor += 1
            elif (byte & 0xF0) == 0x40 and (at(cursor + 1) & 0xF8) == 0x58:
                cursor += 2
            else:
                break
        byte = at(cursor)
        if byte == 0xF2:
            cursor += 1
            byte = at(cursor)
        if byte in (0xC3, 0xC2):
            return True
        if byte == 0xF3:
            return at(cursor + 1) == 0xC3
        if byte in (0xEB, 0xE9):
            if byte == 0xEB:
                displacement = at(cursor + 1)
                target = cursor + 2 + (
                    displacement - 256 if displacement >= 128 else displacement)
            else:
                raw = bytes(at(cursor + 1 + index) for index in range(4))
                target = cursor + 5 + struct.unpack("<i", raw)[0]
            if target < 0 or target >= size:
                return leaves_function is None or bool(leaves_function(target))
            return target == 0 and not chained
        if byte == 0xFF:
            return at(cursor + 1) == 0x25
        if (byte & 0xF8) == 0x48 and at(cursor + 1) == 0xFF:
            return (at(cursor + 2) & 0x38) == 0x20
        return False

    try:
        return Scan(decide(), examined)
    except _OutOfRange:
        return Scan(None, examined)


@dataclass(frozen=True)
class StrictEpilogue:
    """One `add rsp, imm; pop ...; ret` epilogue. `pops` are the popped
    register numbers in order; `instruction_lengths` the real instruction
    boundaries, for comparison with an independent decode."""

    size: int
    stack_adjust: int
    pops: tuple[int, ...]
    instruction_lengths: tuple[int, ...]


def parse_strict_ret_epilogue(
        code: Sequence[int], offset: int) -> StrictEpilogue | str:
    """The kept-bytes grammar at `offset`, or the reason it does not apply.

    Grammar: `48 83 C4 ib` or `48 81 C4 id` with an immediate of at least the
    home space, then `58..5F` (not `5C`, pop rsp) or `41 58..5F` pops, then
    `C3`. The reason strings complete the sentence "native call at ... returns
    into an epilogue of a handler-bearing function: <reason>"."""
    size = len(code)

    def at(index: int) -> int | None:
        return code[index] if 0 <= index < size else None

    not_canonical = "the epilogue is not the canonical add rsp / pop / ret sequence"
    cursor = offset
    lengths = []
    first = at(cursor)
    if first == 0x48 and at(cursor + 1) == 0x83 and at(cursor + 2) == 0xC4:
        immediate = at(cursor + 3)
        if immediate is None:
            return "the epilogue runs past the end of its range"
        if immediate >= 0x80:
            return not_canonical
        length = 4
    elif first == 0x48 and at(cursor + 1) == 0x81 and at(cursor + 2) == 0xC4:
        if cursor + 7 > size:
            return "the epilogue runs past the end of its range"
        immediate, = struct.unpack("<i", bytes(code[cursor + 3:cursor + 7]))
        if immediate < 0:
            return not_canonical
        length = 7
    elif first is not None and (first & 0xFE) == 0x48 and at(cursor + 1) == 0x8D:
        return "the epilogue restores RSP through a frame register"
    else:
        return ("the epilogue reads stack slots inside the callee's home space "
                "(no add rsp before its pops or ret)")
    if immediate < HOME_SPACE_BYTES:
        return ("the epilogue reads stack slots inside the callee's home space "
                f"(add rsp, 0x{immediate:X})")
    cursor += length
    lengths.append(length)
    pops = []
    while True:
        byte = at(cursor)
        if byte is None:
            return "the epilogue runs past the end of its range"
        if (byte & 0xF8) == 0x58:
            if byte == 0x5C:
                return not_canonical
            pops.append(byte & 7)
            cursor += 1
            lengths.append(1)
        elif (byte & 0xF0) == 0x40 and ((at(cursor + 1) or 0) & 0xF8) == 0x58:
            if byte != 0x41:
                return not_canonical
            pops.append(8 | (code[cursor + 1] & 7))
            cursor += 2
            lengths.append(2)
        else:
            break
    if byte in (0xEB, 0xE9, 0xFF) or (byte & 0xF8) == 0x48:
        return ("the epilogue ends in a jump, whose classification depends on "
                "the function table")
    if byte != 0xC3:
        return not_canonical
    lengths.append(1)
    cursor += 1
    if cursor - offset > MAX_PRESERVED_BYTES:
        return (f"the epilogue is longer than the {MAX_PRESERVED_BYTES} bytes "
                "that may stay native")
    return StrictEpilogue(cursor - offset, immediate, tuple(pops), tuple(lengths))


def strict_ret_epilogue(code: Sequence[int], offset: int) -> int | None:
    """Length of the kept-bytes grammar at `offset`, or None."""
    parsed = parse_strict_ret_epilogue(code, offset)
    return parsed.size if isinstance(parsed, StrictEpilogue) else None


__all__ = [
    "HOME_SPACE_BYTES",
    "MAX_PRESERVED_BYTES",
    "Scan",
    "StrictEpilogue",
    "parse_strict_ret_epilogue",
    "scan",
    "strict_ret_epilogue",
]
