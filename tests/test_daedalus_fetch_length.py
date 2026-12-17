"""Pin the paged VM's instruction-length table to the assembler's ISA.

stub/src/daedalus_vm.c (dvm_fetch_length) decides whether an instruction near
the end of an authenticated bytecode page really spans into the next page.  A
length that is too SHORT would make a handler read operand bytes that were
never fetched, so every base-ISA entry must equal 1 + operand width from
daedalus_asm.OPCODES and shuffle_opcodes.CANONICAL_OPCODES, and every opcode
outside the contiguous 0x00..0x3A base ISA must fall back to the full fetch window.
"""
from __future__ import annotations

import re
from pathlib import Path

from daedalus import daedalus_asm, shuffle_opcodes

ROOT = Path(__file__).resolve().parents[1]
VM_SOURCE = ROOT / "stub" / "src" / "daedalus_vm.c"
VM_HEADER = ROOT / "stub" / "src" / "daedalus_vm.h"
BASE_ISA_LAST = 0x3A


def _fetch_length_function() -> str:
    source = VM_SOURCE.read_text(encoding="utf-8")
    start = source.index("static __forceinline uint32_t dvm_fetch_length(uint8_t op)")
    return source[start:source.index("\n}\n", start)]


def _c_enum_values() -> dict[str, int]:
    header = VM_HEADER.read_text(encoding="utf-8")
    return {name: int(value, 16)
            for name, value in re.findall(r"\b(DVM_[A-Z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+)",
                                          header)}


def _explicit_lengths() -> dict[str, int]:
    body = _fetch_length_function()
    lengths: dict[str, int] = {}
    pending: list[str] = []
    for line in body.splitlines():
        pending.extend(re.findall(r"case\s+(DVM_[A-Z0-9_]+)\s*:", line))
        returned = re.search(r"return\s+(\d+)u;", line)
        if returned and pending:
            for name in pending:
                lengths[name] = int(returned.group(1))
            pending = []
    return lengths


def test_fetch_window_covers_the_longest_instruction() -> None:
    body = VM_SOURCE.read_text(encoding="utf-8")
    window = int(re.search(r"#define DVM_FETCH_WINDOW (\d+)u", body).group(1))
    header = VM_HEADER.read_text(encoding="utf-8")
    assert re.search(r"uint8_t\s+fetch_window\[%d\];" % window, header)
    widest = max(width for _op, width, _kind in daedalus_asm.OPCODES.values())
    assert window == 1 + widest
    assert "return op <= DVM_STORE128A ? 1u : DVM_FETCH_WINDOW;" in _fetch_length_function()


def test_every_base_isa_length_matches_the_assembler() -> None:
    enum = _c_enum_values()
    explicit = _explicit_lengths()
    assert enum["DVM_STORE128A"] == BASE_ISA_LAST
    by_value = {value: name for name, value in enum.items()}
    asm = {opcode: width for opcode, width, _kind in daedalus_asm.OPCODES.values()}
    canonical = {opcode: width
                 for opcode, width, _kind in shuffle_opcodes.CANONICAL_OPCODES.values()}
    assert set(range(BASE_ISA_LAST + 1)) <= set(asm)
    for opcode in range(BASE_ISA_LAST + 1):
        name = by_value[opcode]
        c_length = explicit.get(name, 1)
        assert c_length == 1 + asm[opcode], name
        assert c_length == 1 + canonical[opcode], name
    for name in explicit:
        assert enum[name] <= BASE_ISA_LAST, f"{name} is outside the frozen base ISA"
