"""The MXCSR audit must not read a function's switch tables as code.

Moving the broker-frame parsers into stub/src/broker_frames.c shifted the
stub's layout so a jump-table entry spelled ``0F 2E 01`` (``ucomiss
xmm0,[rcx]``); the audit's per-function linear decode reported it as
reachable FP code and failed a correct stub.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import stub_mxcsr_audit as audit  # noqa: E402


class _FakeImage:
    def __init__(self, base: int, code: bytes) -> None:
        self.base, self.code = base, code

    def read(self, rva: int, size: int) -> bytes:
        return self.code[rva - self.base:rva - self.base + size]


def _decode(code: bytes) -> list[str]:
    image = _FakeImage(0x1000, code)
    return [audit._NAME[i.mnemonic] for i in
            audit._function_instructions(image, 0x1000, 0x1000 + len(code))]


def test_jump_table_after_the_code_is_not_decoded() -> None:
    code = bytes.fromhex("8B8C8710100000")     # mov ecx,[rdi+rax*4+1010h]
    code += b"\xC3"                             # ret
    code += b"\xCC" * (0x10 - len(code))
    code += bytes.fromhex("0F2E0100") * 4       # table entries that spell ucomiss
    mnemonics = _decode(code)
    assert "UCOMISS" not in mnemonics
    assert mnemonics[:2] == ["MOV", "RET"]


def test_code_reached_by_a_branch_past_the_table_is_still_decoded() -> None:
    code = bytes.fromhex("8B8C8720100000")     # mov ecx,[rdi+rax*4+1020h]
    code += bytes.fromhex("E9") + (0x1028 - 0x100C).to_bytes(4, "little")  # jmp 1028h
    code += b"\xCC" * (0x20 - len(code))
    code += bytes.fromhex("0F2E0100") * 2       # table
    code += bytes.fromhex("F20F58C1")           # 1028h: addsd xmm0,xmm1
    code += b"\xC3"
    mnemonics = _decode(code)
    assert "UCOMISS" not in mnemonics
    assert "ADDSD" in mnemonics                  # FP code past the table is still audited
