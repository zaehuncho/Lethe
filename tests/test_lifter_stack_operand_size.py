"""PUSH, POP and LEAVE are lifted only in their 64-bit operand-size forms.

Red-team RT-47 (LS-2): `66 6A ib` (pushw imm8), `66 68 iw` (pushw imm16) and
`66 C9` (leavew) were lifted as their 64-bit forms -- an 8-byte transfer that
moves RSP by 8, where the CPU moves it by 2 -- because the emitters and the
stack analysis keyed on the mnemonic, which is the same at every operand
size. Both now check `instr.code`, so every 16-bit form (and the segment
register forms) fails closed with LiftUnsupported and the function stays
native, in both frame modes.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("unicorn")
pytest.importorskip("keystone")

import x64_lifter as L  # noqa: E402
import oracle  # noqa: E402
from keystone import Ks, KS_ARCH_X86, KS_MODE_64  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)


def asm(src: str) -> bytes:
    code, _ = _KS.asm(src, addr=oracle.BASE)
    return bytes(code)


_RSP = oracle.STACK
_RBP = oracle.STACK - 0x40


def _init(**regs):
    out = [0] * 16
    out[L.GPR_NAMES.index("rsp")] = _RSP
    out[L.GPR_NAMES.index("rbp")] = _RBP
    for name, val in regs.items():
        out[L.GPR_NAMES.index(name)] = val
    return out


# Operand-size-override forms and segment-register forms: never lifted.
_REFUSED = {
    "pushw imm8 (66 6A)": "666aff",
    "pushw imm16 (66 68)": "66683412",
    "leavew (66 C9)": "66c9",
    "push r16 (66 53)": "6653",
    "pop r16 (66 5B)": "665b",
    "push m16 (66 FF /6)": "66ff36",
    "pop m16 (66 8F /0)": "668f06",
    "push gs (0F A8)": "0fa8",
    "pushw gs (66 0F A8)": "660fa8",
    "pop gs (0F A9)": "0fa9",
    "push fs (0F A0)": "0fa0",
}


@pytest.mark.parametrize("form", sorted(_REFUSED))
@pytest.mark.parametrize("strict_frame", [False, True])
def test_non_qword_stack_transfers_are_refused(form, strict_frame):
    code = bytes.fromhex(_REFUSED[form]) + b"\xc3"
    with pytest.raises(L.LiftUnsupported):
        L.lift_function(code, base=oracle.BASE, strict_frame=strict_frame)


@pytest.mark.parametrize("form", ["666aff", "66683412", "66c9"])
def test_the_stack_analysis_refuses_the_16_bit_forms_in_both_modes(form):
    instruction = L._decode_exact(bytes.fromhex(form), oracle.BASE)[0]
    for strict in (False, True):
        with pytest.raises(L.LiftUnsupported, match="64-bit operand-size"):
            L._stack_transfer(instruction, 0, frozenset(), strict=strict, limit=0x1000)


def test_the_finding_function_is_refused_by_the_production_entry_points():
    # RT-47 part B: balanced natively by the 64-bit LEAVE, so the 8-byte stack
    # model was balanced too; natively EAX = 0x110022, lifted it was 0x22.
    code = asm("push rbp; mov rbp, rsp; .byte 0x66, 0x6a, 0x11; "
               ".byte 0x66, 0x6a, 0x22; mov eax, dword ptr [rsp]; leave; ret")
    with pytest.raises(L.LiftUnsupported, match="64-bit operand-size"):
        L.analyze_internal_calls(code, base=oracle.BASE)
    with pytest.raises(L.LiftUnsupported, match="64-bit operand-size"):
        L.lift_function(code, base=oracle.BASE, strict_frame=True)
    with pytest.raises(L.LiftUnsupported, match="64-bit operand-size"):
        L.lift_function(code, base=oracle.BASE, strict_frame=False)


@pytest.mark.parametrize("src", [
    "push -1; pop rax; ret",                                      # PUSHQ_IMM8
    "push 0x12345678; pop rax; ret",                              # PUSHQ_IMM32
    "push -0x7fffffff; mov rax, qword ptr [rsp]; add rsp, 8; ret",
    "push rbx; push r11; pop rcx; pop rdx; ret",                   # PUSH_R64/POP_R64
    "push qword ptr [rsp]; pop rax; ret",                         # PUSH_RM64
    "push rbx; push rcx; pop qword ptr [rsp]; pop rax; ret",      # POP_RM64
    "push rbp; mov rbp, rsp; sub rsp, 0x20; mov qword ptr [rbp - 8], rcx; "
    "push 0x11; push 0x22; mov rax, qword ptr [rbp - 8]; leave; ret",  # LEAVEQ
    "push rbp; mov rbp, rsp; push 0x11; .byte 0x48, 0xc9; ret",   # REX.W LEAVE
])
def test_qword_stack_transfers_still_match_unicorn(src):
    code = asm(src)
    oracle.check_function(code, _init(rbx=0x1122334455667788, rcx=0xC0FFEE,
                                      r11=0xA5A5))
