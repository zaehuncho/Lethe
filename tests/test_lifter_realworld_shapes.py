"""Shapes and operand forms found by measuring the lifter on real x64 PEs.

Each newly accepted form is proven against Unicorn through the differential
oracle; each neighbouring form that stays unsupported is pinned as a rejection.

* Extents whose last instruction is an unconditional near JMP back into the
  extent (epilogue laid out before a loop or cold tail) instead of a RET.
* Address-size-override (0x67) LEA, which computes its address mod 2^32.
* EIP-relative operands, which truncate the relocated address to 32 bits.
"""
from __future__ import annotations

import random

import pytest

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("unicorn")

from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402
from lifter import function_discovery  # noqa: E402
from lifter import oracle  # noqa: E402
from lifter import virtualization_plan as plan  # noqa: E402
from lifter import x64_lifter as L  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_CODE_RVA = 0x2200
_IMAGE_BASES = (0, 0x1_4000_0000, 0x0000_7FF6_4000_0000)
_EDGE = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x1_0000_0000,
         0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)


def _asm(source: str, *, rva: int = _CODE_RVA) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _init(**registers: int) -> list[int]:
    values = [0] * 16
    for name, value in registers.items():
        values[L.GPR_NAMES.index(name)] = value
    return values


# --- extents terminated by an in-extent unconditional JMP -------------------
# sum = r8 + rcx * rdx, with the epilogue placed BEFORE the loop so the extent's
# final instruction is `jmp done`, not `ret`.
_JMP_TERMINATED = (
    "xor eax, eax; push rbx; mov rbx, rdx; test rcx, rcx; jmp check; "
    "done: add rax, r8; pop rbx; ret; "
    "check: je done; "
    "body: add rax, rbx; dec rcx; jne body; "
    "jmp done"
)


def _validators_accept(code: bytes) -> None:
    _instructions, error, first = function_discovery._strict_decode(code, _CODE_RVA)
    assert error is None and first is None
    plan._decode_exact(plan.FunctionSpec("f", _CODE_RVA, len(code)), code)


def _validators_reject(code: bytes, message: str) -> None:
    _instructions, error, _first = function_discovery._strict_decode(code, _CODE_RVA)
    assert error is not None and message in error
    with pytest.raises(plan.FunctionRejected, match=message):
        plan._decode_exact(plan.FunctionSpec("f", _CODE_RVA, len(code)), code)


def test_jmp_terminated_extent_ends_in_jmp_and_passes_both_validators() -> None:
    code = _asm(_JMP_TERMINATED)
    assert code[-2] == 0xEB or code[-5] == 0xE9          # really ends in JMP
    assert code[-1] != 0xC3
    _validators_accept(code)
    analysis = L.analyze_internal_calls(code, base=_CODE_RVA)
    assert len(analysis.top_level_return_rvas) == 1
    assert analysis.internal_return_rvas == ()


@pytest.mark.parametrize("image_base", _IMAGE_BASES)
@pytest.mark.parametrize("count", [0, 1, 2, 7])
def test_jmp_terminated_function_matches_unicorn(image_base: int, count: int) -> None:
    oracle.check_function(
        _asm(_JMP_TERMINATED),
        init=_init(rcx=count, rdx=0x1111111111111111, r8=0xFFFFFFFFFFFFFFF0,
                   rbx=0xDEADBEEFCAFEF00D, rsp=oracle.STACK),
        code_rva=_CODE_RVA, runtime_image_base=image_base,
    )


def test_fuzz_jmp_terminated_function_matches_unicorn() -> None:
    rng = random.Random(0x7A11)
    code = _asm(_JMP_TERMINATED)
    for _ in range(60):
        oracle.check_function(
            code,
            init=_init(rcx=rng.randrange(0, 40), rdx=rng.getrandbits(64),
                       r8=rng.getrandbits(64), rbx=rng.getrandbits(64),
                       rsi=rng.getrandbits(64), rsp=oracle.STACK - 8 * rng.randrange(0, 16)),
            code_rva=_CODE_RVA, runtime_image_base=rng.choice(_IMAGE_BASES),
        )


def test_jmp_terminated_extent_survives_flag_optimization_toggle() -> None:
    # The dead-flag pass must treat the terminal JMP's successor as live code.
    code = _asm("cmp rcx, rdx; jmp tail; out: seta al; setl bl; nop; jmp end; "
                "tail: jmp out; end: nop")
    for rcx, rdx in ((1, 2), (2, 1), (5, 5), (0x8000000000000000, 1)):
        for optimize in (True, False):
            oracle.check(code, init=_init(rcx=rcx, rdx=rdx), code_rva=_CODE_RVA,
                         optimize_flags=optimize)


@pytest.mark.parametrize("source", [
    "nop; nop; nop; nop; nop",                       # falls off the end
    "xor eax, eax; nop; ret 8",                      # ret imm16
    "top: dec rcx; ret; nop; jne top",               # conditional terminator
    # A trap after a non-terminator. (INT3 alignment directly after RET/JMP is
    # unreachable by fall-through and is now accepted; see below.)
    "xor eax, eax; ret; nop; int3",                  # trap terminator
])
def test_open_ended_extents_still_rejected(source: str) -> None:
    _validators_reject(_asm(source), "must end in a plain RET")


def test_alignment_int3_after_final_ret_closes_the_extent() -> None:
    # MSVC places INT3 alignment inside the .pdata range of most EH-bearing
    # functions. It is unreachable by fall-through; if a branch reached it the
    # lift would reject the function.
    code = _asm("xor eax, eax; ret; int3; int3; int3")
    _validators_accept(code)
    L.lift_function(code, base=_CODE_RVA, strict_frame=True)
    with pytest.raises(L.LiftUnsupported, match="reachable"):
        L.analyze_internal_calls(
            _asm("test ecx, ecx; jz pad; xor eax, eax; ret; pad: int3"),
            base=_CODE_RVA,
        )


def test_terminal_jmp_leaving_the_extent_is_a_proven_tail_exit() -> None:
    # A tail jump to another function closes the extent; the lift proves it is
    # top-level with the frame torn down (tests/test_lifter_tail_exits.py),
    # and production packing additionally needs an approved, decoded target.
    code = _asm("xor eax, eax; nop; jmp 0x9000")
    _validators_accept(code)
    L.lift_function(code, base=_CODE_RVA, strict_frame=True)
    with pytest.raises(L.LiftUnsupported, match="unbalanced"):
        L.lift_function(_asm("push rbx; jmp 0x9000"), base=_CODE_RVA,
                        strict_frame=True)
    # A conditional jump leaving the extent is still not modeled.
    _validators_reject(_asm("test ecx, ecx; jz 0x9000; ret"),
                       "not an instruction boundary")


def test_terminal_jmp_into_an_instruction_still_rejected() -> None:
    # A terminal jump into the middle of an instruction.
    _validators_reject(bytes.fromhex("48B80102030405060708" "EBF6"),
                       "not an instruction boundary")


def test_terminal_indirect_jmp_and_call_still_rejected() -> None:
    _validators_reject(_asm("xor eax, eax; nop; nop; jmp rax"),
                       "indirect or non-near branch")
    code = _asm("f: xor eax, eax; ret; nop; call f")
    _validators_reject(code, "must end in a plain RET")
    with pytest.raises(L.LiftUnsupported):
        L.lift_function(_asm("xor eax, eax; jmp rax"), base=_CODE_RVA)


def test_is_closed_terminator_accepts_only_plain_ret_and_direct_near_jmp() -> None:
    from iced_x86 import Decoder

    def last(source: str):
        return list(Decoder(64, _asm(source), ip=_CODE_RVA))[-1]

    assert L.is_closed_terminator(last("ret"))
    assert L.is_closed_terminator(last("x: nop; jmp x"))
    for source in ("ret 8", "x: nop; jne x", "jmp rax", "jmp qword ptr [rax]",
                   "x: nop; call x", "nop", "int3", "ud2", "hlt",
                   "x: nop; loop x", "x: nop; jrcxz x", "syscall"):
        assert not L.is_closed_terminator(last(source)), source


# --- address-size-override (0x67) LEA ---------------------------------------
_LEA32_FORMS = (
    "lea eax, [ecx+edx]",
    "lea rax, [ecx+edx*4-4]",
    "lea r10, [r8d+r9d*8+0x7fffffff]",
    "lea r11d, [r12d+r13d*2-0x80000000]",
    "lea rax, [ecx]",
    "lea rax, [ecx+0x10]",
    "lea rdx, [edx+edx*2]",
    "lea rsi, [edi*8+0x100]",
    "lea ax, [ecx+edx+5]",
    "lea ecx, [ecx+ecx]",
    "lea rbp, [esp+ebp-1]",
)


@pytest.mark.parametrize("source", _LEA32_FORMS)
def test_lea_with_32bit_address_registers_truncates_to_32_bits(source: str) -> None:
    code = _asm(source)
    assert 0x67 in code[:2]                       # address-size override present
    for base_value in _EDGE:
        for index_value in _EDGE:
            oracle.check(
                code,
                init=_init(
                    rax=0xA5A5A5A5A5A5A5A5, rcx=base_value, rdx=index_value,
                    rdi=index_value, rsp=base_value, rbp=index_value,
                    r8=base_value, r9=index_value, r12=base_value, r13=index_value,
                    r10=0x5A5A5A5A5A5A5A5A, r11=0x5A5A5A5A5A5A5A5A,
                    rsi=0x1234567890ABCDEF),
                code_rva=_CODE_RVA,
            )


def test_fuzz_lea_32bit_and_64bit_addressing_against_unicorn() -> None:
    rng = random.Random(0x67_1EA)
    regs32 = ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "r8d", "r9d",
              "r12d", "r13d", "r15d"]
    regs64 = ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9",
              "r12", "r13", "r15"]
    dsts = regs64 + regs32 + ["ax", "si", "r9w"]
    for _ in range(400):
        pool = rng.choice((regs32, regs64))
        disp = rng.choice((0, 1, -1, 0x7F, -0x80, 0x7FFFFFFF, -0x80000000,
                           rng.randrange(-0x80000000, 0x80000000)))
        operand = f"{rng.choice(pool)}+{rng.choice(pool)}*{rng.choice((1, 2, 4, 8))}"
        source = f"cmp r14, r15; lea {rng.choice(dsts)}, [{operand}{disp:+d}]"
        init = [rng.choice(_EDGE) if rng.random() < 0.4 else rng.getrandbits(64)
                for _ in range(16)]
        oracle.check(_asm(source), init=init, code_rva=_CODE_RVA)  # flags untouched


def test_lea_absolute_displacement_extension_follows_address_size() -> None:
    # disp32 sign-extends under 64-bit addressing and zero-extends under 0x67.
    oracle.check(bytes.fromhex("488D0425F0FFFFFF"), flags=())      # -> ...FFF0
    oracle.check(bytes.fromhex("67488D0425F0FFFFFF"), flags=())    # -> 0xFFFFFFF0


def test_memory_access_with_32bit_address_registers_still_rejected() -> None:
    # Only LEA (no dereference) is modeled for 32-bit addressing.
    for source in ("mov eax, [ecx]", "add [edx+esi*2], eax", "movzx eax, byte ptr [r8d]"):
        with pytest.raises(L.LiftUnsupported, match="64-bit GPR"):
            L.lift_function(_asm(source), base=_CODE_RVA)


# --- EIP-relative operands (0x67 + RIP-relative encoding) --------------------
@pytest.mark.parametrize("image_base", [0, 0x40_0000, 0x1_0000_0000,
                                        0x1_4000_0000, 0x0000_7FF6_4000_0000])
def test_eip_relative_lea_truncates_relocated_address(image_base: int) -> None:
    for raw in ("67488D0510000000",      # lea rax, [eip+0x10]
                "678D0DF0FFFFFF",        # lea ecx, [eip-0x10]
                "67488D15FFFFFF7F"):     # lea rdx, [eip+0x7FFFFFFF]
        oracle.check(bytes.fromhex(raw), init=_init(rax=1 << 63, rcx=1 << 63, rdx=1 << 63),
                     flags=(), code_rva=_CODE_RVA, runtime_image_base=image_base)


def test_eip_relative_lea_regression_was_untruncated_above_4gib() -> None:
    (native, _), (lifted, _) = oracle.check(
        bytes.fromhex("67488D0510000000"), flags=(),
        code_rva=0x1000, runtime_image_base=0x1_0040_0000 - 0x1000)
    assert native[0] == lifted[0] == 0x0040_0018     # not 0x1_0040_0018


def test_eip_relative_load_and_store_use_the_truncated_address() -> None:
    # Image above 4 GiB; the truncated target lands inside the oracle region.
    image_base = 0x1_0000_0000 + oracle.MEM_BASE
    memory = bytes((7 * i + 3) & 0xFF for i in range(oracle.MEM_SIZE))
    load = bytes.fromhex("67488B0500010000")          # mov rax, [eip+0x100]
    store = bytes.fromhex("6748890D00020000")         # mov [eip+0x200], rcx
    add = bytes.fromhex("67480115F0000000")           # add [eip+0xF0], rdx
    for code in (load, store, add, load + store + add):
        oracle.check(code, init=_init(rcx=0x1122334455667788, rdx=0xFFFFFFFFFFFFFFFF),
                     mem=memory, code_rva=0x10, runtime_image_base=image_base)


def test_rip_relative_operands_are_not_truncated() -> None:
    for image_base in (0x1_4000_0000, 0x0000_7FF6_4000_0000):
        (native, _), _ = oracle.check(
            bytes.fromhex("488D0510000000"), flags=(),
            code_rva=_CODE_RVA, runtime_image_base=image_base)
        assert native[0] == image_base + _CODE_RVA + 7 + 0x10
