"""Multi-range x64 lifter control-flow semantics and differential oracles."""
from __future__ import annotations

import struct

import pytest

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("unicorn")

from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402
from lifter import oracle  # noqa: E402
from lifter import x64_lifter as lifter  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)


def _asm(source: str, rva: int) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _init(**registers: int) -> list[int]:
    values = [0] * 16
    values[lifter.GPR_NAMES.index("rsp")] = oracle.STACK
    for name, value in registers.items():
        values[lifter.GPR_NAMES.index(name)] = value
    return values


def _concat(fragments: tuple[tuple[int, bytes], ...]) -> tuple[bytes, tuple[tuple[int, int], ...]]:
    return (
        b"".join(blob for _rva, blob in fragments),
        tuple((rva, len(blob)) for rva, blob in fragments),
    )


def test_cross_range_unconditional_jump_is_internal_and_matches_unicorn() -> None:
    primary = _asm("mov eax, 1; jmp 0x2000", 0x1000)
    cold = _asm("add eax, 2; ret", 0x2000)
    fragments = ((0x1000, primary), (0x2000, cold))
    code, ranges = _concat(fragments)

    analysis = lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)
    assert analysis.tail_exits == ()
    assert analysis.top_level_return_rvas == (0x2003,)
    (native, _nf), (lifted, _lf) = oracle.check_function_fragments(
        fragments, 0x1000, init=_init()
    )
    assert native[0] == lifted[0] == 3


def test_cross_range_conditional_jump_is_internal_and_matches_unicorn() -> None:
    primary = _asm(
        "cmp ecx, 5; jb 0x2000; mov eax, 1; ret",
        0x1000,
    )
    cold = _asm("mov eax, 2; ret", 0x2000)
    fragments = ((0x1000, primary), (0x2000, cold))
    code, ranges = _concat(fragments)
    analysis = lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)
    assert analysis.tail_exits == ()

    for value, expected in ((3, 2), (8, 1)):
        (native, _nf), (lifted, _lf) = oracle.check_function_fragments(
            fragments, 0x1000, init=_init(rcx=value)
        )
        assert native[0] == lifted[0] == expected


def test_cross_range_internal_call_and_ret_are_one_vm_graph() -> None:
    primary = _asm("mov eax, 5; call 0x2000; add eax, 1; ret", 0x1000)
    callee = _asm("add eax, 2; ret", 0x2000)
    fragments = ((0x1000, primary), (0x2000, callee))
    code, ranges = _concat(fragments)

    analysis = lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)
    assert analysis.internal_call_rvas == (0x1005,)
    assert analysis.internal_return_rvas == (0x2003,)
    assert analysis.top_level_return_rvas == (0x100D,)
    assert analysis.max_call_depth == 1
    (native, _nf), (lifted, _lf) = oracle.check_function_fragments(
        fragments, 0x1000, init=_init()
    )
    assert native[0] == lifted[0] == 8


def test_adjacent_fragments_can_fall_through_the_record_boundary() -> None:
    primary = _asm("mov eax, 5", 0x1000)
    second_rva = 0x1000 + len(primary)
    second = _asm("add eax, 2; ret", second_rva)
    fragments = ((0x1000, primary), (second_rva, second))
    code, ranges = _concat(fragments)

    analysis = lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)
    assert analysis.tail_exits == ()
    assert analysis.top_level_return_rvas == (second_rva + 3,)
    (native, _nf), (lifted, _lf) = oracle.check_function_fragments(
        fragments, 0x1000, init=_init()
    )
    assert native[0] == lifted[0] == 7


def test_direct_jump_into_the_inter_fragment_gap_remains_a_tail_exit() -> None:
    primary = _asm("jmp 0x1500; ret", 0x1000)
    cold = _asm("ret", 0x2000)
    code, ranges = _concat(((0x1000, primary), (0x2000, cold)))
    analysis = lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)
    assert analysis.tail_exits == ((0x1000, "direct", 0x1500),)


def test_cross_range_branch_must_hit_an_instruction_boundary() -> None:
    primary = _asm("jmp 0x2001; ret", 0x1000)
    cold = _asm("mov eax, ecx; ret", 0x2000)
    assert len(cold) > 2
    code, ranges = _concat(((0x1000, primary), (0x2000, cold)))
    with pytest.raises(lifter.LiftUnsupported, match="not an instruction boundary"):
        lifter.analyze_internal_calls(code, base=0x1000, ranges=ranges)


def test_strict_rip_reference_into_any_owned_fragment_is_rejected() -> None:
    template = _asm("mov rax, [rip]", 0x1000)
    target = 0x2000
    displacement = target - (0x1000 + len(template))
    primary = template[:-4] + struct.pack("<i", displacement) + b"\x90\xc3"
    cold = _asm("ret", target)
    code, ranges = _concat(((0x1000, primary), (target, cold)))
    with pytest.raises(lifter.LiftUnsupported, match="tombstoned"):
        lifter.lift_function(
            code, base=0x1000, strict_frame=True, ranges=ranges
        )


def test_explicit_single_range_matches_default_flat_lift_byte_for_byte() -> None:
    code = _asm("mov eax, 1; ret", 0x1000)
    flat = lifter.lift_function(code, base=0x1000, strict_frame=True)
    ranged = lifter.lift_function(
        code, base=0x1000, strict_frame=True, ranges=((0x1000, len(code)),)
    )
    assert ranged == flat


@pytest.mark.parametrize(
    "ranges,message",
    [
        (((0x2000, 4), (0x1000, 4)), "sorted"),
        (((0x1000, 8), (0x1004, 4)), "overlap"),
        (((0x1000, 4),), "do not match"),
        (((0x2000, 2),), "entry range"),
    ],
)
def test_range_layout_validation_fails_closed(ranges, message) -> None:
    with pytest.raises(lifter.LiftUnsupported, match=message):
        lifter.lift_function(b"\x90\xc3", base=0x1000, ranges=ranges)
