"""Top-level tail jumps out of a lifted function (work item 4).

A `jmp` that leaves the extent after the frame is torn down is lifted as a
tail exit: the VM publishes the target VA in TAIL_TARGET and HALTs like a
top-level RET; the entry shim performs the real jump (native proof:
tests/test_lifter_native_callout_runtime.py cases fg/fh/fi/fj). The oracle
runs the original in Unicorn until control leaves the function and requires
the same exit VA, registers, flags, stack image and RSP.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("unicorn")
pytest.importorskip("keystone")

import oracle  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_RVA = 0x2000
_IMAGE = 0x7FF6_1234_0000
GPRS = lifter.GPR_NAMES


def _asm(source: str) -> bytes:
    encoded, _ = _KS.asm(source, addr=_RVA)
    return bytes(encoded)


def _init(rng: random.Random | None = None, **values: int) -> list[int]:
    regs = [(rng.getrandbits(64) if rng else 0x1000 + 0x111 * index)
            for index in range(16)]
    regs[GPRS.index("rsp")] = oracle.STACK - 0x100
    for name, value in values.items():
        regs[GPRS.index(name)] = value
    return regs


_DIRECT = [
    # MSVC tail call after a full frame teardown.
    "push rbx; sub rsp, 0x20; mov rbx, rcx; lea rcx, [rbx+rdx*2]; "
    "add rsp, 0x20; pop rbx; jmp 0x9000",
    # Stack arguments rewritten in the caller-owned area, then the jump.
    "mov rax, [rsp+0x28]; add rax, rcx; mov [rsp+0x28], rax; jmp 0x9000",
    # Flags produced right before the jump are observable.
    "cmp rcx, rdx; jmp 0x9000",
    # A choice between a return and two different tail targets.
    "test ecx, ecx; jz first; cmp ecx, 1; je second; mov eax, 7; ret; "
    "first: xor edx, edx; jmp 0x9000; second: inc rdx; jmp 0xA000",
]


@pytest.mark.parametrize("source", _DIRECT)
def test_direct_tail_exits_match_unicorn(source: str) -> None:
    code = _asm(source)
    analysis = lifter.analyze_internal_calls(code, base=_RVA)
    assert analysis.tail_exits
    assert all(kind == "direct" for _ip, kind, _target in analysis.tail_exits)
    exits = set()
    for rcx in (0, 1, 2, 0xFFFF_FFFF_FFFF_FFFF):
        exits.add(oracle.check_function_exits(
            code, _init(rcx=rcx, rdx=5), code_rva=_RVA, runtime_image_base=_IMAGE))
    assert exits - {0} <= {_IMAGE + 0x9000, _IMAGE + 0xA000}


def test_tail_exit_through_an_import_slot_matches_unicorn() -> None:
    code = _asm("sub rsp, 0x28; mov rcx, rdx; add rsp, 0x28; "
                "jmp qword ptr [rip+0x3000]")
    analysis = lifter.analyze_internal_calls(code, base=_RVA)
    (ip, kind, slot), = analysis.tail_exits
    assert kind == "rip_memory"
    target = 0x7FFA_0000_1230
    assert oracle.check_function_exits(
        code, _init(rdx=9), code_rva=_RVA, runtime_image_base=_IMAGE,
        slots={slot: target}) == target


def test_tail_exit_fuzz() -> None:
    rng = random.Random(0x7A11)
    shapes = [
        "push rbx; push rsi; sub rsp, 0x28; mov rbx, rcx; mov rsi, rdx; "
        "add rbx, rsi; xor rsi, rbx; mov rcx, rbx; mov rdx, rsi; "
        "add rsp, 0x28; pop rsi; pop rbx; jmp 0x9000",
        "sub rsp, 0x38; mov [rsp+0x20], rcx; cmp rcx, rdx; jb low; "
        "mov rax, [rsp+0x20]; add rsp, 0x38; ret; "
        "low: mov r8, [rsp+0x20]; add rsp, 0x38; jmp 0xB000",
        "test rcx, 1; jnz odd; jmp 0x9000; odd: shr rcx, 1; jmp 0xA000",
    ]
    for _ in range(200):
        code = _asm(rng.choice(shapes))
        oracle.check_function_exits(
            code, _init(rng), code_rva=_RVA, runtime_image_base=_IMAGE)


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("sub rsp, 8; jmp 0x9000", "unbalanced stack frame"),
        ("push rbx; jmp 0x9000", "unbalanced stack frame"),
        ("call helper; ret; helper: jmp 0x9000", "inside an internal call"),
        ("jmp rax", "indirect / non-near branch"),
        ("jmp qword ptr [rax]", "indirect / non-near branch"),
        ("jmp qword ptr [rip-6]", "outside the extent"),
        ("test ecx, ecx; jz 0x9000; ret", "outside lifted function"),
    ],
)
def test_unproven_tail_shapes_fail_closed(source: str, reason: str) -> None:
    with pytest.raises(lifter.LiftUnsupported, match=reason):
        lifter.lift_function(_asm(source), base=_RVA, strict_frame=True)


def test_tail_jump_is_a_closed_terminator() -> None:
    from iced_x86 import Decoder
    for source in ("mov eax, 1; jmp 0x9000", "mov eax, 1; jmp qword ptr [rip+0x100]"):
        instructions = list(Decoder(64, _asm(source), ip=_RVA))
        assert lifter.is_closed_terminator(instructions[-1], instructions[-2])
    instructions = list(Decoder(64, _asm("mov eax, 1; jmp rax"), ip=_RVA))
    assert not lifter.is_closed_terminator(instructions[-1], instructions[-2])
