"""Native call-outs (`call_import`): direct and RIP-slot CALLs out of a lifted
extent, proven against Unicorn running the caller and its callees natively.

See lifter/oracle.py `check_native_calls` for the exact contract the reference
model enforces (argument-window copy, GPR/flag/XMM transfer, write-back of the
callee's argument-area changes, dead below-RSP memory).
"""
from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("unicorn")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import oracle  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from daedalus_ref import RefVM  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
IMAGE = 0x1_4000_0000
CODE_RVA = 0x2000
F1_RVA = 0x3000
F2_RVA = 0x3200
F3_RVA = 0x3400
SLOT_RVA = 0x5000
GPRS = lifter.GPR_NAMES


def _asm(source: str, rva: int) -> bytes:
    encoded, _ = _KS.asm(source, addr=IMAGE + rva)
    return bytes(encoded)


def _rip_call(slot_rva: int, at_rva: int) -> str:
    """`call qword ptr [rip+disp]` as raw bytes for a call at `at_rva`."""
    disp = slot_rva - (at_rva + 6)
    return ".byte 0xFF, 0x15, " + ", ".join(
        f"0x{b:02X}" for b in struct.pack("<i", disp))


def _init(**values: int) -> list[int]:
    regs = [0x1000 + 0x111 * index for index in range(16)]
    regs[GPRS.index("rsp")] = oracle.STACK
    for name, value in values.items():
        regs[GPRS.index(name)] = value
    return regs


def _check(caller: str, callees: dict[int, str], *, init=None, slots=(),
           data=None, xmm=None, flags=("CF", "PF", "ZF", "SF", "OF")):
    code = _asm(caller, CODE_RVA)
    native = {rva: _asm(source, rva) for rva, source in callees.items()}
    return oracle.check_native_calls(
        code, init or _init(), flags, callees=native, slots=slots,
        data=data, xmm=xmm, code_rva=CODE_RVA, runtime_image_base=IMAGE,
    )


def _f(rva: int) -> str:
    return hex(IMAGE + rva)


# ---------------------------------------------------------------------------
# Directed cases
# ---------------------------------------------------------------------------

def test_direct_call_passes_register_arguments_and_return_value() -> None:
    result = _check(
        f"sub rsp, 0x28; mov rcx, rbx; mov rdx, 3; call {_f(F1_RVA)}; "
        "add rax, 1; add rsp, 0x28; ret",
        {F1_RVA: "lea rax, [rcx+rdx*2]; ret"},
    )
    assert len(result["calls"]) == 1
    site = result["analysis"].external_calls[0]
    assert site.kind == "direct" and site.target_rva == F1_RVA
    assert site.window_qwords == 5


def test_fifth_and_sixth_stack_arguments_reach_the_callee() -> None:
    _check(
        "sub rsp, 0x38; mov qword ptr [rsp+0x20], 5; mov qword ptr [rsp+0x28], 6; "
        f"mov rcx, 100; call {_f(F1_RVA)}; add rsp, 0x38; ret",
        {F1_RVA: "mov rax, [rsp+0x28]; imul rax, [rsp+0x30]; add rax, rcx; ret"},
    )


def test_callee_home_space_spills_are_written_back() -> None:
    # MSVC-style callee prolog saves nonvolatiles into the caller's home space.
    _check(
        "push rbx; sub rsp, 0x20; mov rbx, 0x55; "
        f"call {_f(F1_RVA)}; add rax, rbx; add rsp, 0x20; pop rbx; ret",
        {F1_RVA: (
            "mov [rsp+8], rbx; mov [rsp+0x10], rsi; push rdi; sub rsp, 0x20; "
            "mov rbx, rcx; mov rsi, 9; mov rdi, 7; lea rax, [rbx+rdi]; "
            "add rax, rsi; add rsp, 0x20; pop rdi; mov rbx, [rsp+8]; "
            "mov rsi, [rsp+0x10]; ret"
        )},
    )


@pytest.mark.parametrize(
    "caller",
    [
        f"sub rsp, 0x28; mov rcx, rbx; call {_f(F1_RVA)}; add rsp, 0x28; ret",
        "push rbx; push rsi; sub rsp, 0x28; mov rbx, 0x55; mov rsi, 0x66; "
        f"mov rcx, rbx; call {_f(F1_RVA)}; add rsp, 0x28; pop rsi; pop rbx; ret",
        "push r12; push r15; sub rsp, 0x128; mov r12, 0x77; mov rcx, r12; "
        f"call {_f(F1_RVA)}; add rsp, 0x128; pop r15; pop r12; ret",
    ],
)
def test_native_call_returning_straight_into_the_epilogue(caller: str) -> None:
    # The shape whose return-site epilogue stays native in a handler-bearing
    # function (lifter/exception_policy.py). Nothing executes those bytes: the
    # lifted program tears the frame down itself, exactly as the CPU would.
    result = _check(caller, {F1_RVA: (
        # The callee spills into its home space and clobbers every volatile.
        "mov [rsp+8], rcx; mov [rsp+0x10], rdx; mov [rsp+0x18], r8; "
        "mov [rsp+0x20], r9; lea rax, [rcx+rcx*2]; mov rdx, 1; mov r8, 2; "
        "mov r9, 3; mov r10, 4; mov r11, 5; ret"
    )})
    site, = result["analysis"].external_calls
    code = _asm(caller, CODE_RVA)
    assert code[site.return_rva - CODE_RVA:][:3] in (
        bytes.fromhex("4883C4"), bytes.fromhex("4881C4"))


def test_pointer_to_guest_local_is_written_through() -> None:
    _check(
        "sub rsp, 0x38; mov qword ptr [rsp+0x30], 0; lea rcx, [rsp+0x30]; "
        f"call {_f(F1_RVA)}; mov rax, [rsp+0x30]; add rsp, 0x38; ret",
        {F1_RVA: "mov rax, 0x123456789; mov [rcx], rax; mov eax, 1; ret"},
    )


def test_volatile_registers_and_flags_come_back_from_the_callee() -> None:
    _check(
        f"sub rsp, 0x28; call {_f(F1_RVA)}; setc bl; seto bh; adc r10, r11; "
        "add rsp, 0x28; ret",
        {F1_RVA: (
            "mov rdx, -1; mov r8, 0x7FFFFFFFFFFFFFFF; mov r9, 77; "
            "mov r10, 5; mov r11, 6; add r8, 1; cmp rdx, 1; ret"
        )},
    )


def test_incoming_flags_are_presented_to_the_callee() -> None:
    _check(
        f"sub rsp, 0x28; mov rax, 1; cmp rax, 2; call {_f(F1_RVA)}; "
        "add rsp, 0x28; ret",
        {F1_RVA: "setb cl; sets dl; setz r8b; setp r9b; seto r10b; ret"},
    )


def test_rip_slot_call_reads_the_pointer_at_call_time() -> None:
    call_rva = CODE_RVA + 4
    _check(
        "sub rsp, 0x28; " + _rip_call(SLOT_RVA, call_rva) + "; "
        "add rsp, 0x28; ret",
        {F1_RVA: "lea rax, [rcx+0x40]; ret"},
        slots={SLOT_RVA: F1_RVA},
    )


def test_rip_slot_call_is_classified_as_slot_read() -> None:
    call_rva = CODE_RVA + 4
    code = _asm("sub rsp, 0x28; " + _rip_call(SLOT_RVA, call_rva)
                + "; add rsp, 0x28; ret", CODE_RVA)
    analysis = lifter.analyze_internal_calls(code, base=CODE_RVA)
    (site,) = analysis.external_calls
    assert (site.kind, site.target_rva, site.return_rva) == (
        "rip_memory", SLOT_RVA, call_rva + 6)


def test_xmm_argument_and_return_values_pass_through_the_vm() -> None:
    xmm = [(0x1111 << 64) | 0xAAAA, (0x2222 << 64) | 0xBBBB,
           0x3333, 0x4444, 0x5555, 0x6666]
    _check(
        f"sub rsp, 0x28; call {_f(F1_RVA)}; call {_f(F2_RVA)}; add rsp, 0x28; ret",
        {
            F1_RVA: "movq rax, xmm1; ret",
            F2_RVA: "cvtsi2sd xmm0, rcx; ret",
        },
        xmm=xmm,
    )


def test_lifted_volatile_xmm_state_synchronizes_across_a_native_call() -> None:
    # The caller's lifted MOVQ must reach the native callee in XMM0, and the
    # callee's volatile XMM0 result must become the caller's post-call VM state.
    xmm = [0xDEADBEEFCAFEBABE, 0, 0, 0, 0, 0]
    _check(
        "sub rsp, 0x28; mov rbx, 0x1234567890ABCDEF; movq xmm0, rbx; "
        f"mov rcx, 0x1122334455667788; call {_f(F1_RVA)}; "
        "movq rax, xmm0; add rsp, 0x28; ret",
        {F1_RVA: "movq xmm0, rcx; ret"},
        xmm=xmm,
    )


def test_heap_writes_and_nested_native_calls() -> None:
    data = bytearray(0x100)
    _check(
        f"sub rsp, 0x28; mov rcx, {oracle.MEM_BASE}; call {_f(F1_RVA)}; "
        f"mov rcx, {oracle.MEM_BASE + 8}; call {_f(F1_RVA)}; "
        f"mov rax, [{oracle.MEM_BASE}]; add rsp, 0x28; ret",
        {
            F1_RVA: f"sub rsp, 0x28; call {_f(F2_RVA)}; add rsp, 0x28; ret",
            F2_RVA: "inc qword ptr [rcx]; mov rax, [rcx]; ret",
        },
        data=data,
    )


def test_native_call_inside_a_loop_and_an_internal_helper() -> None:
    _check(
        "push rbx; push rsi; sub rsp, 0x28; mov ebx, 4; xor esi, esi; "
        f"top: mov ecx, ebx; call helper; add rsi, rax; dec ebx; jnz top; "
        "mov rax, rsi; add rsp, 0x28; pop rsi; pop rbx; ret; "
        f"helper: sub rsp, 0x28; call {_f(F1_RVA)}; add rsp, 0x28; ret",
        {F1_RVA: "imul eax, ecx, 3; ret"},
    )


def test_deep_frame_window_covers_the_whole_guest_frame() -> None:
    result = _check(
        "push rbp; mov rbp, rsp; sub rsp, 0x200; "
        "mov qword ptr [rsp+0x20], 1; mov qword ptr [rsp+0x48], 9; "
        f"lea rcx, [rbp-8]; call {_f(F1_RVA)}; mov rax, [rbp-8]; "
        "leave; ret",
        {F1_RVA: "mov rax, [rsp+0x28]; add rax, [rsp+0x50]; mov [rcx], rax; ret"},
    )
    (site,) = result["analysis"].external_calls
    assert site.window_qwords == (0x200 + 8) // 8


def test_frame_beyond_former_reservation_lifts_and_calls_natively() -> None:
    """Frames in the 0x800..0x1000 headroom (107 functions on the production
    target) fit the expanded bridge reservation, and their call-out windows
    exceed the former 256-qword bound."""
    result = _check(
        "push rbp; mov rbp, rsp; sub rsp, 0xF00; "
        "mov qword ptr [rsp+0x20], 1; mov qword ptr [rsp+0x48], 9; "
        f"lea rcx, [rbp-8]; call {_f(F1_RVA)}; mov rax, [rbp-8]; "
        "leave; ret",
        {F1_RVA: "mov rax, [rsp+0x28]; add rax, [rsp+0x50]; mov [rcx], rax; ret"},
    )
    (site,) = result["analysis"].external_calls
    assert site.window_qwords == (0xF00 + 8) // 8
    assert site.window_qwords > 256


# ---------------------------------------------------------------------------
# Fault padding and fail-closed shapes
# ---------------------------------------------------------------------------

def test_int3_after_noreturn_call_lifts_to_fail_fast_halt() -> None:
    code = _asm(f"sub rsp, 0x28; call {_f(F1_RVA)}; int3", CODE_RVA)
    instructions = lifter._decode_exact(code, CODE_RVA)
    assert lifter.is_closed_terminator(instructions[-1], instructions[-2])
    analysis = lifter.analyze_internal_calls(code, base=CODE_RVA)
    assert analysis.fault_padding_rvas == (instructions[-1].ip,)
    blob = daedalus_asm.assemble(
        lifter.lift_function(code, base=CODE_RVA, strict_frame=True))
    ds = struct.unpack_from("<H", blob, 0)[0]
    stack = bytearray(0x2000)

    def returning_callee(vm, target, return_va, window):
        assert target == IMAGE + F1_RVA

    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], mem=stack,
               mem_base=oracle.STACK - 0x1000, callout=returning_callee)
    vm.locals[32:40] = oracle.STACK.to_bytes(8, "little")
    vm.locals[lifter.IMAGE_BASE:lifter.IMAGE_BASE + 8] = IMAGE.to_bytes(8, "little")
    assert vm.run() == 1


@pytest.mark.parametrize(
    ("source", "reason"),
    (
        ("sub rsp, 0x28; call rax; add rsp, 0x28; ret", "indirect / non-near call"),
        ("sub rsp, 0x28; call qword ptr [rbx]; add rsp, 0x28; ret",
         "indirect / non-near call"),
        ("sub rsp, 0x28; int3; add rsp, 0x28; ret", "not no-return call padding"),
        (f"call {hex(IMAGE + F1_RVA)}; ret", "16-byte alignment"),
        ("push rax; ret", "unbalanced stack frame"),
        ("sub rsp, 0x1100; add rsp, 0x1100; ret", "native bridge reservation"),
        ("mov rsp, rax; ret", "untracked stack-pointer write"),
        ("and rsp, -16; ret", "untracked stack-pointer write"),
        ("mov rax, [rsp-0x1010]; ret", "native bridge reservation"),
        ("pop rax; push rax; ret", "rises above the entry RSP"),
        ("push rbp; mov rbp, rax; mov rsp, rbp; pop rbp; ret",
         "untracked frame pointer"),
    ),
)
def test_unproven_native_frames_fail_closed(source: str, reason: str) -> None:
    code = _asm(source, CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match=reason):
        lifter.analyze_internal_calls(code, base=CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match=reason):
        lifter.lift_function(code, base=CODE_RVA, strict_frame=True)


def test_lenient_snippet_mode_still_refuses_untracked_native_calls() -> None:
    code = _asm(f"mov rsp, rax; call {_f(F1_RVA)}; ret", CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match="untracked stack frame"):
        lifter.lift_function(code, base=CODE_RVA)


def test_window_bound_matches_runtime_constants() -> None:
    header = (ROOT / "stub/src/daedalus_vm.h").read_text(encoding="utf-8")
    thunk = (ROOT / "stub/src/daedalus_x64_thunk.asm").read_text(encoding="utf-8")
    callout = (ROOT / "stub/src/daedalus_x64_callout.asm").read_text(encoding="utf-8")
    ref = (ROOT / "daedalus/daedalus_ref.py").read_text(encoding="utf-8")
    assert lifter.GUEST_STACK_BYTES == 0x1000
    assert lifter.CALLOUT_WINDOW_MAX_QWORDS == 512
    assert "#define DVM_X64_GUEST_STACK_BYTES 4096u" in header
    assert "#define DVM_X64_CALLOUT_WINDOW_QWORDS 512u" in header
    assert "DVM_X64_GUEST_STACK_BYTES EQU 4096" in thunk
    assert "CALLOUT_WINDOW_BYTES  EQU 4096" in callout
    assert "4 <= operand <= 512" in ref
    # The stub must link the real call-out; without it the /alternatename
    # fallback would make every DVM_CALL_IMPORT fault.
    cmake = (ROOT / "stub/CMakeLists.txt").read_text(encoding="utf-8")
    assert "src/daedalus_x64_callout.asm" in cmake


# ---------------------------------------------------------------------------
# Fuzz: random frames, argument counts and callee effects
# ---------------------------------------------------------------------------

# (body, bytes of caller outgoing area the body's parameters occupy). A callee
# may only read the stack parameters its caller actually allocated; reading past
# the caller's frame is undefined natively as well.
_CALLEE_BODIES = (
    ("lea rax, [rcx+rdx]; add rax, r8; sub rax, r9; ret", 0x20),
    ("mov rax, [rsp+0x28]; xor rax, rcx; ret", 0x28),
    ("mov rax, [rsp+0x30]; add rax, [rsp+0x28]; mov r10, rax; ret", 0x30),
    ("mov [rsp+8], rcx; mov [rsp+0x10], rdx; mov rax, [rsp+8]; "
     "imul rax, [rsp+0x10]; ret", 0x20),
    ("mov qword ptr [rsp+0x28], 0; mov r11, -1; cmp r11, rcx; ret", 0x28),
    ("push rbx; sub rsp, 0x20; mov rbx, rcx; lea rax, [rbx*4+7]; "
     "add rsp, 0x20; pop rbx; ret", 0x20),
    ("xor eax, eax; test rcx, rcx; setnz al; neg rdx; ret", 0x20),
)


def test_fuzz_native_call_frames() -> None:
    rng = random.Random(0xCA1107)
    for _ in range(120):
        body, parameter_bytes = rng.choice(_CALLEE_BODIES)
        locals_size = rng.choice(
            tuple(size for size in (0x28, 0x38, 0x48, 0x58, 0x98)
                  if size >= parameter_bytes))
        pushes = rng.choice(([], ["rbx"], ["rbx", "rsi"], ["rbx", "rsi", "rdi"]))
        # Keep RSP 16-byte aligned at the call: pushes + locals == 8 mod 16.
        if (len(pushes) * 8 + locals_size) % 16 != 8:
            locals_size += 8
        stores = "".join(
            f"mov qword ptr [rsp+0x{0x20 + 8 * slot:X}], {rng.randrange(1 << 31)}; "
            for slot in range((locals_size - 0x20) // 8)
        )
        prologue = "".join(f"push {reg}; " for reg in pushes)
        epilogue = "".join(f"pop {reg}; " for reg in reversed(pushes))
        caller = (
            f"{prologue}sub rsp, 0x{locals_size:X}; {stores}"
            f"call {_f(F1_RVA)}; mov rbx, rax; adc rbx, rdx; "
            f"call {_f(F1_RVA)}; add rax, rbx; "
            f"add rsp, 0x{locals_size:X}; {epilogue}ret"
        )
        init = _init(**{
            name: rng.getrandbits(64)
            for name in ("rax", "rcx", "rdx", "rbx", "rsi", "rdi", "r8", "r9",
                         "r10", "r11", "r12", "r13", "r14", "r15", "rbp")
        })
        xmm = [rng.getrandbits(128) for _ in range(6)]
        _check(caller, {F1_RVA: body}, init=init, xmm=xmm)
