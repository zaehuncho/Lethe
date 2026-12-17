"""Body shapes common in MSVC exception-bearing functions.

* `gs:[disp]` operands (TLS pointer for thread-safe statics) address the GS
  base the runtime imports into the GS_BASE local.
* MSVC's `lea r11,[rsp+N] ... mov rsp, r11` epilogue: registers aliasing stack
  addresses are tracked, and volatile aliases die across native calls.
* The guest-IP publication that lets a fault inside the interpreter present
  the original frame at the faulting instruction.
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
from iced_x86 import Decoder  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_CODE_RVA = 0x2000
_TEB = oracle.MEM_BASE
GPRS = lifter.GPR_NAMES


_GS_REG = {"rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsi": 6, "rdi": 7,
           "r8": 8, "r9": 9, "r12": 12}


def _gs(op: str, reg: str, disp: int) -> str:
    """MSVC's `op reg, gs:[disp32]` / `mov gs:[disp32], reg` encoding (SIB with
    no base), which keystone does not emit for absolute operands."""
    opcode = {"load": 0x8B, "store": 0x89, "add": 0x03, "xor": 0x33,
              "sub": 0x2B}[op]
    number = _GS_REG[reg]
    rex = 0x48 | (0x04 if number >= 8 else 0)
    modrm = ((number & 7) << 3) | 0x04
    raw = bytes([0x65, rex, opcode, modrm, 0x25]) + struct.pack("<i", disp)
    return ".byte " + ", ".join(f"0x{b:02X}" for b in raw)


def _asm(source: str) -> bytes:
    encoded, _ = _KS.asm(source, addr=_CODE_RVA)
    return bytes(encoded)


def _init(**values: int) -> list[int]:
    regs = [0x1000 + 0x111 * index for index in range(16)]
    regs[GPRS.index("rsp")] = oracle.STACK
    for name, value in values.items():
        regs[GPRS.index(name)] = value
    return regs


def _teb() -> bytearray:
    """A fake TEB page: gs:[58h] -> TLS array at +0x200 whose slot 3 points at
    a TLS block at +0x400."""
    teb = bytearray(0x1000)
    struct.pack_into("<Q", teb, 0x58, _TEB + 0x200)
    struct.pack_into("<Q", teb, 0x200 + 3 * 8, _TEB + 0x400)
    struct.pack_into("<Q", teb, 0x400, 0x1122334455667788)
    struct.pack_into("<I", teb, 0x410, 0xCAFEBABE)
    return teb


# ---------------------------------------------------------------------------
# GS-relative operands
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("source", [
    _gs("load", "rax", 0x58),
    _gs("load", "rax", 0x58) + "; mov rcx, [rax + rdx*8]; mov eax, [rcx + 0x10]",
    _gs("load", "rbx", 0x58) + "; mov rax, [rbx + 0x18]; mov rbx, [rax]",
    "mov rcx, 0x58; mov rax, gs:[rcx]",
    _gs("store", "rbx", 0x60) + "; " + _gs("load", "rax", 0x60),
    "mov rcx, 0x410; mov eax, dword ptr gs:[rcx]; add eax, 1; "
    "mov dword ptr gs:[rcx+4], eax",
    "mov rcx, 0x400; add qword ptr gs:[rcx], rdx; " + _gs("load", "r8", 0x400),
])
def test_gs_relative_operands_match_unicorn(source: str) -> None:
    oracle.check(_asm(source), init=_init(rdx=3, rbx=0x5A5A), mem=_teb(),
                 mem_base=_TEB, gs_base=_TEB, code_rva=_CODE_RVA)


def test_gs_relative_fuzz() -> None:
    rng = random.Random(0x6511)
    for _ in range(200):
        slot = rng.randrange(0, 0x100) * 8
        dst = rng.choice(["rax", "rbx", "rsi", "r9", "r12"])
        op = rng.choice(["load", "add", "xor", "sub"])
        source = _gs(op, dst, 0x400 + slot) + "; " + _gs("store", dst, 0x800 + slot)
        teb = _teb()
        for offset in range(0x400, 0xC00, 8):
            struct.pack_into("<Q", teb, offset, rng.getrandbits(64))
        oracle.check(_asm(source), init=_init(**{dst: rng.getrandbits(64)}),
                     mem=teb, mem_base=_TEB, gs_base=_TEB, code_rva=_CODE_RVA)


def test_other_segment_overrides_still_fail_closed() -> None:
    with pytest.raises(lifter.LiftUnsupported, match="segment"):
        lifter.lift_function(_asm("mov rax, fs:[0x30]"), base=_CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match="segment"):
        lifter.lift_function(_asm("lea rax, gs:[0x30]"), base=_CODE_RVA)


# ---------------------------------------------------------------------------
# Stack-pointer aliases
# ---------------------------------------------------------------------------

_MSVC_R11_EPILOGUE = (
    "mov [rsp+8], rbx; mov [rsp+0x10], rsi; push rdi; sub rsp, 0x40; "
    "lea r11, [rsp+0x40]; mov rbx, rcx; mov rsi, rdx; mov rdi, r8; "
    "lea rax, [rbx+rsi]; mov [rsp+0x20], rax; add rax, [rsp+0x20]; "
    "mov rbx, [r11+0x10]; mov rsi, [r11+0x18]; mov rsp, r11; pop rdi; ret"
)


def test_msvc_r11_epilogue_is_tracked_and_matches_unicorn() -> None:
    code = _asm(_MSVC_R11_EPILOGUE)
    analysis = lifter.analyze_internal_calls(code, base=_CODE_RVA)
    assert analysis.max_stack_bytes == 0x48
    rng = random.Random(0x11E9)
    for _ in range(40):
        oracle.check_function(
            code,
            init=_init(rcx=rng.getrandbits(64), rdx=rng.getrandbits(64),
                       r8=rng.getrandbits(64), rbx=rng.getrandbits(64),
                       rsi=rng.getrandbits(64), rdi=rng.getrandbits(64)),
            code_rva=_CODE_RVA,
        )


def test_alias_chains_and_frame_pointer_epilogues() -> None:
    code = _asm(
        "push rbp; sub rsp, 0x30; lea rbp, [rsp+0x20]; mov r10, rbp; "
        "lea r9, [r10-0x10]; mov [r9], rcx; mov rax, [rbp-0x10]; "
        "lea rsp, [r10+0x10]; pop rbp; ret"
    )
    lifter.analyze_internal_calls(code, base=_CODE_RVA)
    oracle.check_function(code, init=_init(rcx=0xABCDEF), code_rva=_CODE_RVA)


def test_volatile_alias_does_not_survive_a_native_call() -> None:
    clobbered = _asm(
        "sub rsp, 0x28; lea r11, [rsp+0x28]; call 0x9000; mov rsp, r11; ret"
    )
    with pytest.raises(lifter.LiftUnsupported, match="untracked stack-pointer write"):
        lifter.analyze_internal_calls(clobbered, base=_CODE_RVA)
    kept = _asm(
        "push rbx; sub rsp, 0x20; lea rbx, [rsp+0x20]; call 0x9000; "
        "mov rsp, rbx; pop rbx; ret"
    )
    lifter.analyze_internal_calls(kept, base=_CODE_RVA)


def test_alias_overwritten_by_an_ordinary_value_is_dropped() -> None:
    code = _asm("sub rsp, 0x28; lea r11, [rsp+0x28]; add r11, 8; mov rsp, r11; ret")
    with pytest.raises(lifter.LiftUnsupported, match="untracked stack-pointer write"):
        lifter.analyze_internal_calls(code, base=_CODE_RVA)


# ---------------------------------------------------------------------------
# Guest-IP publication
# ---------------------------------------------------------------------------

def _run_ref(code: bytes, init, mem: bytes):
    blob = daedalus_asm.assemble(
        lifter.lift_function(code, base=_CODE_RVA, strict_frame=True))
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], mem=mem,
               mem_base=oracle.STACK - 0x1000)
    for index in range(16):
        vm.locals[index * 8:index * 8 + 8] = init[index].to_bytes(8, "little")
    return vm


def test_guest_ip_is_published_only_before_faultable_accesses() -> None:
    code = _asm(
        "sub rsp, 0x28; mov [rsp+0x20], rcx; mov rax, [rsp+0x20]; "
        "mov rdx, [rcx]; mov r8, [rip+0x100]; " + _gs("load", "r9", 0x30) + "; "
        "lea r10, [rcx+8]; add rsp, 0x28; ret"
    )
    instructions = list(Decoder(64, code, ip=_CODE_RVA))
    faultable = [ins.ip for ins in instructions if lifter._may_fault(ins)]
    assert faultable == [instructions[3].ip]          # only `mov rdx, [rcx]`
    text = lifter.lift_function(code, base=_CODE_RVA)
    assert text.count(f"local_addr {lifter.GUEST_RIP}") == 1
    stack = bytearray(0x2000)
    init = _init(rcx=oracle.STACK - 0x800)
    vm = _run_ref(code, init, stack)
    vm.locals[lifter.IMAGE_BASE:lifter.IMAGE_BASE + 8] = bytes(8)
    # The RIP-relative load that follows is unmapped in this model, so the
    # reference VM faults right after the published access: the local must
    # name exactly the faultable instruction.
    with pytest.raises(Exception, match="unmodeled memory"):
        vm.run()
    published = int.from_bytes(vm.locals[lifter.GUEST_RIP:lifter.GUEST_RIP + 8], "little")
    assert published == instructions[3].ip


def test_pop_to_faultable_memory_is_rejected_in_production() -> None:
    code = _asm("push rax; pop qword ptr [rcx]; ret")
    with pytest.raises(lifter.LiftUnsupported, match="pop to faultable memory"):
        lifter.analyze_internal_calls(code, base=_CODE_RVA)
    lifter.analyze_internal_calls(_asm("push rax; pop qword ptr [rsp-8]; ret"),
                                  base=_CODE_RVA)


# ---------------------------------------------------------------------------
# Dead code, final `call; nop` padding, and code addresses inside the extent
# ---------------------------------------------------------------------------

_DEAD_TAIL = (
    "mov eax, ecx; test ecx, ecx; jz done; add eax, 5; done: ret; "
    # MSVC leaves unreachable copies of epilogues behind __finally blocks;
    # this tail is never reached from the entry (nothing branches to it).
    "movaps xmm0, [rcx]; mov rax, [rcx]; add rsp, 0x20; ret"
)


def test_unreachable_code_is_dead_and_lifts_to_a_trap() -> None:
    code = _asm(_DEAD_TAIL)
    instructions = list(Decoder(64, code, ip=_CODE_RVA))
    analysis = lifter.analyze_internal_calls(code, base=_CODE_RVA)
    assert analysis.dead_rvas == tuple(ins.ip for ins in instructions[5:])
    assert analysis.top_level_return_rvas == (instructions[4].ip,)
    # Dead memory accesses are never published as fault sites.
    assert analysis.published_fault_rvas == ()
    text = lifter.lift_function(code, base=_CODE_RVA, strict_frame=True)
    daedalus_asm.assemble(text)
    for rcx in (0, 1, 0xFFFF_FFFF, 0x8000_0000_0000_0001):
        oracle.check_function(code, init=_init(rcx=rcx), code_rva=_CODE_RVA)


def test_reachable_unsupported_code_still_rejects() -> None:
    reachable = _asm("test ecx, ecx; jz odd; ret; odd: addps xmm0, xmm1; ret")
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(reachable, base=_CODE_RVA, strict_frame=True)


_FINAL_NOP = (
    "test ecx, ecx; jz pad; mov eax, 1; ret; "
    "helper: mov eax, 2; ret; "
    "pad: call helper; nop"
)


def test_final_nop_after_call_is_fail_fast_padding() -> None:
    code = _asm(_FINAL_NOP)
    instructions = list(Decoder(64, code, ip=_CODE_RVA))
    assert lifter.is_closed_terminator(instructions[-1], instructions[-2])
    assert not lifter.is_closed_terminator(instructions[-1], instructions[-3])
    analysis = lifter.analyze_internal_calls(code, base=_CODE_RVA)
    assert analysis.fault_padding_rvas == (instructions[-1].ip,)
    oracle.check_function(code, init=_init(rcx=7), code_rva=_CODE_RVA)
    # The internal callee returns, so control reaches the padding NOP: the VM
    # HALTs nonzero (the thunk fails fast) instead of running off the extent.
    halt, _regs = oracle.run_daedalus_capture(
        code, _init(rcx=0), bytearray(0x2000), oracle.STACK - 0x1000,
        lift_base=_CODE_RVA)
    assert halt != 0


def test_nop_padding_is_only_accepted_last_and_after_a_call() -> None:
    not_last = _asm(
        "sub rsp, 0x28; test ecx, ecx; jz pad; add rsp, 0x28; ret; "
        "pad: call 0x9000; nop; add rsp, 0x28; ret"
    )
    analysis = lifter.analyze_internal_calls(not_last, base=_CODE_RVA)
    assert analysis.fault_padding_rvas == ()
    instructions = list(Decoder(64, _asm("mov eax, 1; nop"), ip=_CODE_RVA))
    assert not lifter.is_closed_terminator(instructions[-1], instructions[-2])


@pytest.mark.parametrize(
    "source",
    ["lea rax, [rip]; ret", "lea rax, [rip-7]; ret",
     "mov eax, dword ptr [rip-6]; ret"],
)
def test_code_address_inside_the_extent_is_rejected_in_production(source) -> None:
    code = _asm(source)
    with pytest.raises(lifter.LiftUnsupported, match="tombstoned"):
        lifter.lift_function(code, base=_CODE_RVA, strict_frame=True)
    # Outside the extent (data, other functions) stays allowed.
    lifter.lift_function(_asm("lea rax, [rip+0x100]; ret"), base=_CODE_RVA,
                         strict_frame=True)


def test_locals_layout_matches_runtime_header() -> None:
    header = (ROOT / "stub/src/daedalus_vm.h").read_text(encoding="utf-8")
    assert lifter.GUEST_RIP == 512 and lifter.GS_BASE == 520
    assert lifter.XMM_BASE == 536
    assert lifter.LOCALS_NEEDED == 792
    assert "#define DVM_X64_LOCAL_GUEST_RIP 512" in header
    assert "#define DVM_X64_LOCAL_GS_BASE  520" in header
    assert "#define DVM_X64_LOCAL_XMM_BASE  536" in header
    assert "#define DVM_X64_LOCALS_REQUIRED 792" in header
