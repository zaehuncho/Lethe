"""Large frames: the MSVC `__chkstk` prologue and the large bridge entry.

A function whose frame exceeds one page starts with
``mov eax, N; call __chkstk; sub rsp, rax``. The lift accepts that exact
shape when the CALL target's bytes are the CRT probe
(``x64_lifter.MSVC_CHKSTK_X64``), skips the probe (the large bridge entry
commits the frame page by page before the VM runs) and plans the function on
``daedalus_x64_enter_common_large``. Everything else stays fail-closed.
"""
from __future__ import annotations

import re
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
import virtualization_plan as plan  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
IMAGE = 0x1_4000_0000
CODE_RVA = 0x2000
F1_RVA = 0x3000
CHK_RVA = 0x3800
PROBES = frozenset({CHK_RVA})


def _asm(source: str, rva: int) -> bytes:
    encoded, _ = _KS.asm(source, addr=IMAGE + rva)
    return bytes(encoded)


def _f(rva: int) -> str:
    return hex(IMAGE + rva)


def _init(**values: int) -> list[int]:
    regs = [0x1000 + 0x111 * index for index in range(16)]
    regs[lifter.GPR_NAMES.index("rsp")] = oracle.STACK
    for name, value in values.items():
        regs[lifter.GPR_NAMES.index(name)] = value
    return regs


def _probed(frame: int, body: str, pushes: str = "push rbp; push rbx; push rsi; ",
            pops: str = "pop rsi; pop rbx; pop rbp; ") -> str:
    return (f"{pushes}mov eax, {hex(frame)}; call {_f(CHK_RVA)}; sub rsp, rax; "
            f"{body}; add rsp, {hex(frame)}; {pops}ret")


def _check(caller: str, callees: dict[int, str], *, teb_stack_limit=None, init=None):
    native = {rva: _asm(source, rva) for rva, source in callees.items()}
    native[CHK_RVA] = lifter.MSVC_CHKSTK_X64
    return oracle.check_native_calls(
        _asm(caller, CODE_RVA), init or _init(), callees=native,
        code_rva=CODE_RVA, runtime_image_base=IMAGE,
        stack_probe_rvas=PROBES, stack_bytes=0x20000,
        teb_stack_limit=teb_stack_limit,
    )


# ---------------------------------------------------------------------------
# Differential: Unicorn runs __chkstk natively, the VM skips it
# ---------------------------------------------------------------------------

_DEEP = _probed(
    0xA010,
    "mov qword ptr [rsp+0x20], 7; mov qword ptr [rsp+0x9000], 5; "
    "mov qword ptr [rsp+0xA000], 3; lea rcx, [rsp+0x9000]; mov rdx, [rsp+0xA000]; "
    f"call {_f(F1_RVA)}; mov rax, [rsp+0x9000]; add rax, [rsp+0x20]",
)
_DEEP_CALLEE = {
    F1_RVA: "mov rax, [rcx]; imul rax, rdx; add rax, [rsp+0x28]; mov [rcx], rax; ret",
}


@pytest.mark.parametrize("teb_stack_limit", (None, oracle.STACK - 0x3000))
def test_probed_frame_matches_native(teb_stack_limit) -> None:
    """The native probe touches pages (or nothing, when they are committed);
    either way registers, flags and the live stack match the lift."""
    result = _check(_DEEP, _DEEP_CALLEE, teb_stack_limit=teb_stack_limit)
    analysis = result["analysis"]
    assert result["native_regs"][0] == 5 * 3 + 7 + 7
    assert analysis.stack_probe_call_rvas == (CODE_RVA + 8,)
    assert analysis.max_stack_bytes == 0xA010 + 0x18
    assert analysis.guest_stack_bytes == lifter.GUEST_STACK_BYTES_LARGE
    (site,) = analysis.external_calls
    # The deep frame is copied only up to the runtime's argument-window bound.
    assert site.window_qwords == lifter.CALLOUT_WINDOW_MAX_QWORDS
    # The VM never calls the probe.
    assert [call[0] for call in result["calls"]] == [IMAGE + F1_RVA]


def test_largest_production_shape_fits_the_large_reservation() -> None:
    """sub_0005A330's frame (0x10A20 bytes below five pushes)."""
    result = _check(
        _probed(0x10A20, "mov qword ptr [rsp+0x10000], rcx; mov rax, [rsp+0x10000]",
                pushes="push rbp; push rsi; push rdi; push r14; push r15; ",
                pops="pop r15; pop r14; pop rdi; pop rsi; pop rbp; "),
        {}, init=_init(rcx=0x1234),
    )
    assert result["native_regs"][0] == 0x1234
    assert result["analysis"].guest_stack_bytes == lifter.GUEST_STACK_BYTES_LARGE


def test_small_frames_keep_the_default_entry() -> None:
    code = _asm("push rbx; sub rsp, 0x20; mov rax, rcx; add rsp, 0x20; pop rbx; ret",
                CODE_RVA)
    analysis = lifter.analyze_internal_calls(code, base=CODE_RVA, stack_probe_rvas=PROBES)
    assert analysis.guest_stack_bytes == lifter.GUEST_STACK_BYTES
    assert analysis.stack_probe_call_rvas == ()


# ---------------------------------------------------------------------------
# Recognition
# ---------------------------------------------------------------------------

def test_probe_is_recognized_only_by_its_exact_bytes() -> None:
    code = _asm(_DEEP, CODE_RVA)
    image = {CHK_RVA: lifter.MSVC_CHKSTK_X64}

    def read(rva, size):
        return image[rva][:size]

    assert lifter.stack_probe_targets(code, CODE_RVA, read) == PROBES
    for index in (0, 40, len(lifter.MSVC_CHKSTK_X64) - 1):
        altered = bytearray(lifter.MSVC_CHKSTK_X64)
        altered[index] ^= 1
        image[CHK_RVA] = bytes(altered)
        assert lifter.stack_probe_targets(code, CODE_RVA, read) == frozenset()

    def unreadable(rva, size):
        raise ValueError("not executable")

    assert lifter.stack_probe_targets(code, CODE_RVA, unreadable) == frozenset()


def test_without_a_proven_probe_the_frame_still_fails_closed() -> None:
    code = _asm(_DEEP, CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match="untracked stack-pointer write"):
        lifter.analyze_internal_calls(code, base=CODE_RVA)


@pytest.mark.parametrize(
    ("source", "reason"),
    (
        # The probe without the idiom around it.
        (f"push rbx; mov ecx, 0x2000; call {_f(CHK_RVA)}; sub rsp, rax; "
         "add rsp, 0x2000; pop rbx; ret", "is not the MSVC"),
        (f"push rbx; mov eax, 0x2000; call {_f(CHK_RVA)}; sub rsp, 0x2000; "
         "add rsp, 0x2000; pop rbx; ret", "is not the MSVC"),
        (f"push rbx; mov rax, 0x2000; call {_f(CHK_RVA)}; sub rsp, rax; "
         "add rsp, 0x2000; pop rbx; ret", "is not the MSVC"),
        (f"push rbx; mov eax, 0x2000; nop; call {_f(CHK_RVA)}; sub rsp, rax; "
         "add rsp, 0x2000; pop rbx; ret", "is not the MSVC"),
        # Control can reach the CALL or the SUB without the immediate in RAX.
        (f"push rbx; test ecx, ecx; jz probe; mov eax, 0x2000; probe: "
         f"call {_f(CHK_RVA)}; sub rsp, rax; add rsp, 0x2000; pop rbx; ret",
         "entered by a branch"),
        (f"push rbx; test ecx, ecx; jz grow; mov eax, 0x2000; call {_f(CHK_RVA)}; "
         "grow: sub rsp, rax; add rsp, 0x2000; pop rbx; ret",
         "entered by a branch"),
        # Beyond the large reservation.
        (_probed(0x18000, "mov rax, rcx"), "exceeds the 0x18000-byte"),
        (_probed(0x17000, "mov rax, [rsp-0x1010]"), "exceeds the 0x18000-byte"),
    ),
)
def test_unproven_probe_shapes_fail_closed(source: str, reason: str) -> None:
    code = _asm(source, CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match=reason):
        lifter.analyze_internal_calls(code, base=CODE_RVA, stack_probe_rvas=PROBES)
    with pytest.raises(lifter.LiftUnsupported, match=reason):
        lifter.lift_function(code, base=CODE_RVA, strict_frame=True,
                             stack_probe_rvas=PROBES)


def test_probe_at_the_function_entry_is_refused() -> None:
    """With no `mov eax` before it the CALL is not the idiom."""
    code = _asm(f"call {_f(CHK_RVA)}; sub rsp, rax; ret", CODE_RVA)
    with pytest.raises(lifter.LiftUnsupported, match="not the MSVC"):
        lifter.analyze_internal_calls(code, base=CODE_RVA, stack_probe_rvas=PROBES)


# ---------------------------------------------------------------------------
# Planning: the shim calls the large entry
# ---------------------------------------------------------------------------

def _plan_image(caller_rva: int = 0x1000):
    chk_rva = 0x1800
    caller = _KS.asm(
        f"push rbx; mov eax, 0x2010; call {hex(chk_rva)}; sub rsp, rax; "
        "mov rax, rcx; add rsp, 0x2010; pop rbx; ret", addr=caller_rva)[0]
    raw = bytearray(b"\xCC" * (chk_rva + len(lifter.MSVC_CHKSTK_X64) - caller_rva))
    raw[:len(caller)] = bytes(caller)
    raw[chk_rva - caller_rva:] = lifter.MSVC_CHKSTK_X64
    image = plan.SectionImage([plan.SectionBytes(
        ".text", caller_rva, len(raw), bytes(raw), 0x60000020)])
    return image, plan.FunctionSpec("big_frame", caller_rva, len(caller))


def test_plan_routes_a_probed_frame_to_the_large_entry() -> None:
    image, spec = _plan_image()
    manifest = plan.compile_virtualization_manifest(
        [spec], image, generated_text_rva=0x5000, generated_data_rva=0x7000,
        runtime_common_rva=0x9000, runtime_common_large_rva=0x9400,
    )
    (function,) = manifest.functions
    assert function.guest_stack_bytes == lifter.GUEST_STACK_BYTES_LARGE
    assert function.to_dict()["guest_stack_bytes"] == lifter.GUEST_STACK_BYTES_LARGE
    rel32 = function.required_relocations[0]
    assert rel32.kind == "REL32"
    assert rel32.target_rva == 0x9400
    assert rel32.target_symbol == plan.STUB_COMMON_LARGE_ENTRY_EXPORT
    assert f"call    {plan.STUB_COMMON_LARGE_ENTRY_EXPORT}" in function.thunk_asm
    assert function.thunk_template == win64_thunk.THUNK_TEMPLATE
    assert manifest.runtime_common_large_rva == 0x9400
    assert manifest.to_dict()["runtime_common_large_entry_export"] == (
        "daedalus_x64_enter_common_large")


def test_plan_refuses_a_probed_frame_when_the_stub_lacks_the_large_entry() -> None:
    image, spec = _plan_image()
    with pytest.raises(plan.VirtualizationPlanError, match="large bridge entry"):
        plan.compile_virtualization_manifest(
            [spec], image, generated_text_rva=0x5000, generated_data_rva=0x7000,
            runtime_common_rva=0x9000,
        )


# ---------------------------------------------------------------------------
# One constant, four places
# ---------------------------------------------------------------------------

def test_large_reservation_matches_the_runtime() -> None:
    header = (ROOT / "stub/src/daedalus_vm.h").read_text(encoding="utf-8")
    thunk = (ROOT / "stub/src/daedalus_x64_thunk.asm").read_text(encoding="utf-8")
    cmake = (ROOT / "stub/CMakeLists.txt").read_text(encoding="utf-8")
    assert lifter.GUEST_STACK_BYTES_LARGE == 0x18000
    assert (f"#define DVM_X64_GUEST_STACK_BYTES_LARGE "
            f"{lifter.GUEST_STACK_BYTES_LARGE}u") in header
    assert (f"DVM_X64_GUEST_STACK_BYTES_LARGE EQU "
            f"{lifter.GUEST_STACK_BYTES_LARGE}") in thunk
    assert re.search(
        r"DVM_ENTER_COMMON daedalus_x64_enter_common_large, "
        r"dvm_validate_shim_entry_large, FRAME_SIZE_LARGE", thunk)
    assert re.search(
        r"DVM_SHIM_VALIDATOR dvm_validate_shim_entry_large, "
        r"daedalus_x64_enter_common_large, FRAME_SIZE_LARGE", thunk)
    assert "/EXPORT:daedalus_x64_enter_common_large" in cmake
    assert win64_thunk.COMMON_LARGE_ENTRY_SYMBOL == plan.STUB_COMMON_LARGE_ENTRY_EXPORT
