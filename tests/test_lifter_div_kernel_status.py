"""DIV/IDIV is lifted only where Windows reports #DE by the true cause.

Red-team RT-48 (LS-3): the CPU raises one #DE for a zero divisor and for a
quotient overflow; the Windows kernel picks STATUS_INTEGER_DIVIDE_BY_ZERO or
STATUS_INTEGER_OVERFLOW by decoding the divisor itself, and gets some
encodings wrong (measured on Windows 11 x64): an AH/CH/DH/BH divisor is read
from SPL/BPL/SIL/DIL, a memory divisor with no base register is always
reported as divide-by-zero, and repeated REX/66/segment prefixes are
misread. The lifted program reports the true cause, so an SEH filter that
branches on the code saw a different status. Those encodings now fail closed
(LiftUnsupported: the function stays native, so the status is the native
one on every Windows build); the canonical register and base-register memory
forms, which Windows reports by the true cause, still lift and fault with the
same status at the same instruction (oracle.check_fault).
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


def _init(**regs):
    out = [0] * 16
    for name, val in regs.items():
        out[L.GPR_NAMES.index(name)] = val
    return out


def _refusal(code: bytes) -> str:
    with pytest.raises(L.LiftUnsupported) as excinfo:
        L.lift_function(code + b"\xc3", base=oracle.BASE)
    return str(excinfo.value)


# --- the encodings Windows misclassifies are refused --------------------------
@pytest.mark.parametrize("op", ["div", "idiv"])
@pytest.mark.parametrize("register", ["ah", "ch", "dh", "bh"])
def test_high8_divisors_are_refused(op, register):
    # `div dh` with DH = 0 and SIL = 5: native OVERFLOW, lifted DIVIDE_BY_ZERO.
    assert "AH/CH/DH/BH" in _refusal(asm(f"{op} {register}"))


@pytest.mark.parametrize("hexcode", [
    "f7342500010030",               # div dword ptr [disp32] via SIB, no base
    "42f7343500010030",             # div dword ptr [r14*1 + disp32]
    "42f734f500010030",             # div dword ptr [r14*8 + disp32]
    "48f7342500010030",             # div qword ptr [disp32]
    "4af7343500010030",             # div qword ptr [r14*1 + disp32]
    "f63c8500010030",               # idiv byte ptr [rax*4 + disp32]
    "66f73c4500010030",             # idiv word ptr [rax*2 + disp32]
])
def test_memory_divisors_without_a_base_register_are_refused(hexcode):
    assert "without a base register" in _refusal(bytes.fromhex(hexcode))


@pytest.mark.parametrize("hexcode", [
    "4040f7f3",                     # two REX bytes
    "4840f7f3", "4048f7f3", "4141f7f3",
    "6666f7f3",                     # two operand-size overrides
    "40f7f3",                       # a REX the encoding does not need
    "48f6f3",                       # REX.W on an 8-bit divisor
    "6640f7f3", "4066f7f3",
    "67f7f3",                       # address-size override on a register form
])
def test_redundant_prefixes_are_refused(hexcode):
    assert "redundant prefixes" in _refusal(bytes.fromhex(hexcode))


@pytest.mark.parametrize("hexcode", [
    "6436f7f3", "2636f7f3",         # two segment overrides
    "2ef7f3", "3ef736", "65f736",   # one segment override
    "f3f7f3", "f2f7f3",             # REP / REPNE
])
def test_segment_and_rep_prefixes_are_refused(hexcode):
    assert "segment, REP/REPNE or LOCK" in _refusal(bytes.fromhex(hexcode))


# --- canonical encodings still lift and fault exactly like native -------------
_CANONICAL_REGISTERS = (
    [f"{w}" for w in ("al", "bl", "cl", "dl", "sil", "dil", "spl", "bpl",
                      "r8b", "r11b", "r15b")]
    + ["bx", "cx", "si", "r9w", "r15w", "ebx", "ecx", "esi", "r10d", "r15d",
       "rbx", "rcx", "rsi", "rdi", "r8", "r13", "r15"]
)


@pytest.mark.parametrize("op", ["div", "idiv"])
@pytest.mark.parametrize("register", _CANONICAL_REGISTERS)
def test_canonical_register_divisors_are_lifted(op, register):
    instruction = L._decode_exact(asm(f"{op} {register}"), oracle.BASE)[0]
    assert L._divide_kernel_quirk(instruction) is None


@pytest.mark.parametrize("src", [
    "div dword ptr [rsi]", "div dword ptr [rsi + 8]", "div dword ptr [rsi + 0x100]",
    "div dword ptr [rsp + 0x10]", "div dword ptr [rbp + 8]", "div dword ptr [r13]",
    "div dword ptr [r12]", "div dword ptr [rsi + r14*2]",
    "div dword ptr [r13 + r14*8 + 0x10]", "div qword ptr [rsi]",
    "idiv word ptr [rsi]", "idiv byte ptr [r9 + 3]", "div dword ptr [rip + 0x100]",
])
def test_base_register_memory_divisors_are_lifted(src):
    instruction = L._decode_exact(asm(src), oracle.BASE)[0]
    assert L._divide_kernel_quirk(instruction) is None, src


@pytest.mark.parametrize("src,init,expected", [
    ("div ebx", _init(rax=5, rdx=0, rbx=0), L.HALT_DIVIDE_BY_ZERO),
    ("div ebx", _init(rax=0, rdx=7, rbx=1), L.HALT_INTEGER_OVERFLOW),
    ("div sil", _init(rax=0x1234, rsi=0), L.HALT_DIVIDE_BY_ZERO),
    ("div sil", _init(rax=0xFFFF, rsi=0x0201), L.HALT_INTEGER_OVERFLOW),
    ("idiv r11", _init(rax=0, rdx=0x8000000000000000, r11=0), L.HALT_DIVIDE_BY_ZERO),
    ("idiv r11", _init(rax=0, rdx=0x8000000000000000, r11=-1 & (2**64 - 1)),
     L.HALT_INTEGER_OVERFLOW),
    ("div word ptr [rsi + 2]", _init(rax=1, rdx=0, rsi=oracle.MEM_BASE),
     L.HALT_DIVIDE_BY_ZERO),
    ("div dword ptr [rsi + 8]", _init(rax=0, rdx=0x80, rsi=oracle.MEM_BASE),
     L.HALT_INTEGER_OVERFLOW),
    ("mov ecx, 2; div qword ptr [rsi + rcx*4]",
     _init(rax=0, rdx=1, rsi=oracle.MEM_BASE), L.HALT_INTEGER_OVERFLOW),
])
def test_canonical_divide_errors_match_native(src, init, expected):
    mem = bytes([0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]) + bytes(48)
    assert oracle.check_fault(asm(src), init, mem=mem) == expected
