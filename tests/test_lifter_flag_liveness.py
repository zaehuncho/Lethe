"""Dead-flag elimination must agree with the emitters on every count mask.

Red-team RT-22 (LS-1): for an 8/16/32-bit SHL/SHR/SAR/ROL/ROR/SHLD/SHRD the CPU
masks the count to 5 bits, so an immediate of 32, 96, 160 or 224 shifts by
zero and leaves every flag alone. The emitters modeled that, but the liveness
analysis masked with 63, saw a nonzero count, recorded a flag kill and
removed the live flag computation before it. Both now take the masked count
from one helper (x64_lifter._masked_immediate_count).

The property test runs random instruction sequences -- flag producers,
masked-to-zero and boundary shift counts, flag consumers (Jcc, SETcc, CMOVcc,
ADC/SBB) -- from random registers and random incoming flags, through the
Unicorn oracle twice: with optimize_flags on and off. Both lifts must match
Unicorn on every register and every flag defined on the executed path, and
each other on every register and every flag local.
"""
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

import x64_lifter as L  # noqa: E402
import oracle  # noqa: E402
from keystone import Ks, KS_ARCH_X86, KS_MODE_64  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_ALL = ("CF", "PF", "ZF", "SF", "OF")
M64 = (1 << 64) - 1


def asm(src: str) -> bytes:
    code, _ = _KS.asm(src, addr=oracle.BASE)
    return bytes(code)


def _init(**regs):
    out = [0] * 16
    for name, val in regs.items():
        out[L.GPR_NAMES.index(name)] = val
    return out


# --- the finding's examples ---------------------------------------------------
@pytest.mark.parametrize("src,regs", [
    ("cmp rax, rbx; shl ecx, 32; setb al", dict(rax=1, rbx=2, rcx=0x1234)),
    ("cmp rax, rbx; ror dx, 96; adc rdi, 0", dict(rax=1, rbx=2, rdx=0xBEEF, rdi=100)),
    ("sub rax, rax; sar r8b, 224; jz skip; inc r9; skip: nop",
     dict(rax=5, r8=0x80, r9=7)),
    ("cmp rsi, rdi; shld eax, ebx, 160; cmovb ecx, edx",
     dict(rsi=1, rdi=2, rax=0x11, rbx=0x22, rcx=0xC, rdx=0xD)),
    ("cmp eax, eax; shl ecx, 32; jz done; mov edx, 1; done: nop", dict(rcx=5)),
    ("cmp rax, rbx; shr word ptr [rsi], 64; setb al",
     dict(rax=1, rbx=2, rsi=oracle.MEM_BASE)),
    ("cmp rax, rbx; shrd r10d, r11d, 224; sbb r12, r12",
     dict(rax=1, rbx=2, r10=3, r11=4)),
])
def test_masked_zero_count_keeps_the_producers_flags(src, regs):
    code = asm(src)
    mem = bytes(range(16))
    for optimize_flags in (True, False):
        oracle.check(code, _init(**regs), flags=_ALL, mem=mem,
                     optimize_flags=optimize_flags)


# --- the analysis masks exactly like the CPU ----------------------------------
def _killed(op: str, width: int, count: int) -> set[str]:
    masked = count & (63 if width == 64 else 31)
    if masked == 0:
        return set()
    if op in ("rol", "ror"):
        return {"CF", "OF"} if masked == 1 else {"CF"}
    return set(_ALL)


def _live_after_producer(code: bytes) -> set[str]:
    instructions = L._decode_exact(code, oracle.BASE)
    live = L._compute_flag_liveness(instructions, oracle.BASE, oracle.BASE + len(code))
    return live[instructions[0].ip]


@pytest.mark.parametrize("op", ["shl", "shr", "sar", "rol", "ror"])
@pytest.mark.parametrize("width,dst", [(8, "dl"), (8, "dh"), (16, "dx"), (32, "edx"),
                                       (64, "rdx"), (32, "dword ptr [rsi]")])
def test_liveness_masks_every_immediate_count_like_the_cpu(op, width, dst):
    for count in range(256):
        code = asm(f"cmp rax, rbx; {op} {dst}, {count}")
        assert _live_after_producer(code) == set(_ALL) - _killed(op, width, count), (
            f"{op} {dst}, {count}")


@pytest.mark.parametrize("op", ["shld", "shrd"])
@pytest.mark.parametrize("width,dst,src", [(32, "eax", "ebx"), (64, "rax", "rbx")])
def test_liveness_masks_every_double_shift_count_like_the_cpu(op, width, dst, src):
    for count in range(256):
        code = asm(f"cmp rcx, rdx; {op} {dst}, {src}, {count}")
        killed = set(_ALL) if count & (63 if width == 64 else 31) else set()
        assert _live_after_producer(code) == set(_ALL) - killed, f"{op} {count}"


def test_cl_counts_kill_nothing():
    for src in ("shl edx, cl", "rol dx, cl", "shld eax, ebx, cl", "sar rdx, cl"):
        assert _live_after_producer(asm(f"cmp rax, rbx; {src}")) == set(_ALL), src


# --- property: optimized and unoptimized lifts agree, and match Unicorn -------
_CONDITIONS = {
    "e": {"ZF"}, "ne": {"ZF"}, "b": {"CF"}, "ae": {"CF"}, "s": {"SF"},
    "ns": {"SF"}, "o": {"OF"}, "no": {"OF"}, "p": {"PF"}, "np": {"PF"},
    "be": {"CF", "ZF"}, "a": {"CF", "ZF"}, "l": {"SF", "OF"},
    "ge": {"SF", "OF"}, "le": {"ZF", "SF", "OF"}, "g": {"ZF", "SF", "OF"},
}
# RCX holds the CL count and RSI the memory base, so neither is ever written.
_GPRS = {
    "rax": ("rax", "eax", "ax", "al"), "rbx": ("rbx", "ebx", "bx", "bl"),
    "rdx": ("rdx", "edx", "dx", "dl"), "rdi": ("rdi", "edi", "di", "dil"),
    "r8": ("r8", "r8d", "r8w", "r8b"), "r9": ("r9", "r9d", "r9w", "r9b"),
    "r10": ("r10", "r10d", "r10w", "r10b"), "r11": ("r11", "r11d", "r11w", "r11b"),
    "r12": ("r12", "r12d", "r12w", "r12b"), "r15": ("r15", "r15d", "r15w", "r15b"),
}
_INDEX = {64: 0, 32: 1, 16: 2, 8: 3}
_PTR = {8: "byte", 16: "word", 32: "dword", 64: "qword"}
_MEM_SIZE = 0x100
# Masked-to-zero counts for widths below 64 (the RT-22 trigger), boundaries.
_COUNTS = (0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 96, 127, 128,
           160, 192, 224, 255)
_CL_VALUES = (0, 1, 8, 16, 31, 32, 33, 63, 64, 96, 0xE0, 0xFF)


class _Gen:
    def __init__(self, rng: random.Random, cl: int):
        self.rng = rng
        self.cl = cl
        self.labels = 0

    def reg(self, width: int, *, high8: bool = False) -> str:
        if width == 8 and high8 and self.rng.random() < 0.25:
            return self.rng.choice(("ah", "bh", "dh"))
        return _GPRS[self.rng.choice(list(_GPRS))][_INDEX[width]]

    def imm(self, width: int) -> int:
        bits = min(width, 32)
        pick = self.rng.random()
        if pick < 0.4:
            return self.rng.choice((0, 1, 2, 0x7F, 0x80 if width > 8 else 0x7F))
        if pick < 0.6:
            return -self.rng.randrange(1, 0x80)
        return self.rng.randrange(0, 1 << (bits - 1))

    def mem(self, width: int) -> str:
        return f"{_PTR[width]} ptr [rsi + {self.rng.randrange(0, _MEM_SIZE - 8, 1)}]"

    def count(self, width: int):
        if self.rng.random() < 0.15:
            return "cl", self.cl & (63 if width == 64 else 31)
        raw = self.rng.choice(_COUNTS) if self.rng.random() < 0.8 else self.rng.randrange(256)
        return str(raw), raw & (63 if width == 64 else 31)

    # Each instruction returns (text, flags read, flags defined, flags undefined).
    def alu(self):
        op = self.rng.choice(("add", "sub", "cmp", "and", "or", "xor", "test",
                              "adc", "sbb"))
        width = self.rng.choice((8, 16, 32, 64))
        dst = self.reg(width)
        src = self.reg(width) if self.rng.random() < 0.5 else str(self.imm(width))
        reads = {"CF"} if op in ("adc", "sbb") else set()
        return f"{op} {dst}, {src}", reads, set(_ALL), set()

    def unary(self):
        op = self.rng.choice(("inc", "dec", "neg", "not"))
        width = self.rng.choice((8, 16, 32, 64))
        dst = self.reg(width, high8=True) if self.rng.random() < 0.8 else self.mem(width)
        defines = {"inc": {"PF", "ZF", "SF", "OF"}, "dec": {"PF", "ZF", "SF", "OF"},
                   "neg": set(_ALL), "not": set()}[op]
        return f"{op} {dst}", set(), defines, set()

    def shift(self):
        op = self.rng.choice(("shl", "shr", "sar", "rol", "ror"))
        width = self.rng.choice((8, 16, 32, 32, 64))
        dst = self.reg(width, high8=True) if self.rng.random() < 0.8 else self.mem(width)
        text, masked = self.count(width)
        if masked == 0:
            return f"{op} {dst}, {text}", set(), set(), set()
        if op in ("rol", "ror"):
            return (f"{op} {dst}, {text}", set(), {"CF"} | ({"OF"} if masked == 1 else set()),
                    set() if masked == 1 else {"OF"})
        defines = {"ZF", "SF", "PF"}
        undefines = set()
        if op == "sar" or masked < width:
            defines.add("CF")
        else:
            undefines.add("CF")
        if masked == 1:
            defines.add("OF")
        else:
            undefines.add("OF")
        return f"{op} {dst}, {text}", set(), defines, undefines

    def double_shift(self):
        op = self.rng.choice(("shld", "shrd"))
        width = self.rng.choice((32, 64))
        text, masked = self.count(width)
        line = f"{op} {self.reg(width)}, {self.reg(width)}, {text}"
        if masked == 0:
            return line, set(), set(), set()
        defines = {"CF", "ZF", "SF", "PF"} | ({"OF"} if masked == 1 else set())
        return line, set(), defines, set() if masked == 1 else {"OF"}

    def neutral(self):
        width = self.rng.choice((32, 64))
        pick = self.rng.random()
        if pick < 0.4:
            return f"mov {self.reg(width)}, {self.reg(width)}", set(), set(), set()
        if pick < 0.7:
            return (f"lea {self.reg(64)}, [{self.reg(64)} + {self.rng.randrange(-64, 64)}]",
                    set(), set(), set())
        return f"mov {self.reg(width)}, {self.imm(width)}", set(), set(), set()

    def multiply(self):
        width = self.rng.choice((16, 32, 64))
        return (f"imul {self.reg(width)}, {self.reg(width)}", set(), {"CF", "OF"},
                {"ZF", "SF", "PF"})

    def bit_test(self):
        width = self.rng.choice((16, 32, 64))
        return (f"bt {self.reg(width)}, {self.rng.randrange(width)}", set(), {"CF"},
                {"OF", "SF", "PF", "ZF"})

    def consumer(self, defined):
        usable = [cc for cc, reads in _CONDITIONS.items() if reads <= defined]
        if not usable:
            return None
        cc = self.rng.choice(usable)
        kind = self.rng.random()
        if kind < 0.4:
            return f"set{cc} {self.reg(8, high8=True)}", _CONDITIONS[cc], set(), set()
        width = self.rng.choice((32, 64))
        return (f"cmov{cc} {self.reg(width)}, {self.reg(width)}", _CONDITIONS[cc],
                set(), set())

    def body(self, defined):
        roll = self.rng.random()
        for threshold, make in ((0.30, self.shift), (0.45, self.alu), (0.55, self.unary),
                                (0.62, self.double_shift), (0.70, self.neutral),
                                (0.75, self.multiply), (0.80, self.bit_test)):
            if roll < threshold:
                return make()
        return self.consumer(defined) or self.alu()

    def sequence(self, length: int):
        """Lines plus the flags defined on EVERY path at the end."""
        lines = []
        defined = set(_ALL)                      # the random incoming flags
        index = 0
        while index < length:
            if self.rng.random() < 0.2 and index + 1 < length:
                usable = [cc for cc, reads in _CONDITIONS.items() if reads <= defined]
                if usable:
                    cc = self.rng.choice(usable)
                    self.labels += 1
                    label = f"skip{self.labels}"
                    text, reads, defines, undefines = self.body(defined)
                    lines += [f"j{cc} {label}", text, f"{label}: nop"]
                    assert reads <= defined
                    # Taken: flags as before. Not taken: after the body.
                    defined = defined & ((defined | defines) - undefines)
                    index += 2
                    continue
            text, reads, defines, undefines = self.body(defined)
            assert reads <= defined
            lines.append(text)
            defined = (defined | defines) - undefines
            index += 1
        return lines, defined


def _random_case(rng: random.Random):
    cl = rng.choice(_CL_VALUES)
    gen = _Gen(rng, cl)
    lines, defined = gen.sequence(rng.randint(2, 8))
    init = [rng.getrandbits(64) for _ in range(16)]
    init[L.GPR_NAMES.index("rsp")] = oracle.STACK
    init[L.GPR_NAMES.index("rsi")] = oracle.MEM_BASE
    init[L.GPR_NAMES.index("rcx")] = (rng.getrandbits(64) & ~0xFF) | cl
    flags = {name: rng.getrandbits(1) for name in _ALL}
    mem = rng.randbytes(_MEM_SIZE)
    return lines, defined, init, flags, mem


def test_random_sequences_agree_with_and_without_flag_optimization():
    rng = random.Random(0x15_22)
    masked_zero = 0
    for case in range(400):
        lines, defined, init, flags, mem = _random_case(rng)
        source = "; ".join(lines)
        code = asm(source)
        compared = tuple(flag for flag in _ALL if flag in defined)
        results = []
        for optimize_flags in (True, False):
            try:
                _native, lifted = oracle.check(
                    code, init, flags=compared, mem=mem, init_flags=flags,
                    optimize_flags=optimize_flags)
            except AssertionError as exc:
                raise AssertionError(
                    f"case {case} optimize_flags={optimize_flags}: {source}\n"
                    f"flags in={flags}: {exc}") from exc
            results.append(lifted)
        assert results[0] == results[1], f"case {case}: {source}"
        masked_zero += any(
            line.split()[0] in ("shl", "shr", "sar", "rol", "ror", "shld", "shrd")
            and line.rsplit(",", 1)[-1].strip() in ("32", "96", "160", "224")
            for line in lines)
    # The corpus really exercises the masked-to-zero trigger.
    assert masked_zero > 40
