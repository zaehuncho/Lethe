"""Random-state oracle coverage, and the oracle's own fault and layout checks.

Red-team RT-49 (LS-4) measured the in-repo oracle with 2,023 single-token
bytecode mutants: 156 survived every repo oracle call yet were caught by a
random-state harness. The causes were the oracle and the shape of the calls:
flags always started clear, most calls used one hand-picked state, faults
were accepted with any status at any instruction, a nonzero HALT after a
complete x64 run went unnoticed, `check` compared no XMM register, and the
reference VM serves two synthetic address windows from its own state.

This module closes the coverage half: every instruction shape on the
measured hole list (CMOVcc, SETcc, BT*, 8-bit ALU with high-8 operands,
CMPXCHG, LZCNT, BSR, DIV/IDIV, MOV/MOVZX/MOVSX/MOVSXD, PUSH/POP memory,
shifts and rotates, CBW and friends, Jcc, XCHG, LOCK RMW) runs from random
registers, random incoming flags, random memory and a random image base,
with the flags each instruction defines -- or must preserve -- compared.
The second half pins the oracle's stricter contract (lifter/oracle.py).
"""
import random
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("unicorn")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import x64_lifter as L  # noqa: E402
import oracle  # noqa: E402
from keystone import Ks, KsError, KS_ARCH_X86, KS_MODE_64  # noqa: E402
from unicorn import UcError  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_ALL = ("CF", "PF", "ZF", "SF", "OF")
M64 = (1 << 64) - 1
_CASES = 160
_MEM_SIZE = 0x200
_IMAGE_BASES = (0, 0x140000000, 0x7FF6_1234_0000)
_CONDITIONS = ("o", "no", "b", "ae", "e", "ne", "be", "a",
               "s", "ns", "p", "np", "l", "ge", "le", "g")
_PTR = {8: "byte", 16: "word", 32: "dword", 64: "qword"}

# Registers the generators may write. RSI, RSP, R12 and R13 are memory bases
# and R14 a small index, so none of them is ever a destination.
_REGS = {
    64: ("rax", "rbx", "rcx", "rdx", "rdi", "rbp", "r8", "r9", "r10", "r11", "r15"),
    32: ("eax", "ebx", "ecx", "edx", "edi", "ebp", "r8d", "r9d", "r10d", "r11d",
         "r15d"),
    16: ("ax", "bx", "cx", "dx", "di", "bp", "r8w", "r9w", "r10w", "r11w", "r15w"),
    8: ("al", "bl", "cl", "dl", "dil", "bpl", "r8b", "r9b", "r10b", "r11b", "r15b"),
}
_LEGACY8 = ("al", "bl", "cl", "dl")
_HIGH8 = ("ah", "bh", "ch", "dh")


def asm(src: str, address: int = oracle.BASE) -> bytes:
    code, _ = _KS.asm(src, addr=address)
    return bytes(code)


class _Case:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.image_base = 0

    def reg(self, width: int) -> str:
        return self.rng.choice(_REGS[width])

    def reg8(self, *, high8: bool) -> str:
        """An 8-bit register; with high8, one that can share an instruction
        with AH/CH/DH/BH (no REX)."""
        pool = _LEGACY8 + _HIGH8 if high8 else _REGS[8]
        return self.rng.choice(pool)

    def mem(self, width: int, *, rex_free: bool = False, base_required: bool = False) -> str:
        """A memory operand inside the oracle's region: [base], [base+disp],
        [base+index*scale+disp], [index*scale+disp32] (no base) and, at image
        base 0, [rip+disp32]."""
        size = width // 8
        ptr = _PTR[width]
        disp = self.rng.randrange(-0x80, 0x80 - size)
        roll = self.rng.random()
        if roll < 0.1 and self.image_base == 0:
            # The instruction ends at most 0x30 bytes into the code.
            target = oracle.MEM_BASE + 0x80 + self.rng.randrange(0, 0x80 - size)
            return f"{ptr} ptr [rip + {target - oracle.BASE - 0x30}]"
        if roll < 0.2 and not rex_free and not base_required:
            scale = self.rng.choice((1, 2, 4, 8))
            return f"{ptr} ptr [r14*{scale} + {oracle.MEM_BASE + 0x100 + disp}]"
        base = self.rng.choice(("rsi", "rsp") if rex_free else ("rsi", "rsp", "r12", "r13"))
        if not rex_free and roll < 0.5:
            scale = self.rng.choice((1, 2, 4, 8))
            return f"{ptr} ptr [{base} + r14*{scale} + {disp}]"
        return f"{ptr} ptr [{base} + {disp}]"

    def imm(self, width: int) -> int:
        bits = min(width, 32)
        return self.rng.randrange(-(1 << (bits - 1)), 1 << (bits - 1))

    def state(self):
        rng = self.rng
        init = [rng.getrandbits(64) for _ in range(16)]
        # RSP is a memory base too (no generated instruction pushes or pops).
        for name, value in (("rsp", oracle.MEM_BASE + 0x100),
                            ("rsi", oracle.MEM_BASE + 0x100),
                            ("r12", oracle.MEM_BASE + 0x100),
                            ("r13", oracle.MEM_BASE + 0x80),
                            ("r14", rng.randrange(0, 0x10))):
            init[L.GPR_NAMES.index(name)] = value
        flags = {name: rng.getrandbits(1) for name in _ALL}
        mem = bytearray(rng.randbytes(_MEM_SIZE))
        # Small and boundary values make zero/sign/equality cases likely.
        for _ in range(8):
            at = rng.randrange(0, _MEM_SIZE - 8)
            mem[at:at + 8] = rng.choice((0, 1, M64, 1 << 63, 0x80, 0x7F)).to_bytes(8, "little")
        return init, flags, bytes(mem)


def _run_cases(family, seed: int, *, cases: int = _CASES):
    rng = random.Random(seed)
    case = _Case(rng)
    done = rejected = 0
    while done < cases:
        case.image_base = image_base = rng.choice(_IMAGE_BASES)
        try:
            src, compared = family(case)
            code = asm(src)
        except KsError:
            rejected += 1                     # an operand mix x64 cannot encode
            assert rejected < 4 * cases, "the generator rarely assembles"
            continue
        init, flags, mem = case.state()
        try:
            oracle.check(code, init, flags=compared, mem=mem, init_flags=flags,
                         runtime_image_base=image_base,
                         optimize_flags=bool(done & 1))
        except (AssertionError, UcError) as exc:
            raise AssertionError(f"case {done}: {src}\n  flags in={flags}: {exc}") from exc
        done += 1


# --- the measured hole list ----------------------------------------------------
def _cmov(c: _Case, cc: str):
    width = c.rng.choice((16, 32, 64))
    src = c.reg(width) if c.rng.random() < 0.5 else c.mem(width)
    return f"cmov{cc} {c.reg(width)}, {src}", _ALL


def _setcc(c: _Case, cc: str):
    roll = c.rng.random()
    dst = (c.rng.choice(_HIGH8) if roll < 0.35 else
           c.reg(8) if roll < 0.65 else c.mem(8))
    return f"set{cc} {dst}", _ALL


def _bit_test(c: _Case):
    op = c.rng.choice(("bt", "bts", "btr", "btc"))
    width = c.rng.choice((16, 32, 64))
    if c.rng.random() < 0.5:
        dst = c.reg(width)
        src = c.reg(width) if c.rng.random() < 0.5 else str(c.rng.randrange(256))
    else:
        # Memory targets take an immediate offset only: a register offset
        # addresses a bit string beyond the operand, which the lifter refuses.
        dst, src = c.mem(width), str(c.rng.randrange(256))
    return f"{op} {dst}, {src}", ("CF",)


_ALU8_OPS = ("add", "sub", "cmp", "and", "or", "xor", "test", "adc", "sbb")


def _alu8(c: _Case, op: str):
    high8 = c.rng.random() < 0.6
    roll = c.rng.random()
    if roll < 0.4:
        dst, src = c.reg8(high8=high8), c.reg8(high8=high8)
    elif roll < 0.7:
        dst, src = c.reg8(high8=high8), str(c.imm(8))
    elif roll < 0.85:
        dst, src = c.mem(8, rex_free=high8), c.reg8(high8=high8)
    else:
        dst, src = c.reg8(high8=high8), c.mem(8, rex_free=high8)
    return f"{op} {dst}, {src}", _ALL


def _cmpxchg(c: _Case):
    width = c.rng.choice((8, 16, 32, 64))
    lock = c.rng.choice(("", "lock "))
    # Half the cases compare equal: load the accumulator from the operand.
    target = c.mem(width)
    acc = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width]
    src = c.reg(width)
    if src in ("al", "ax", "eax", "rax"):
        src = {8: "bl", 16: "bx", 32: "ebx", 64: "rbx"}[width]
    prefix = f"mov {acc}, {target}; " if c.rng.random() < 0.5 else ""
    if width == 32:
        # Unicorn zero-extends RAX on a successful 32-bit CMPXCHG; the CPU
        # does not (test_cmpxchg32_success_keeps_rax_upper_half).
        prefix = "mov eax, eax; " + prefix
    return f"{prefix}{lock}cmpxchg {target}, {src}", _ALL


def _lzcnt(c: _Case):
    width = c.rng.choice((16, 32, 64))
    src = c.reg(width) if c.rng.random() < 0.5 else c.mem(width)
    return f"lzcnt {c.reg(width)}, {src}", ("CF", "ZF")


def _bsr(c: _Case):
    src = c.reg(64) if c.rng.random() < 0.5 else c.mem(64)
    return f"bsr {c.reg(64)}, {src}", ("ZF",)


def _moves(c: _Case):
    roll = c.rng.random()
    if roll < 0.15:
        return f"mov {c.rng.choice(_HIGH8 + _LEGACY8)}, {c.mem(8, rex_free=True)}", _ALL
    if roll < 0.25:
        return f"mov {c.mem(8, rex_free=True)}, {c.rng.choice(_HIGH8)}", _ALL
    if roll < 0.35:
        return f"mov {c.reg(8)}, {c.mem(8)}", _ALL
    op = c.rng.choice(("movzx", "movsx"))
    if roll < 0.55:
        width = c.rng.choice((16, 32, 64))
        src = (c.rng.choice(_HIGH8) if width != 64 and c.rng.random() < 0.4
               else c.mem(8))
        dst = c.reg(width)
        if src in _HIGH8 and dst not in ("ax", "bx", "cx", "dx", "di", "bp",
                                         "eax", "ebx", "ecx", "edx", "edi", "ebp"):
            dst = "ebx" if width == 32 else "bx"
        return f"{op} {dst}, {src}", _ALL
    if roll < 0.75:
        width = c.rng.choice((32, 64))
        return f"{op} {c.reg(width)}, {c.mem(16)}", _ALL
    src = c.reg(32) if c.rng.random() < 0.3 else c.mem(32)
    return f"movsxd {c.reg(64)}, {src}", _ALL


_SHIFT_OPS = ("shl", "shr", "sar", "rol", "ror")


def _shift(c: _Case, op: str):
    width = c.rng.choice((8, 16, 32, 64))
    roll = c.rng.random()
    if width == 8 and roll < 0.3:
        dst = c.rng.choice(_HIGH8)
    elif roll < 0.7:
        dst = c.reg(width)
    else:
        dst = c.mem(width)
    if dst in ("cl", "cx", "ecx", "rch", "ch") or dst.startswith("rcx"):
        dst = {8: "bl", 16: "bx", 32: "ebx", 64: "rbx"}[width]
    if c.rng.random() < 0.4:
        count = c.rng.choice((0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65,
                              96, 97, 127, 128, 160, 224, 255))
        prefix = f"mov cl, {count}; "
        text = "cl"
    else:
        count = c.rng.choice((0, 1, 2, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 96, 160,
                              224, 255)) if c.rng.random() < 0.7 else c.rng.randrange(256)
        prefix, text = "", str(count)
    masked = count & (63 if width == 64 else 31)
    if masked == 0:
        compared = _ALL                                   # every flag preserved
    elif op in ("rol", "ror"):
        # CF defined, OF only for a 1-bit rotate, SF/ZF/PF preserved.
        compared = ("CF", "SF", "ZF", "PF") + (("OF",) if masked == 1 else ())
    else:
        compared = ("SF", "ZF", "PF") + (("CF",) if masked < width else ()) + (
            ("OF",) if masked == 1 else ())
    return f"{prefix}{op} {dst}, {text}", compared


def _sign_extend(c: _Case):
    return c.rng.choice(("cbw", "cwde", "cdqe", "cwd", "cdq", "cqo")), _ALL


def _jcc(c: _Case, cc: str):
    body = c.rng.choice(("mov eax, 1", "inc rbx", "add r9w, 7", "bt r10w, 3",
                         "movzx edx, dil", "not r8b"))
    # Taken, every flag is the incoming one; not taken, the body's. BT leaves
    # OF/SF/PF undefined on the fall-through path.
    compared = ("CF",) if body.startswith("bt") else _ALL
    return f"j{cc} skip; {body}; skip: nop", compared


def _xchg(c: _Case):
    roll = c.rng.random()
    if roll < 0.35:
        return f"xchg {c.reg8(high8=True)}, {c.reg8(high8=True)}", _ALL
    width = c.rng.choice((16, 32, 64))
    if roll < 0.7:
        return f"xchg {c.reg(width)}, {c.reg(width)}", _ALL
    return f"xchg {c.mem(width)}, {c.reg(width)}", _ALL


def _locked_rmw(c: _Case):
    width = c.rng.choice((8, 16, 32, 64))
    op = c.rng.choice(("inc", "dec", "neg", "not", "add", "sub", "and", "or", "xor",
                       "xadd", "adc", "sbb"))
    target = c.mem(width)
    # The lifter models LOCK only on ADD/SUB/INC/DEC/XADD (and CMPXCHG).
    lockable = op in ("inc", "dec", "add", "sub", "xadd")
    lock = c.rng.choice(("lock ", "")) if lockable else ""
    if op in ("inc", "dec", "neg", "not"):
        return f"{lock}{op} {target}", _ALL
    src = c.reg(width) if op == "xadd" or c.rng.random() < 0.6 else str(c.imm(width))
    return f"{lock}{op} {target}, {src}", _ALL


def _high8_unary(c: _Case):
    op = c.rng.choice(("inc", "dec", "neg", "not"))
    return f"{op} {c.rng.choice(_HIGH8)}", _ALL


_FAMILIES = {
    "bt": _bit_test,
    "cmpxchg": _cmpxchg, "lzcnt": _lzcnt, "bsr": _bsr, "moves": _moves,
    "sign_extend": _sign_extend,
    "xchg": _xchg, "locked_rmw": _locked_rmw, "high8_unary": _high8_unary,
}


@pytest.mark.parametrize("family", sorted(_FAMILIES))
def test_random_state(family):
    _run_cases(_FAMILIES[family], seed=zlib.crc32(family.encode()))


# One run per condition: a wrong condition term shows only for the flag
# combinations that separate it from its neighbours.
_PER_CONDITION = {"cmov": _cmov, "set": _setcc, "j": _jcc}


@pytest.mark.parametrize("cc", _CONDITIONS)
@pytest.mark.parametrize("family", sorted(_PER_CONDITION))
def test_random_state_per_condition(family, cc):
    _run_cases(lambda case: _PER_CONDITION[family](case, cc),
               seed=zlib.crc32(f"{family}{cc}".encode()), cases=64)


@pytest.mark.parametrize("op", _SHIFT_OPS)
def test_random_state_shift_rotate(op):
    """Register, high-8 and memory targets; imm8 and CL counts, masked-to-zero
    and count-1 included; only the flags the count defines (or preserves)."""
    _run_cases(lambda case: _shift(case, op), seed=zlib.crc32(f"shift{op}".encode()),
               cases=128)


@pytest.mark.parametrize("op", _ALU8_OPS)
def test_random_state_alu8(op):
    """8-bit ALU with low, high-8 and REX byte registers, memory and imm8."""
    _run_cases(lambda case: _alu8(case, op), seed=zlib.crc32(f"alu8{op}".encode()),
               cases=96)


def test_random_state_divide():
    """DIV/IDIV from random state: a completed divide through check, a #DE
    through check_fault (status, RIP and the state at the fault)."""
    rng = random.Random(0x4948)
    case = _Case(rng)
    faults = completed = 0
    while faults + completed < 2 * _CASES:
        op = rng.choice(("div", "idiv"))
        width = rng.choice((8, 16, 32, 64))
        case.image_base = image_base = rng.choice(_IMAGE_BASES)
        # Base-register divisors only: the others stay native (RT-48).
        divisor = (case.reg(width) if rng.random() < 0.5
                   else case.mem(width, base_required=True))
        if divisor in ("al", "ax", "eax", "rax", "dl", "dx", "edx", "rdx"):
            divisor = {8: "bl", 16: "bx", 32: "ebx", 64: "rbx"}[width]
        # Small dividends make completed divides likely.
        setup = rng.choice(("", "xor edx, edx; ", "cqo; ", "shr rax, 40; xor edx, edx; "))
        src = f"{setup}{op} {divisor}"
        code = asm(src)
        init, flags, mem = case.state()
        try:
            oracle.run_unicorn(code, init, mem, code_base=image_base + oracle.BASE)
        except UcError:
            status = oracle.check_fault(code, init, mem, init_flags=flags,
                                        runtime_image_base=image_base)
            assert status in (L.HALT_DIVIDE_BY_ZERO, L.HALT_INTEGER_OVERFLOW), src
            faults += 1
        else:
            oracle.check(code, init, flags=(), mem=mem, init_flags=flags,
                         runtime_image_base=image_base)
            completed += 1
    assert faults > 40 and completed > 40


def test_random_state_push_pop_memory():
    rng = random.Random(0x4950)
    for index in range(_CASES):
        # RSI points into the oracle's stack image, well below the frame. The
        # image starts zeroed, so each case first stores random registers.
        disp = rng.randrange(0, 0x100, 8) - 0x80
        seed = f"mov qword ptr [rsi + {disp}], rdx; mov qword ptr [rsi + {disp + 8}], rdi; "
        src = seed + rng.choice((
            f"push qword ptr [rsi + {disp}]; pop r10; ret",
            f"push rbx; pop qword ptr [rsi + {disp}]; ret",
            f"push qword ptr [rsi + {disp}]; pop qword ptr [rsi + {disp + 8}]; ret",
            f"push {rng.randrange(-2**31, 2**31)}; pop qword ptr [rsi + {disp}]; ret",
            f"push qword ptr [rsi + {disp + 8}]; push qword ptr [rsi + {disp}]; "
            "pop r11; pop r9; ret",
        ))
        init = [rng.getrandbits(64) for _ in range(16)]
        init[L.GPR_NAMES.index("rsp")] = oracle.STACK
        init[L.GPR_NAMES.index("rsi")] = oracle.STACK - 0x800
        flags = {name: rng.getrandbits(1) for name in _ALL}
        try:
            oracle.check_function(asm(src), init, init_flags=flags)
        except AssertionError as exc:
            raise AssertionError(f"case {index}: {src}: {exc}") from exc


# --- the oracle's stricter contract ----------------------------------------------
def _init(**regs):
    out = [0] * 16
    for name, val in regs.items():
        out[L.GPR_NAMES.index(name)] = val
    return out


def _lift_as(monkeypatch, replacement: str):
    """Make the oracle lift every program as `replacement` (x64 source)."""
    original = L.lift_function

    def lift(code, base=0x1000, optimize_flags=True, ranges=None, **kwargs):
        return original(asm(replacement, base), base=base,
                        optimize_flags=optimize_flags, ranges=ranges, **kwargs)
    monkeypatch.setattr(oracle.L, "lift_function", lift)


def test_seeded_flags_expose_a_lift_that_drops_an_incoming_flag(monkeypatch):
    code = asm("adc rax, rbx")
    init = _init(rax=5, rbx=7)
    _lift_as(monkeypatch, "add rax, rbx")      # a wrong lift: ignores CF
    oracle.check(code, init)                   # all flags clear: the gap
    with pytest.raises(AssertionError, match="reg rax mismatch"):
        oracle.check(code, init, init_flags={"CF": 1})


@pytest.mark.parametrize("flag,consumer", [
    ("CF", "setb al"), ("ZF", "sete al"), ("SF", "sets al"), ("OF", "seto al"),
    ("PF", "setp al"),
])
def test_init_flags_reach_both_engines(flag, consumer):
    (native, _nf), (lifted, _lf) = oracle.check(
        asm(consumer), _init(), init_flags={flag: 1})
    assert native[0] == lifted[0] == 1


def test_init_flags_rejects_unknown_names():
    with pytest.raises(ValueError, match="unknown flag"):
        oracle.check(asm("nop"), _init(), init_flags={"AF": 1})


def test_a_nonzero_halt_after_a_complete_x64_run_fails(monkeypatch):
    monkeypatch.setattr(oracle.L, "lift_function",
                        lambda *a, **k: ".code\n  push_imm64 0x1\n  halt\n")
    with pytest.raises(AssertionError, match="HALT"):
        oracle.check(asm("nop"), _init())
    with pytest.raises(AssertionError, match="HALT"):
        oracle.check_xmm(asm("nop"), _init())


def test_check_compares_every_xmm_register(monkeypatch):
    real = oracle.run_vm

    def corrupt(*args, **kwargs):
        run = real(*args, **kwargs)
        run.xmm[9] ^= 1 << 77
        return run
    monkeypatch.setattr(oracle, "run_vm", corrupt)
    with pytest.raises(AssertionError, match="xmm9 mismatch"):
        oracle.check(asm("nop"), _init())


_ZERO_DIVISOR = dict(code="mov ecx, 1; div ebx", init=dict(rax=9, rdx=0, rbx=0))


def _corrupt_run(monkeypatch, change):
    real = oracle.run_vm

    def run_vm(*args, **kwargs):
        run = real(*args, **kwargs)
        change(run)
        return run
    monkeypatch.setattr(oracle, "run_vm", run_vm)


def test_check_fault_pins_the_status_rip_and_state():
    code = asm(_ZERO_DIVISOR["code"], 0x140001000)
    status = oracle.check_fault(code, _init(**_ZERO_DIVISOR["init"]),
                                runtime_image_base=0x140000000)
    assert status == L.HALT_DIVIDE_BY_ZERO


@pytest.mark.parametrize("change,match", [
    (lambda run: setattr(run, "halt", L.HALT_INTEGER_OVERFLOW), "status mismatch"),
    (lambda run: setattr(run, "halt", L.HALT_ABORT), "status mismatch"),
    (lambda run: setattr(run, "guest_rip", run.guest_rip - 5), "guest RVA"),
    (lambda run: run.regs.__setitem__(1, 0), "committed reg rcx"),
    (lambda run: run.flags.__setitem__("ZF", 1 - run.flags["ZF"]), "flag ZF"),
])
def test_check_fault_rejects_a_wrong_fault(monkeypatch, change, match):
    _corrupt_run(monkeypatch, change)
    with pytest.raises(AssertionError, match=match):
        oracle.check_fault(asm(_ZERO_DIVISOR["code"]), _init(**_ZERO_DIVISOR["init"]))


def test_check_fault_requires_a_divide_error():
    with pytest.raises(AssertionError, match="did not fault"):
        oracle.check_fault(asm("div ebx"), _init(rax=9, rbx=2))
    with pytest.raises(AssertionError, match="not a divide error"):
        oracle.check_fault(asm("mov rax, qword ptr [rbx]"), _init(rbx=0x7000_0000))


def test_check_fault_pins_which_divide_faulted():
    # The first DIV completes, the second faults: GUEST_RIP must name the second.
    code = asm("div rbx; div rcx")
    status = oracle.check_fault(code, _init(rax=100, rdx=0, rbx=7, rcx=0))
    assert status == L.HALT_DIVIDE_BY_ZERO


def test_layouts_over_the_reference_vm_windows_are_refused():
    code = asm("mov rax, qword ptr [rsi]")
    for base in (0x10000, 0x10200, 0x20000, 0x2F000):
        with pytest.raises(ValueError, match="window"):
            oracle.check(code, _init(rsi=base), mem=bytes(64), mem_base=base)
    with pytest.raises(ValueError, match="window"):
        oracle.check_function_exits(asm("ret", 0x20000), _init(rsp=oracle.STACK),
                                    code_rva=0x20000)
    blob = daedalus_asm.assemble(L.lift_function(asm("nop"), base=oracle.BASE))
    with pytest.raises(ValueError, match="window"):
        oracle._new_refvm(blob, mem=bytes(0x100), mem_base=0x10300)


def test_a_store_into_the_local_window_never_passes():
    # The reference VM serves 0x10000 from its own register file (RT-49 item
    # 4); Unicorn maps nothing there, so the x64 faults and check fails.
    code = asm("mov qword ptr [rdi], rbx")
    with pytest.raises(UcError):
        oracle.check(code, _init(rbx=0xDEADBEEF, rdi=0x10000))
