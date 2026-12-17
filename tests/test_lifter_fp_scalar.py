"""SSE2 scalar-double lifting: ADDSD SUBSD MULSD DIVSD MAXSD MINSD SQRTSD
COMISD UCOMISD CVTSI2SD CVTTSD2SI.

Three witnesses, each used for what it can actually see:

* Unicorn runs the original x64. It proves operand routing, lane handling,
  memory operands, flags and control flow. It never sets an MXCSR status flag
  and differs from a real CPU's VALUE in three corners (FTZ flushes, MAXSD/MINSD
  under DAZ, two-NaN selection); `daedalus_fp.unicorn_divergence` names the
  corner and only that destination's low qword is left out of the comparison.
* tests/vectors/fp64_hardware_v1.json, recorded from a CPU, supplies the full
  expected value and MXCSR for the named rule cases.
* The live CPU (tests/fp64_hardware.py, Windows x64) executes the same single
  instruction for a random sample.

Elsewhere the expected MXCSR comes from daedalus_fp, which the reference VM
also computes with. That is circular for the arithmetic itself and is not
relied on for it (tests/test_daedalus_fp_model.py holds the model to the
recording); here it pins which opcode ran, on which operands, in which order.
Status flags accumulating over several instructions are proven against real
hardware in tests/test_lifter_native_fp_runtime.py.
"""
from __future__ import annotations

import json
import random
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("unicorn")

import daedalus_fp as fp  # noqa: E402
import fp64_corpus as corpus  # noqa: E402
import fp64_hardware as hardware  # noqa: E402
import oracle  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from iced_x86 import Decoder, Mnemonic  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
MASK64 = (1 << 64) - 1
FIXTURE = json.loads(
    (ROOT / "tests/vectors/fp64_hardware_v1.json").read_text(encoding="utf-8"))
ARITH = ("addsd", "subsd", "mulsd", "divsd", "maxsd", "minsd")
# nearest; up + DAZ; down + FTZ; zero + DAZ + FTZ; nearest with sticky flags set
MODES = (0x1F80, 0x5FC0, 0xBF80, 0xFFC0, 0x1FBF)
HIGH = 0xC0FFEE00DEADBE00                        # a marker for bits 64..127


def _asm(source: str, addr: int = oracle.BASE) -> bytes:
    encoded, _ = _KS.asm(source, addr=addr)
    return bytes(encoded)


def _gprs(**values: int) -> list[int]:
    result = [0] * 16
    for name, value in values.items():
        result[lifter.GPR_NAMES.index(name)] = value
    return result


def _low(xmm: int) -> int:
    return xmm & MASK64


def _xmm_state(pairs) -> list[int]:
    """xmm(2i) = a_i, xmm(2i+1) = b_i, each with a distinct nonzero high lane."""
    state = [0] * 16
    for index, (a, b) in enumerate(pairs):
        state[2 * index] = a | ((HIGH + 2 * index) << 64)
        state[2 * index + 1] = b | ((HIGH + 2 * index + 1) << 64)
    return state


def _fold(op: str, pairs, mxcsr: int):
    """The model's values and final MXCSR for the pairs executed in order."""
    values = []
    for a, b in pairs:
        value, flags = fp.compute(op, a, b, mxcsr)
        values.append(value)
        mxcsr |= flags
    return values, mxcsr


def _chunks(items, size):
    for start in range(0, len(items), size):
        chunk = list(items[start:start + size])
        yield start // size, chunk + [chunk[0]] * (size - len(chunk))


# ---------------------------------------------------------------------------
# Register forms over the special-value corpus
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("op", ARITH)
def test_arithmetic_register_forms_over_special_pairs(op: str) -> None:
    """Every pair of special values, eight instructions per function on
    eight distinct register pairs, rotating through the MXCSR modes."""
    code = _asm("; ".join(f"{op} xmm{2 * i}, xmm{2 * i + 1}" for i in range(8)))
    pairs = [(a, b) for a in corpus.SPECIALS for b in corpus.SPECIALS]
    for number, chunk in _chunks(pairs, 8):
        mxcsr = MODES[number % len(MODES)]
        state = _xmm_state(chunk)
        values, final = _fold(op, chunk, mxcsr)
        exempt = [2 * i for i, (a, b) in enumerate(chunk)
                  if fp.unicorn_divergence(op, a, b, mxcsr)]
        _unicorn, (_regs, _flags, xmm), _mxcsr = oracle.check_fp(
            code, xmm_init=state, mxcsr=mxcsr, expect_mxcsr=final,
            unicorn_exempt_xmm_low=exempt, optimize_flags=bool(number & 1))
        for index, value in enumerate(values):
            assert _low(xmm[2 * index]) == value, (op, chunk[index], hex(mxcsr))
            # the high lane of the destination and the whole source survive
            assert xmm[2 * index] >> 64 == HIGH + 2 * index
            assert xmm[2 * index + 1] == state[2 * index + 1]


@pytest.mark.parametrize("op", ("comisd", "ucomisd"))
def test_compare_register_forms_over_special_pairs(op: str) -> None:
    """Four compares per function, each read back through SETB/SETP/SETE,
    plus the final flags (SF and OF cleared by the last one)."""
    receivers = (("al", "bl", "cl"), ("dl", "sil", "dil"),
                 ("r8b", "r9b", "r10b"), ("r11b", "r12b", "r13b"))
    code = _asm("; ".join(
        f"{op} xmm{2 * i}, xmm{2 * i + 1}; setb {c}; setp {p}; sete {z}"
        for i, (c, p, z) in enumerate(receivers)))
    pairs = [(a, b) for a in corpus.SPECIALS for b in corpus.SPECIALS]
    names = lifter.GPR_NAMES
    wide = {"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi",
            "dil": "rdi", "r8b": "r8", "r9b": "r9", "r10b": "r10",
            "r11b": "r11", "r12b": "r12", "r13b": "r13"}
    for number, chunk in _chunks(pairs, 4):
        mxcsr = MODES[number % len(MODES)]
        state = _xmm_state(chunk)
        outcomes, final = _fold(op, chunk, mxcsr)
        _unicorn, (regs, flags, xmm), _mxcsr = oracle.check_fp(
            code, xmm_init=state, mxcsr=mxcsr, expect_mxcsr=final,
            optimize_flags=bool(number & 1))
        assert xmm == state, "a compare writes no XMM register"
        for (c, p, z), outcome in zip(receivers, outcomes):
            assert regs[names.index(wide[c])] == outcome & 1
            assert regs[names.index(wide[p])] == (outcome >> 2) & 1
            assert regs[names.index(wide[z])] == (outcome >> 6) & 1
        assert (flags["CF"], flags["PF"], flags["ZF"], flags["SF"], flags["OF"]) == (
            outcomes[-1] & 1, (outcomes[-1] >> 2) & 1, (outcomes[-1] >> 6) & 1, 0, 0)


def test_sqrtsd_over_the_special_values() -> None:
    code = _asm("; ".join(f"sqrtsd xmm{2 * i}, xmm{2 * i + 1}" for i in range(8)))
    values = list(corpus.SPECIALS)
    for number, chunk in _chunks([(corpus.d(7.0), v) for v in values], 8):
        mxcsr = MODES[number % len(MODES)]
        state = _xmm_state(chunk)
        results, final = _fold("sqrtsd", chunk, mxcsr)
        exempt = [2 * i for i, (a, b) in enumerate(chunk)
                  if fp.unicorn_divergence("sqrtsd", a, b, mxcsr)]
        _unicorn, (_regs, _flags, xmm), _mxcsr = oracle.check_fp(
            code, xmm_init=state, mxcsr=mxcsr, expect_mxcsr=final,
            unicorn_exempt_xmm_low=exempt)
        for index, value in enumerate(results):
            assert _low(xmm[2 * index]) == value
            assert xmm[2 * index] >> 64 == HIGH + 2 * index


@pytest.mark.parametrize("mxcsr", corpus.MODES)
@pytest.mark.parametrize("op", ARITH)
def test_every_mode_rounds_and_flags_as_the_model(op: str, mxcsr: int) -> None:
    """The pairs that separate the rounding rules, under all eighteen modes."""
    pairs = [(corpus.ONE, corpus.d(3.0)), (corpus.ONE_PLUS_ULP, corpus.MAX_DENORMAL),
             (corpus.MIN_NORMAL, corpus.d(0.5)), (corpus.MAX_FINITE, corpus.d(2.0)),
             (corpus.d(2.0 ** 53), corpus.ONE), (corpus.MIN_DENORMAL, corpus.ONE),
             (corpus.d(-1.0), corpus.d(3.0)), (corpus.MAX_FINITE, corpus.MAX_FINITE)]
    code = _asm("; ".join(f"{op} xmm{2 * i}, xmm{2 * i + 1}" for i in range(8)))
    values, final = _fold(op, pairs, mxcsr)
    exempt = [2 * i for i, (a, b) in enumerate(pairs)
              if fp.unicorn_divergence(op, a, b, mxcsr)]
    _unicorn, (_regs, _flags, xmm), _ = oracle.check_fp(
        code, xmm_init=_xmm_state(pairs), mxcsr=mxcsr, expect_mxcsr=final,
        unicorn_exempt_xmm_low=exempt)
    assert [_low(xmm[2 * i]) for i in range(8)] == values


# ---------------------------------------------------------------------------
# Hardware truth through the lifter
# ---------------------------------------------------------------------------

def _single(op: str, a: int, b: int) -> tuple[bytes, list[int], list[int]]:
    """One instruction, its GPR and XMM state. The result lands in xmm3 (or
    rax for CVTTSD2SI); flags follow a compare."""
    gprs, xmm = _gprs(rax=0xAAAAAAAAAAAAAAAA), [0] * 16
    xmm[3] = a | (HIGH << 64)
    xmm[9] = b | ((HIGH + 1) << 64)
    if op in corpus.BINARY_OPS or op == "sqrtsd":
        return _asm(f"{op} xmm3, xmm9"), gprs, xmm
    if op.startswith("cvttsd2si"):
        return _asm(f"cvttsd2si {'eax' if op.endswith('32') else 'rax'}, xmm9"), gprs, xmm
    gprs[lifter.GPR_NAMES.index("rsi")] = b
    return _asm(f"cvtsi2sd xmm3, {'esi' if op.endswith('32') else 'rsi'}"), gprs, xmm


def _lifted_result(op: str, a: int, b: int, mxcsr: int, **kwargs):
    """Run one lifted instruction; -> (value, final MXCSR, CF|PF<<2|ZF<<6|...)."""
    code, gprs, xmm = _single(op, a, b)
    exempt = [3] if fp.unicorn_divergence(op, a, b, mxcsr) else []
    _unicorn, (regs, flags, out), final = oracle.check_fp(
        code, gprs, xmm, mxcsr=mxcsr, unicorn_exempt_xmm_low=exempt, **kwargs)
    eflags = sum(flags[name] << bit for name, bit in oracle.FLAG_BIT.items())
    if op in corpus.COMPARES:
        return 0, final, eflags
    assert out[3] >> 64 == HIGH and out[9] == xmm[9]
    if op.startswith("cvttsd2si"):
        return regs[0], final, eflags
    return _low(out[3]), final, eflags


@pytest.mark.parametrize("name", sorted(corpus.NAMED))
def test_named_hardware_vectors_through_the_lifter(name: str) -> None:
    """The recorded CPU result for each rule case: value, complete final MXCSR
    and, for the compares, the flags."""
    op, a, b, mxcsr = corpus.NAMED[name]
    recorded = FIXTURE["named"][name]
    for optimize_flags in (True, False):
        value, final, eflags = _lifted_result(
            op, a, b, mxcsr, optimize_flags=optimize_flags)
        assert value == int(recorded["value"], 16)
        assert final == int(recorded["mxcsr_out"], 16)
        if op in corpus.COMPARES:
            assert eflags == int(recorded["eflags"], 16)
        else:
            assert eflags == 0, "FP arithmetic and conversions leave the flags alone"


@pytest.mark.skipif(not hardware.available(), reason="needs a real x64 CPU")
def test_random_single_instructions_match_the_live_cpu() -> None:
    rng = random.Random(0xF64C0DE)
    for _ in range(400):
        op = rng.choice(corpus.OPS)
        a, b = rng.choice(corpus.operands(op))
        mxcsr = rng.choice(corpus.MODES)
        value, mxcsr_out, eflags = hardware.run_one(op, a, b, mxcsr)
        lifted_value, final, lifted_eflags = _lifted_result(op, a, b, mxcsr)
        assert (lifted_value, final) == (value, mxcsr_out), (op, hex(a), hex(b), hex(mxcsr))
        if op in corpus.COMPARES:
            assert lifted_eflags == eflags


@pytest.mark.skipif(not hardware.available(), reason="needs a real x64 CPU")
@pytest.mark.parametrize("raw,instruction", [
    ("66f20f58c1", "addsd"),      # operand-size prefix before the F2: ignored
    ("f3f20f58c1", "addsd"),      # the LAST of F3/F2 selects the instruction
    ("f2480f58c1", "addsd"),      # REX.W changes nothing
    ("2ef20f59c1", "mulsd"),      # a segment prefix on a register form
    ("f2660f5ec1", "divsd"),
])
def test_redundant_prefix_encodings_lift_as_the_cpu_executes_them(raw, instruction) -> None:
    """Unicorn decodes these differently from a real CPU (it gives 66 priority
    over F2), so the CPU itself is the witness: iced's reading of the bytes,
    which the lifter follows, is what the processor does."""
    code = bytes.fromhex(raw)
    decoded = next(iter(Decoder(64, code)))
    assert decoded.mnemonic == getattr(Mnemonic, instruction.upper())
    for a, b in ((corpus.d(1.5), corpus.d(2.25)), (corpus.QNAN_PAYLOAD, corpus.NEG_QNAN),
                 (corpus.ONE, corpus.d(3.0)), (corpus.MIN_NORMAL, corpus.d(0.5))):
        for mxcsr in (0x1F80, 0x7F80, 0x9FC0):
            want = hardware.run_one("raw:" + raw, a, b, mxcsr)
            assert want[:2] == hardware.run_one(instruction, a, b, mxcsr)[:2]
            xmm = [0] * 16
            xmm[0], xmm[1] = a | (HIGH << 64), b
            _regs, _flags, _mem, out, final = oracle.run_daedalus_fp(
                code, xmm_init=xmm, mxcsr=mxcsr)
            assert (_low(out[0]), final) == want[:2]
            assert out[0] >> 64 == HIGH


def test_f2_f3_order_selects_scalar_single_which_stays_refused() -> None:
    assert next(iter(Decoder(64, bytes.fromhex("f2f30f58c1")))).mnemonic == Mnemonic.ADDSS
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(bytes.fromhex("f2f30f58c1"))


# ---------------------------------------------------------------------------
# The three Unicorn corners
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,corner", [
    ("exact_tiny_flushed", "ftz-tiny"),
    ("inexact_tiny_flushed_negative", "ftz-tiny"),
    ("max_daz_returns_zero_for_denormal", "minmax-daz"),
    ("max_daz_nan_returns_converted_second", "minmax-daz"),
])
def test_unicorn_corner_is_excluded_exactly_and_pinned_to_hardware(name, corner) -> None:
    op, a, b, mxcsr = corpus.NAMED[name]
    assert fp.unicorn_divergence(op, a, b, mxcsr) == corner
    code, gprs, xmm = _single(op, a, b)
    # Without the exemption the oracle fails: Unicorn really is wrong here.
    with pytest.raises(AssertionError, match="xmm3 mismatch"):
        oracle.check_fp(code, gprs, xmm, mxcsr=mxcsr)
    (_ur, _uf, unicorn_xmm), (_dr, _df, lifted_xmm), final = oracle.check_fp(
        code, gprs, xmm, mxcsr=mxcsr, unicorn_exempt_xmm_low=[3])
    recorded = FIXTURE["named"][name]
    assert _low(lifted_xmm[3]) == int(recorded["value"], 16) != _low(unicorn_xmm[3])
    assert final == int(recorded["mxcsr_out"], 16)


def test_two_nan_corner_is_only_the_pairs_where_unicorn_picks_the_second() -> None:
    nans = corpus.QNANS + corpus.SNANS
    differing = 0
    for op in ("addsd", "subsd", "mulsd", "divsd"):
        for a in nans:
            for b in nans:
                code, gprs, xmm = _single(op, a, b)
                corner = fp.unicorn_divergence(op, a, b, 0x1F80)
                (_ur, _uf, ux), (_dr, _df, dx), final = oracle.check_fp(
                    code, gprs, xmm, mxcsr=0x1F80,
                    unicorn_exempt_xmm_low=[3] if corner else [])
                # SSE: the first operand, quieted; #I iff either is signalling.
                assert _low(dx[3]) == a | fp.QUIET
                assert final == 0x1F80 | (
                    fp.IE if fp.is_snan(a) or fp.is_snan(b) else 0)
                assert (corner == "two-nan") == (_low(ux[3]) != _low(dx[3]))
                differing += corner is not None
    assert 0 < differing < 4 * len(nans) ** 2, "a real corner, not the whole class"


def test_ordinary_cases_are_not_exempted() -> None:
    rng = random.Random(7)
    for _ in range(500):
        op = rng.choice(ARITH + ("sqrtsd",))
        a, b = rng.choice(corpus.BINARY_PAIRS[-2000:])
        if not (fp.is_nan(a) or fp.is_nan(b)):
            assert fp.unicorn_divergence(op, a, b, 0x1F80) is None
            assert fp.unicorn_divergence(op, a, b, 0x7F80) is None


# ---------------------------------------------------------------------------
# Aliasing, lanes, registers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("instruction,op", [
    ("addsd xmm3, xmm3", "addsd"), ("subsd xmm15, xmm15", "subsd"),
    ("mulsd xmm0, xmm0", "mulsd"), ("divsd xmm8, xmm8", "divsd"),
    ("maxsd xmm2, xmm2", "maxsd"), ("minsd xmm7, xmm7", "minsd"),
    ("sqrtsd xmm5, xmm5", "sqrtsd"),
])
def test_source_aliasing_destination(instruction: str, op: str) -> None:
    register = int(instruction.split("xmm")[1].split(",")[0])
    for value in (corpus.d(3.0), corpus.d(-0.1), corpus.INF, corpus.SNAN,
                  corpus.MIN_DENORMAL, corpus.NEG_ZERO, corpus.MAX_FINITE):
        for mxcsr in (0x1F80, 0x5F80):
            xmm = [0] * 16
            xmm[register] = value | (HIGH << 64)
            want, flags = fp.compute(op, value, value, mxcsr)
            _u, (_r, _f, out), _m = oracle.check_fp(
                _asm(instruction), xmm_init=xmm, mxcsr=mxcsr,
                expect_mxcsr=mxcsr | flags)
            assert out[register] == want | (HIGH << 64)


def test_compare_of_a_register_with_itself() -> None:
    for value, outcome, flags in ((corpus.ONE, fp.COMI_EQUAL, 0),
                                  (corpus.QNAN, fp.COMI_UNORDERED, fp.IE),
                                  (corpus.MIN_DENORMAL, fp.COMI_EQUAL, fp.DE)):
        xmm = [0] * 16
        xmm[1] = value
        _u, (regs, _f, _x), _m = oracle.check_fp(
            _asm("comisd xmm1, xmm1; sete al; setp ah"), xmm_init=xmm,
            expect_mxcsr=0x1F80 | flags)
        assert regs[0] == ((outcome >> 6) & 1) | (((outcome >> 2) & 1) << 8)


@pytest.mark.parametrize("destination", range(16))
def test_every_register_as_destination_and_source(destination: int) -> None:
    source = 15 - destination if destination != 15 - destination else 0
    xmm = [(0x1111 * (i + 1)) << 64 | corpus.d(float(i + 2)) for i in range(16)]
    code = _asm(f"divsd xmm{destination}, xmm{source}; "
                f"comisd xmm{source}, xmm{destination}; seta al")
    _u, (regs, _f, out), _m = oracle.check_fp(code, xmm_init=xmm, mxcsr=0x3F80)
    want, _ = fp.compute("divsd", _low(xmm[destination]), _low(xmm[source]), 0x3F80)
    assert out[destination] == want | (xmm[destination] >> 64 << 64)
    assert all(out[i] == xmm[i] for i in range(16) if i != destination)


def test_sqrtsd_takes_the_source_and_keeps_the_destination_high_lane() -> None:
    xmm = [0] * 16
    xmm[4] = corpus.d(123.0) | (HIGH << 64)       # destination's old low: unused
    xmm[11] = corpus.d(2.25) | (0x7777 << 64)
    _u, (_r, _f, out), _m = oracle.check_fp(
        _asm("sqrtsd xmm4, xmm11"), xmm_init=xmm, expect_mxcsr=0x1F80)
    assert out[4] == corpus.d(1.5) | (HIGH << 64)


# ---------------------------------------------------------------------------
# Memory operands
# ---------------------------------------------------------------------------

def _memory_with(offset: int, value: int, size: int = 256) -> bytearray:
    memory = bytearray((index * 31 + 5) & 0xFF for index in range(size))
    struct.pack_into("<Q", memory, offset, value)
    return memory


@pytest.mark.parametrize("op", ARITH + ("sqrtsd", "comisd", "ucomisd"))
@pytest.mark.parametrize("operand,registers,offset", [
    ("[rbx + 0x18]", dict(rbx=oracle.MEM_BASE), 0x18),
    ("[rbx + rcx*8 + 0x10]", dict(rbx=oracle.MEM_BASE, rcx=5), 0x38),
    ("[r13 + r14*2 - 8]", dict(r13=oracle.MEM_BASE + 0x40, r14=0x14), 0x60),
    ("[rax]", dict(rax=oracle.MEM_BASE + 0x80), 0x80),
])
def test_memory_source_forms(op, operand, registers, offset) -> None:
    for a, b in ((corpus.d(7.5), corpus.d(-2.0)), (corpus.QNAN_PAYLOAD, corpus.SNAN),
                 (corpus.ZERO, corpus.NEG_ZERO), (corpus.ONE, corpus.d(3.0))):
        memory = _memory_with(offset, b)
        xmm = [0] * 16
        xmm[6] = a | (HIGH << 64)
        mxcsr = 0x7F80
        suffix = "; seta dl; setp dh" if op in corpus.COMPARES else ""
        value, flags = fp.compute(op, a, b, mxcsr)
        exempt = [6] if fp.unicorn_divergence(op, a, b, mxcsr) else []
        _u, (regs, _f, out), _m = oracle.check_fp(
            _asm(f"{op} xmm6, qword ptr {operand}{suffix}"),
            _gprs(**registers), xmm, mem=memory, mxcsr=mxcsr,
            expect_mxcsr=mxcsr | flags, unicorn_exempt_xmm_low=exempt)
        if op in corpus.COMPARES:
            assert out[6] == xmm[6]
            above = int(value == fp.COMI_GREATER)
            assert regs[2] == above | (((value >> 2) & 1) << 8)
        else:
            assert out[6] == value | (HIGH << 64)


def test_stack_relative_memory_operands() -> None:
    base = oracle.STACK - 0x800
    memory = _memory_with(0x120, corpus.d(0.75), size=0x400)
    struct.pack_into("<Q", memory, 0x128, corpus.d(4.0))
    xmm = [0] * 16
    xmm[0] = corpus.d(3.0)
    code = _asm("mulsd xmm0, qword ptr [rsp + 0x20]; "
                "divsd xmm0, qword ptr [rsp + 0x28]; "
                "comisd xmm0, qword ptr [rsp + 0x20]; setb al")
    _u, (regs, _f, out), _m = oracle.check_fp(
        code, _gprs(rsp=base + 0x100), xmm, mem=memory, mem_base=base,
        expect_mxcsr=0x1F80)
    assert _low(out[0]) == corpus.d(0.5625) and regs[0] == 1


@pytest.mark.parametrize("op", ("addsd", "divsd", "comisd", "sqrtsd", "maxsd"))
@pytest.mark.parametrize("image_base", [0, 0x140000000, 0x00007FF640000000])
def test_rip_relative_constant_under_a_relocated_image(op: str, image_base: int) -> None:
    code_rva, data_rva = 0x1000, 0x3000
    probe = _asm(f"{op} xmm2, qword ptr [rip]")
    displacement = data_rva - (code_rva + len(probe))
    code = _asm(f"{op} xmm2, qword ptr [rip + {displacement}]", addr=code_rva)
    assert len(code) == len(probe)
    xmm = [0] * 16
    xmm[2] = corpus.d(10.0) | (HIGH << 64)
    value, flags = fp.compute(op, corpus.d(10.0), corpus.d(3.0), 0x5F80)
    _u, (_r, lifted_flags, out), _m = oracle.check_fp(
        code, xmm_init=xmm, mem=struct.pack("<Q", corpus.d(3.0)),
        mem_base=image_base + data_rva, lift_base=code_rva, image_base=image_base,
        code_base=image_base + code_rva, mxcsr=0x5F80, expect_mxcsr=0x5F80 | flags)
    if op == "comisd":
        assert (lifted_flags["CF"], lifted_flags["ZF"], lifted_flags["PF"]) == (0, 0, 0)
    else:
        assert out[2] == value | (HIGH << 64)


def test_eip_relative_operand_truncates_like_the_cpu() -> None:
    """An address-size override makes the operand EIP-relative (the sum is
    truncated to 32 bits). It goes through the same address path as every
    other lifted memory operand, so it is accepted, and exact."""
    code_rva, data_rva, image_base = 0x1000, 0x3000, 0x10000
    probe = bytes.fromhex("67f20f580500000000")          # addsd xmm0, [eip+0]
    displacement = data_rva - (code_rva + len(probe))
    code = probe[:5] + struct.pack("<i", displacement)
    decoded = next(iter(Decoder(64, code, ip=code_rva)))
    assert decoded.mnemonic == Mnemonic.ADDSD and decoded.is_ip_rel_memory_operand
    xmm = [corpus.d(1.25)] + [0] * 15
    _u, (_r, _f, out), _m = oracle.check_fp(
        code, xmm_init=xmm, mem=struct.pack("<Q", corpus.d(2.5)),
        mem_base=image_base + data_rva, lift_base=code_rva, image_base=image_base,
        code_base=image_base + code_rva, expect_mxcsr=0x1F80)
    assert out[0] == corpus.d(3.75)


def test_gs_relative_memory_operand() -> None:
    teb = oracle.MEM_BASE
    memory = _memory_with(0x58, corpus.d(8.0))
    xmm = [corpus.d(2.0)] + [0] * 15
    # MSVC's absolute `gs:[disp32]` encoding (SIB, no base, no index).
    code = bytes.fromhex("65f20f59042558000000")       # mulsd xmm0, gs:[0x58]
    decoded = next(iter(Decoder(64, code)))
    assert decoded.mnemonic == Mnemonic.MULSD and not decoded.is_ip_rel_memory_operand
    _u, (_r, _f, out), _m = oracle.check_fp(
        code, xmm_init=xmm, mem=memory, gs_base=teb, expect_mxcsr=0x1F80)
    assert out[0] == corpus.d(16.0)


_EDGE_FILLER = bytes.fromhex("1122334455667788")
_EDGE_VALUE = 0x400921FB54442D18            # pi; as an int64 it is inexact
_EDGE_FORMS = [(f"{op} xmm3, qword ptr", op, 8)
               for op in ARITH + ("sqrtsd", "comisd", "ucomisd")] + [
    ("cvttsd2si eax, qword ptr", "cvttsd2si32", 8),
    ("cvttsd2si rax, qword ptr", "cvttsd2si64", 8),
    ("cvtsi2sd xmm3, qword ptr", "cvtsi2sd64", 8),
    ("cvtsi2sd xmm3, dword ptr", "cvtsi2sd32", 4),
]


@pytest.mark.parametrize("form,model,width", _EDGE_FORMS,
                         ids=[form for form, _model, _width in _EDGE_FORMS])
def test_memory_operand_in_the_last_bytes_of_memory_is_read_at_its_own_width(
        form: str, model: str, width: int) -> None:
    """The operand is the final `width` bytes of the mapped region, as a
    constant can be the last thing before an unmapped page. The CPU reads
    exactly that many bytes there, so a lifted load that is any wider faults
    where the original does not (the value alone cannot show it: the 32-bit
    conversion masks its source). The reference VM bounds every access to the
    region; the control one byte further proves the bound is the region's
    end."""
    from daedalus_ref import DaedalusError

    memory = _EDGE_FILLER + struct.pack("<Q", _EDGE_VALUE)
    offset = len(memory) - width
    xmm = [0] * 16
    xmm[3] = corpus.d(10.0) | (HIGH << 64)
    mxcsr = 0x5F80
    if model == "cvtsi2sd32":
        value, flags = fp.cvtsi2sd32(_EDGE_VALUE >> 32), 0
        assert value == corpus.d(float(0x400921FB))
    else:
        value, flags = fp.compute(model, corpus.d(10.0), _EDGE_VALUE, mxcsr)
    exempt = [3] if fp.unicorn_divergence(model, corpus.d(10.0), _EDGE_VALUE, mxcsr) else []
    init = _gprs(rdi=oracle.MEM_BASE, rax=MASK64)
    _u, (regs, lifted_flags, out), _m = oracle.check_fp(
        _asm(f"{form} [rdi + {offset}]"), init, xmm, mem=bytearray(memory),
        mxcsr=mxcsr, expect_mxcsr=mxcsr | flags, unicorn_exempt_xmm_low=exempt)
    if model in corpus.COMPARES:
        assert out == xmm
        assert (lifted_flags["CF"], lifted_flags["PF"], lifted_flags["ZF"]) == (
            value & 1, (value >> 2) & 1, (value >> 6) & 1)
    elif model.startswith("cvttsd2si"):
        assert regs[0] == value and out == xmm
    else:
        assert out[3] == value | (HIGH << 64)

    with pytest.raises(DaedalusError, match="mem OOB"):
        oracle.check_fp(_asm(f"{form} [rdi + {offset + 1}]"), init, xmm,
                        mem=bytearray(memory), mxcsr=mxcsr)


def test_faulting_memory_operand_commits_nothing() -> None:
    """The load faults before the f64 opcode runs: no register, no XMM lane
    and no MXCSR flag changes."""
    import daedalus_asm
    from daedalus_ref import DaedalusError, RefVM

    for source in ("divsd xmm0, qword ptr [rbx]", "comisd xmm0, qword ptr [rbx]",
                   "cvttsd2si rax, qword ptr [rbx]", "cvtsi2sd xmm0, qword ptr [rbx]",
                   "cvtsi2sd xmm0, dword ptr [rbx]", "sqrtsd xmm0, qword ptr [rbx]"):
        blob = daedalus_asm.assemble(lifter.lift_function(_asm(source)))
        data_size = struct.unpack_from("<H", blob, 0)[0]
        vm = RefVM(blob[2 + data_size:], blob[2:2 + data_size], args=[],
                   mem=bytes(64), mem_base=oracle.MEM_BASE)
        vm.locals[24:32] = (0xDEAD0000).to_bytes(8, "little")          # rbx
        vm.locals[0:8] = (0x1234).to_bytes(8, "little")                # rax
        vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] = bytes(range(16))
        vm.mxcsr = 0x1F80
        with pytest.raises(DaedalusError):
            vm.run()
        assert vm.locals[0:8] == (0x1234).to_bytes(8, "little")
        assert vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] == bytes(range(16))
        assert vm.mxcsr == 0x1F80
        published = int.from_bytes(
            vm.locals[lifter.GUEST_RIP:lifter.GUEST_RIP + 8], "little")
        assert published == oracle.BASE, "the faulting instruction's RVA is published"


# ---------------------------------------------------------------------------
# Flags: consumers, clearing, survival, liveness
# ---------------------------------------------------------------------------

_ORDERINGS = {
    "greater": (corpus.d(2.5), corpus.ONE),
    "less": (corpus.d(-2.0), corpus.ONE),
    "equal": (corpus.NEG_ZERO, corpus.ZERO),
    "unordered": (corpus.ONE, corpus.QNAN),
}
_CONDITIONS = ("a", "ae", "b", "be", "e", "ne", "p", "np", "s", "ns", "o", "no",
               "l", "ge", "le", "g")


@pytest.mark.parametrize("ordering", sorted(_ORDERINGS))
@pytest.mark.parametrize("op", ("comisd", "ucomisd"))
@pytest.mark.parametrize("optimize_flags", [True, False])
def test_compare_flags_drive_jcc_setcc_and_cmovcc(op, ordering, optimize_flags) -> None:
    a, b = _ORDERINGS[ordering]
    xmm = [0] * 16
    xmm[0], xmm[1] = a, b
    for condition in _CONDITIONS:
        init = _gprs(rax=0x11, rbx=0x22, rcx=0x33, rdx=0x44, rsi=0x55)
        # jcc
        oracle.check_fp(
            _asm(f"{op} xmm0, xmm1; j{condition} taken; mov eax, 1; jmp done; "
                 "taken: mov eax, 2; done: nop"),
            init, xmm, optimize_flags=optimize_flags)
        # setcc and cmovcc, with a flag-neutral instruction in between
        oracle.check_fp(
            _asm(f"{op} xmm0, xmm1; movaps xmm5, xmm0; lea rsi, [rsi + 4]; "
                 f"set{condition} bl; cmov{condition} rcx, rdx"),
            init, xmm, optimize_flags=optimize_flags)


@pytest.mark.parametrize("op", ("comisd", "ucomisd"))
@pytest.mark.parametrize("optimize_flags", [True, False])
def test_compare_clears_sf_and_of_left_by_integer_arithmetic(op, optimize_flags) -> None:
    """Straight-line code. With optimize_flags=False the ADD stores SF=OF=1
    and the compare has to clear them. With optimize_flags=True the compare
    kills all five flags, so the ADD stores none and both locals still hold
    their initial zero: that variant only proves the consumers agree with
    Unicorn. The clear itself is proven on the optimized path by
    test_compare_overwrites_flags_that_stay_live_across_a_join."""
    xmm = [0] * 16
    xmm[0], xmm[1] = corpus.d(2.0), corpus.ONE
    code = _asm(
        # 0x7fffffff + 1 sets OF and SF; the compare must clear both.
        f"mov eax, 0x7fffffff; add eax, 1; {op} xmm0, xmm1; "
        "seto bl; sets cl; setl dl; setg sil; jl wrong; mov edi, 7; wrong: nop")
    _u, (regs, flags, _x), _m = oracle.check_fp(
        code, xmm_init=xmm, optimize_flags=optimize_flags)
    names = lifter.GPR_NAMES
    assert regs[names.index("rbx")] == 0 and regs[names.index("rcx")] == 0
    assert regs[names.index("rdx")] == 0 and regs[names.index("rsi")] == 1
    assert regs[names.index("rdi")] == 7
    assert flags["OF"] == 0 and flags["SF"] == 0


# An integer prefix and the flags it leaves. Between them every modeled flag
# is 1 at least once, so each one has to be overwritten by a compare.
_INTEGER_PREFIXES = (
    ("mov eax, 0x7fffffff; add eax, 1",
     {"CF": 0, "PF": 1, "ZF": 0, "SF": 1, "OF": 1}),
    ("mov eax, 0x80000000; add eax, 0x80000000",
     {"CF": 1, "PF": 1, "ZF": 1, "SF": 0, "OF": 1}),
)
# What COMISD/UCOMISD leave for each ordering; SF and OF are always cleared.
_COMPARE_FLAGS = {
    "greater": {"CF": 0, "PF": 0, "ZF": 0, "SF": 0, "OF": 0},
    "less": {"CF": 1, "PF": 0, "ZF": 0, "SF": 0, "OF": 0},
    "equal": {"CF": 0, "PF": 0, "ZF": 1, "SF": 0, "OF": 0},
    "unordered": {"CF": 1, "PF": 1, "ZF": 1, "SF": 0, "OF": 0},
}
# Code after the join -> the SF/OF subset it keeps live across the compare.
# A fall-through exit keeps every flag live; a trailing XOR kills them, which
# leaves exactly the flags the readers before it name.
_SETCC_READERS = "seto bl; sets cl; setl dl; setg sil; jl less; mov edi, 7; less: nop"
_JOIN_READERS = (
    ("nop", {"SF", "OF"}),
    (_SETCC_READERS, {"SF", "OF"}),
    ("jl wrong; seto bl; sets cl; mov edi, 7; wrong: nop", {"SF", "OF"}),
    ("sets cl; xor r11d, r11d", {"SF"}),
    ("seto bl; xor r11d, r11d", {"OF"}),
    ("cmovs rcx, rdx; cmovo rbx, rdx; cmovl rsi, rdx; cmovg rdi, rdx; "
     "xor r11d, r11d", {"SF", "OF"}),
    ("jge fine; mov edi, 9; fine: xor r11d, r11d", {"SF", "OF"}),
    ("seta bl; setp cl; sete dl; xor r11d, r11d", set()),
)


_NEGATED = {"ne": "e", "ae": "b", "ns": "s", "no": "o", "np": "p", "a": "be",
            "ge": "l", "g": "le"}


def _condition_holds(condition: str, f: dict) -> bool:
    if condition in _NEGATED:
        return not _condition_holds(_NEGATED[condition], f)
    return bool({
        "e": f["ZF"], "b": f["CF"], "s": f["SF"], "o": f["OF"], "p": f["PF"],
        "be": f["CF"] | f["ZF"], "l": f["SF"] ^ f["OF"],
        "le": f["ZF"] | (f["SF"] ^ f["OF"]),
    }[condition])


@pytest.mark.parametrize("op", ("comisd", "ucomisd"))
@pytest.mark.parametrize("optimize_flags", [True, False])
def test_compare_overwrites_flags_that_stay_live_across_a_join(
        op, optimize_flags) -> None:
    """A branch around the compare keeps the integer instruction's flags live
    into it, so the optimized flag path really stores them (SF and OF as 1)
    before the compare runs and has to clear them. Without the bypass the
    compare kills them, nothing is stored, and a missing clear is invisible.
    Both directions of the bypass run: taken, the integer flags must survive;
    not taken, the compare's must replace all five."""
    names = lifter.GPR_NAMES
    init = _gprs(rbx=0x22, rcx=0x33, rdx=0x44, rsi=0x55, rdi=0x66)
    ran = {True: 0, False: 0}
    for ordering, (a, b) in sorted(_ORDERINGS.items()):
        xmm = [0] * 16
        xmm[0], xmm[1] = a, b
        for prefix, integer_flags in _INTEGER_PREFIXES:
            for bypass in _CONDITIONS:
                taken = _condition_holds(bypass, integer_flags)
                expected = integer_flags if taken else _COMPARE_FLAGS[ordering]
                for readers, across in _JOIN_READERS:
                    code = _asm(f"{prefix}; j{bypass} join; {op} xmm0, xmm1; "
                                f"join: {readers}")
                    instructions = lifter._decode_exact(code, oracle.BASE)
                    integer, compare = instructions[1], instructions[3]
                    assert compare.mnemonic in (Mnemonic.COMISD, Mnemonic.UCOMISD)
                    live = lifter._compute_flag_liveness(
                        instructions, oracle.BASE, oracle.BASE + len(code))
                    # Not vacuous: what the compare must clear is exactly what
                    # the integer instruction is made to store.
                    assert live[compare.ip] & {"SF", "OF"} == across
                    assert live[integer.ip] >= across
                    _u, (regs, flags, _x), _m = oracle.check_fp(
                        code, init, xmm, optimize_flags=optimize_flags)
                    ran[taken] += 1
                    if not readers.endswith("xor r11d, r11d"):
                        assert flags == expected, (ordering, prefix, bypass)
                    if readers is _SETCC_READERS:
                        signed_less = expected["SF"] ^ expected["OF"]
                        assert regs[names.index("rbx")] == expected["OF"]
                        assert regs[names.index("rcx")] == expected["SF"]
                        assert regs[names.index("rdx")] == signed_less
                        assert regs[names.index("rsi")] == int(
                            not expected["ZF"] and not signed_less)
                        assert regs[names.index("rdi")] == (0x66 if signed_less else 7)
    assert ran[True] and ran[False]


@pytest.mark.parametrize("optimize_flags", [True, False])
def test_flags_survive_arithmetic_and_conversions(optimize_flags: bool) -> None:
    """Only the compares write flags. Integer flags and compare flags both
    pass untouched through every other scalar-double instruction."""
    xmm = [0] * 16
    xmm[0], xmm[1], xmm[2] = corpus.d(9.0), corpus.d(2.0), corpus.d(4.0)
    middle = ("mulsd xmm2, xmm1; divsd xmm2, xmm0; addsd xmm2, xmm2; "
              "subsd xmm2, xmm1; maxsd xmm2, xmm1; minsd xmm2, xmm0; "
              "sqrtsd xmm3, xmm2; cvtsi2sd xmm4, rdx; cvtsi2sd xmm6, edx; "
              "cvttsd2si r9, xmm0; cvttsd2si r10d, xmm1; xorps xmm7, xmm7")
    for prefix in ("comisd xmm0, xmm1", "comisd xmm1, xmm0", "ucomisd xmm0, xmm0",
                   "mov eax, 0x7fffffff; add eax, 1", "cmp rdx, rdx", "sub edx, 9"):
        code = _asm(f"{prefix}; {middle}; seta al; setb bl; sete cl; seto sil; "
                    "sets dil; ja above; mov r8d, 1; above: nop")
        oracle.check_fp(code, _gprs(rdx=5), xmm, optimize_flags=optimize_flags)


def test_compare_runs_even_when_no_flag_is_live() -> None:
    """A second compare kills every flag of the first, so the first writes no
    flag local. It must still execute: it raises #I into MXCSR."""
    xmm = [0] * 16
    xmm[0], xmm[1], xmm[2] = corpus.ONE, corpus.QNAN, corpus.MIN_DENORMAL
    code = _asm("comisd xmm0, xmm1; comisd xmm2, xmm0; seta al")
    text = lifter.lift_function(code)
    first = text.split("L_%X:" % (oracle.BASE + 4))[0]
    assert "f64comi" in first
    for flag_local in (lifter.CF, lifter.PF, lifter.ZF, lifter.SF, lifter.OF):
        assert f"local_addr {flag_local}\n" not in first, "dead flags are not stored"
    oracle.check_fp(code, xmm_init=xmm, expect_mxcsr=0x1F80 | fp.IE | fp.DE)


def test_compare_kills_all_five_flags_for_liveness() -> None:
    code = _asm("add eax, ebx; comisd xmm0, xmm1; seta cl")
    instructions = lifter._decode_exact(code, oracle.BASE)
    live = lifter._compute_flag_liveness(
        instructions, oracle.BASE, oracle.BASE + len(code))
    assert live[instructions[0].ip] == set(), "the ADD's flags are dead"
    assert live[instructions[1].ip] >= {"CF", "ZF"}


def test_status_flags_accumulate_across_a_function() -> None:
    xmm = [0] * 16
    xmm[0], xmm[1], xmm[2], xmm[3] = (
        corpus.ONE, corpus.d(3.0), corpus.MIN_DENORMAL, corpus.ZERO)
    code = _asm("divsd xmm0, xmm1; addsd xmm0, xmm2; divsd xmm1, xmm3; "
                "comisd xmm0, xmm4; cvttsd2si eax, xmm1")
    xmm[4] = corpus.QNAN
    _u, _d, final = oracle.check_fp(code, xmm_init=xmm, mxcsr=0x3F80)
    assert final == 0x3F80 | fp.PE | fp.DE | fp.ZE | fp.IE


# ---------------------------------------------------------------------------
# Conversions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", corpus.INT_VALUES + (
    0x7FFFFFFFFFFFFFFF, 0x8000000000000001, 0x0123456789ABCDEF))
def test_cvtsi2sd_from_every_source_form(value: int) -> None:
    memory = _memory_with(0x20, value)
    for mxcsr in (0x1F80, 0x3F80, 0x5F80, 0x7F80):
        wide, wide_flags = fp.compute("cvtsi2sd64", 0, value, mxcsr)
        narrow = fp.cvtsi2sd32(value)
        xmm = [(HIGH + i) << 64 | corpus.d(99.0) for i in range(16)]
        code = _asm("cvtsi2sd xmm0, rsi; cvtsi2sd xmm9, esi; "
                    "cvtsi2sd xmm2, qword ptr [rbx + 0x20]; "
                    "cvtsi2sd xmm13, dword ptr [rbx + 0x20]")
        _u, (regs, _f, out), _m = oracle.check_fp(
            code, _gprs(rsi=value, rbx=oracle.MEM_BASE), xmm, mem=memory,
            mxcsr=mxcsr, expect_mxcsr=mxcsr | wide_flags)
        assert out[0] == wide | (HIGH << 64) and out[2] == wide | ((HIGH + 2) << 64)
        assert out[9] == narrow | ((HIGH + 9) << 64)
        assert out[13] == narrow | ((HIGH + 13) << 64)
        assert regs[lifter.GPR_NAMES.index("rsi")] == value


def test_cvtsi2sd_from_32_bits_ignores_mxcsr_and_the_upper_half() -> None:
    xmm = [0] * 16
    for mxcsr in corpus.MODES:
        _u, (_r, _f, out), _m = oracle.check_fp(
            _asm("cvtsi2sd xmm1, eax"), _gprs(rax=0xDEADBEEF80000001), xmm,
            mxcsr=mxcsr, expect_mxcsr=mxcsr)
        assert out[1] == corpus.d(-2147483647.0)


@pytest.mark.parametrize("value", corpus.SPECIALS)
def test_cvttsd2si_into_32_and_64_bit_registers(value: int) -> None:
    memory = _memory_with(0x30, value)
    xmm = [0] * 16
    xmm[7] = value | (HIGH << 64)
    for mxcsr in (0x1F80, 0x7FC0):
        narrow, narrow_flags = fp.compute("cvttsd2si32", 0, value, mxcsr)
        wide, wide_flags = fp.compute("cvttsd2si64", 0, value, mxcsr)
        code = _asm("cvttsd2si eax, xmm7; cvttsd2si rcx, xmm7; "
                    "cvttsd2si r8d, qword ptr [rbx + 0x30]; "
                    "cvttsd2si r15, qword ptr [rbx + 0x30]")
        init = _gprs(rax=MASK64, rcx=MASK64, r8=MASK64, r15=MASK64,
                     rbx=oracle.MEM_BASE)
        _u, (regs, _f, out), _m = oracle.check_fp(
            code, init, xmm, mem=memory, mxcsr=mxcsr,
            expect_mxcsr=mxcsr | narrow_flags | wide_flags)
        names = lifter.GPR_NAMES
        # the 32-bit form zero-extends into the whole register
        assert regs[names.index("rax")] == narrow < 1 << 32
        assert regs[names.index("r8")] == narrow
        assert regs[names.index("rcx")] == wide and regs[names.index("r15")] == wide
        assert out == xmm


def test_cvttsd2si_indefinite_values() -> None:
    for value in (corpus.QNAN, corpus.SNAN, corpus.INF, corpus.NEG_INF,
                  corpus.d(2147483648.0), corpus.d(-2147483649.0), corpus.d(1e300)):
        xmm = [value] + [0] * 15
        _u, (regs, _f, _x), final = oracle.check_fp(
            _asm("cvttsd2si eax, xmm0"), _gprs(rax=MASK64), xmm)
        assert regs[0] == 0x80000000 and final == 0x1F80 | fp.IE
    for value in (corpus.QNAN, corpus.INF, corpus.d(2.0 ** 63), corpus.d(-1e300)):
        xmm = [value] + [0] * 15
        _u, (regs, _f, _x), final = oracle.check_fp(
            _asm("cvttsd2si rax, xmm0"), xmm_init=xmm)
        assert regs[0] == 1 << 63 and final == 0x1F80 | fp.IE


# ---------------------------------------------------------------------------
# Whole functions and the randomized sweep
# ---------------------------------------------------------------------------

def test_loop_with_compare_and_branch() -> None:
    """Sum 0.5 until it exceeds a bound: a compare feeding a backward JB."""
    xmm = [0] * 16
    xmm[0], xmm[1], xmm[2] = corpus.ZERO, corpus.d(0.5), corpus.d(3.25)
    code = _asm("xor eax, eax; again: addsd xmm0, xmm1; inc eax; "
                "comisd xmm0, xmm2; jb again; cvttsd2si ecx, xmm0")
    _u, (regs, _f, out), _m = oracle.check_fp(code, xmm_init=xmm, expect_mxcsr=0x1FA0)
    assert regs[0] == 7 and regs[1] == 3 and _low(out[0]) == corpus.d(3.5)


def test_nan_check_idiom_with_parity_branch() -> None:
    code = _asm("ucomisd xmm0, xmm0; jp is_nan; mov eax, 1; jmp done; "
                "is_nan: mov eax, 2; done: nop")
    for value, want in ((corpus.ONE, 1), (corpus.QNAN_PAYLOAD, 2), (corpus.INF, 1)):
        _u, (regs, _f, _x), _m = oracle.check_fp(code, xmm_init=[value] + [0] * 15)
        assert regs[0] == want


def _random_instruction(rng: random.Random):
    """-> (source text, op, destination register, source register or None)."""
    kind = rng.randrange(10)
    destination, source = rng.randrange(16), rng.randrange(16)
    if kind < 6:
        op = rng.choice(ARITH)
        return f"{op} xmm{destination}, xmm{source}", op, destination, source
    if kind < 7:
        return f"sqrtsd xmm{destination}, xmm{source}", "sqrtsd", destination, source
    if kind < 9:
        op = rng.choice(("comisd", "ucomisd"))
        return (f"{op} xmm{destination}, xmm{source}; setb r8b; setp r9b; sete r10b; "
                "seto r11b; sets r12b"), op, None, None
    return f"cvttsd2si r13, xmm{source}", "cvttsd2si64", None, None


def test_randomized_sweep_matches_unicorn_and_the_model() -> None:
    """Seeded: random instruction, register pair (aliasing included),
    operands from the corpus and mode. Unicorn is skipped only for a
    destination whose case falls in a documented corner."""
    rng = random.Random(0x5EED_F64)
    for iteration in range(1500):
        text, op, destination, source = _random_instruction(rng)
        mxcsr = rng.choice(corpus.MODES)
        xmm = []
        for index in range(16):
            a, b = rng.choice(corpus.BINARY_PAIRS)
            xmm.append(rng.choice((a, b)) | (rng.getrandbits(64) << 64))
        exempt = []
        expected = None
        if destination is not None:
            a = _low(xmm[destination])
            b = _low(xmm[source])
            value, flags = fp.compute(op, a, b, mxcsr)
            expected = (value, mxcsr | flags)
            if fp.unicorn_divergence(op, a, b, mxcsr):
                exempt = [destination]
        _u, (_r, _f, out), final = oracle.check_fp(
            _asm(text), _gprs(r13=MASK64), xmm, mxcsr=mxcsr,
            unicorn_exempt_xmm_low=exempt, optimize_flags=bool(iteration & 1))
        if expected is not None:
            assert (_low(out[destination]), final) == expected, (text, hex(mxcsr))
            assert out[destination] >> 64 == xmm[destination] >> 64


# ---------------------------------------------------------------------------
# Native call-outs carry MXCSR
# ---------------------------------------------------------------------------

def test_callee_that_changes_the_rounding_mode_affects_later_lifted_code() -> None:
    """An fesetround-style callee: LDMXCSR selects round-toward-plus-infinity
    (and, like any LDMXCSR, replaces the status flags). The caller's next
    inexact divide must round that way, in Unicorn and in the VM, because
    MXCSR is the thread's and travels through the call-out both ways."""
    image, code_rva, callee_rva = 0x1_4000_0000, 0x2000, 0x3000

    def assemble(source: str, rva: int) -> bytes:
        encoded, _ = _KS.asm(source, addr=image + rva)
        return bytes(encoded)

    caller = assemble(
        "sub rsp, 0x28; divsd xmm2, xmm1; movq r12, xmm2; "
        f"call {hex(image + callee_rva)}; divsd xmm0, xmm1; movq rax, xmm0; "
        "add rsp, 0x28; ret", code_rva)
    callee = assemble(
        "mov dword ptr [rsp + 8], 0x5F80; ldmxcsr dword ptr [rsp + 8]; ret", callee_rva)
    init = [0] * 16
    init[lifter.GPR_NAMES.index("rsp")] = oracle.STACK
    xmm = [corpus.ONE, corpus.d(3.0), corpus.ONE, 0, 0, 0]
    result = oracle.check_native_calls(
        caller, init, callees={callee_rva: callee}, xmm=xmm,
        code_rva=code_rva, runtime_image_base=image, mxcsr=0x1F80)
    assert len(result["calls"]) == 1
    regs = result["native_regs"]
    # 1/3 before the call rounds to nearest, after it toward +infinity.
    assert regs[lifter.GPR_NAMES.index("r12")] == 0x3FD5555555555555
    assert regs[lifter.GPR_NAMES.index("rax")] == 0x3FD5555555555556
    # Control bits and status are what the callee loaded, plus the #P the
    # caller's second divide raised afterwards.
    assert result["mxcsr"] == 0x5F80 | fp.PE


def test_callee_computes_under_the_callers_rounding_mode() -> None:
    """The other direction: the caller runs with round-toward-plus-infinity
    and the native callee's own inexact divide has to see that mode."""
    image, code_rva, callee_rva = 0x1_4000_0000, 0x2000, 0x3000

    def assemble(source: str, rva: int) -> bytes:
        encoded, _ = _KS.asm(source, addr=image + rva)
        return bytes(encoded)

    caller = assemble(
        f"sub rsp, 0x28; call {hex(image + callee_rva)}; movq rax, xmm0; "
        "add rsp, 0x28; ret", code_rva)
    callee = assemble("divsd xmm0, xmm1; ret", callee_rva)
    init = [0] * 16
    init[lifter.GPR_NAMES.index("rsp")] = oracle.STACK
    result = oracle.check_native_calls(
        caller, init, callees={callee_rva: callee},
        xmm=[corpus.ONE, corpus.d(3.0), 0, 0, 0, 0],
        code_rva=code_rva, runtime_image_base=image, mxcsr=0x5F80)
    assert result["native_regs"][0] == 0x3FD5555555555556
    assert result["mxcsr"] & 0xFFC0 == 0x5F80


# ---------------------------------------------------------------------------
# The oracle itself
# ---------------------------------------------------------------------------

def test_check_fp_rejects_a_wrong_expected_mxcsr() -> None:
    xmm = [corpus.ONE, corpus.d(3.0)] + [0] * 14
    code = _asm("divsd xmm0, xmm1")
    oracle.check_fp(code, xmm_init=xmm, expect_mxcsr=0x1F80 | fp.PE)
    with pytest.raises(AssertionError, match="final MXCSR mismatch"):
        oracle.check_fp(code, xmm_init=xmm, expect_mxcsr=0x1F80)
    with pytest.raises(AssertionError, match="final MXCSR mismatch"):
        oracle.check_fp(code, xmm_init=xmm, expect_mxcsr=0x1F80 | fp.PE | fp.DE)


@pytest.mark.parametrize("mxcsr", [0x1F00, 0x1D80, 0x0000, 0x9E80, 0x11F80])
def test_check_fp_refuses_unmasked_or_reserved_modes(mxcsr: int) -> None:
    # Unicorn would silently compute where a CPU traps; the oracle will not
    # pretend to have checked that.
    with pytest.raises(ValueError):
        oracle.check_fp(_asm("addsd xmm0, xmm1"), mxcsr=mxcsr)


def test_check_fp_sees_a_wrong_low_lane_and_a_wrong_high_lane(monkeypatch) -> None:
    xmm = [corpus.ONE | (HIGH << 64), corpus.d(3.0)] + [0] * 14
    real = oracle.run_daedalus_fp

    def corrupt(lane_shift):
        def run(*args, **kwargs):
            regs, flags, memory, out, mxcsr = real(*args, **kwargs)
            out = list(out)
            out[0] ^= 1 << lane_shift
            return regs, flags, memory, out, mxcsr
        return run

    monkeypatch.setattr(oracle, "run_daedalus_fp", corrupt(0))
    with pytest.raises(AssertionError, match="xmm0 mismatch"):
        oracle.check_fp(_asm("addsd xmm0, xmm1"), xmm_init=xmm)
    # An exempted destination is still compared in its high lane.
    monkeypatch.setattr(oracle, "run_daedalus_fp", corrupt(64))
    with pytest.raises(AssertionError, match="xmm0 mismatch"):
        oracle.check_fp(_asm("addsd xmm0, xmm1"), xmm_init=xmm,
                        unicorn_exempt_xmm_low=[0])


def _corrupted_reference_run(change):
    """oracle.run_daedalus_fp with `change(regs, flags, memory)` applied to
    what the reference VM returned."""
    real = oracle.run_daedalus_fp

    def run(*args, **kwargs):
        regs, flags, memory, xmm, mxcsr = real(*args, **kwargs)
        regs, flags = list(regs), dict(flags)
        memory = None if memory is None else bytearray(memory)
        change(regs, flags, memory)
        return (regs, flags, None if memory is None else bytes(memory), xmm, mxcsr)
    return run


@pytest.mark.parametrize("register", [0, 3, 12, 15])
def test_check_fp_sees_a_wrong_general_register(monkeypatch, register) -> None:
    name = lifter.GPR_NAMES[register]
    code = _asm(f"cvttsd2si {name}, xmm0")
    xmm = [corpus.d(3.0)] + [0] * 15
    oracle.check_fp(code, xmm_init=xmm)

    def change(regs, _flags, _memory):
        regs[register] ^= 1 << 40
    monkeypatch.setattr(oracle, "run_daedalus_fp", _corrupted_reference_run(change))
    with pytest.raises(AssertionError, match=f"reg {name} mismatch"):
        oracle.check_fp(code, xmm_init=xmm)


@pytest.mark.parametrize("flag", ["CF", "PF", "ZF", "SF", "OF"])
@pytest.mark.parametrize("mnemonic", ["comisd", "ucomisd"])
def test_check_fp_sees_a_wrong_flag(monkeypatch, mnemonic, flag) -> None:
    code = _asm(f"{mnemonic} xmm0, xmm1")
    xmm = [corpus.d(3.0), corpus.d(3.0)] + [0] * 14
    oracle.check_fp(code, xmm_init=xmm)

    def change(_regs, flags, _memory):
        flags[flag] ^= 1
    monkeypatch.setattr(oracle, "run_daedalus_fp", _corrupted_reference_run(change))
    with pytest.raises(AssertionError, match=f"flag {flag} mismatch"):
        oracle.check_fp(code, xmm_init=xmm)
    # A flag the caller leaves out is not compared.
    oracle.check_fp(code, xmm_init=xmm, flags=tuple(
        name for name in ("CF", "PF", "ZF", "SF", "OF") if name != flag))


@pytest.mark.parametrize("offset", [0, 8, 63])
def test_check_fp_sees_a_wrong_memory_byte(monkeypatch, offset) -> None:
    code = _asm("addsd xmm0, qword ptr [rax + 8]")
    init = _gprs(rax=oracle.MEM_BASE)
    xmm = [corpus.d(1.5)] + [0] * 15
    memory = struct.pack("<QQ", 0, corpus.d(2.5)) + bytes(48)
    oracle.check_fp(code, init, xmm, mem=memory)

    def change(_regs, _flags, out):
        out[offset] ^= 0x80
    monkeypatch.setattr(oracle, "run_daedalus_fp", _corrupted_reference_run(change))
    with pytest.raises(AssertionError, match="memory mismatch"):
        oracle.check_fp(code, init, xmm, mem=memory)


# ---------------------------------------------------------------------------
# Fault publication
# ---------------------------------------------------------------------------

def test_every_raising_instruction_publishes_its_rva() -> None:
    code = _asm(
        "addsd xmm0, xmm1; subsd xmm0, xmm1; mulsd xmm0, xmm1; divsd xmm0, xmm1; "
        "maxsd xmm0, xmm1; minsd xmm0, xmm1; sqrtsd xmm0, xmm1; comisd xmm0, xmm1; "
        "ucomisd xmm0, xmm1; cvttsd2si eax, xmm0; cvttsd2si rax, xmm0; "
        "cvtsi2sd xmm0, rax; cvtsi2sd xmm0, qword ptr [rsp + 8]; "
        "cvtsi2sd xmm0, eax; cvtsi2sd xmm0, dword ptr [rsp + 8]; "
        "movsd xmm2, xmm0; xorps xmm3, xmm3; ret")
    instructions = lifter._decode_exact(code, oracle.BASE)
    analysis = lifter.analyze_internal_calls(code, base=oracle.BASE)
    published = set(analysis.published_fault_rvas)
    by_text = {}
    for instruction in instructions:
        by_text.setdefault(instruction.mnemonic, []).append(instruction)
    raising = [i for i in instructions if i.mnemonic in (
        Mnemonic.ADDSD, Mnemonic.SUBSD, Mnemonic.MULSD, Mnemonic.DIVSD,
        Mnemonic.MAXSD, Mnemonic.MINSD, Mnemonic.SQRTSD, Mnemonic.COMISD,
        Mnemonic.UCOMISD, Mnemonic.CVTTSD2SI)]
    assert len(raising) == 11
    assert {i.ip for i in raising} <= published
    wide_reg, wide_mem, narrow_reg, narrow_mem = by_text[Mnemonic.CVTSI2SD]
    # A 64-bit integer may be inexact (#P); an int32 never raises, and its
    # stack-relative load cannot fault either.
    assert {wide_reg.ip, wide_mem.ip} <= published
    assert narrow_reg.ip not in published and narrow_mem.ip not in published
    for mnemonic in (Mnemonic.MOVSD, Mnemonic.XORPS, Mnemonic.RET):
        assert by_text[mnemonic][0].ip not in published
    text = lifter.lift_function(code, base=oracle.BASE)
    for instruction in raising:
        block = text.split(f"L_{instruction.ip:X}:")[1]
        assert block.lstrip().startswith(
            f"local_addr {lifter.GUEST_RIP}\n  push_imm32 0x{instruction.ip:X}"), (
            "the RVA is published before any operand is read")


# ---------------------------------------------------------------------------
# What stays refused
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("instruction", [
    # scalar single and packed arithmetic
    "addss xmm0, xmm1", "subss xmm0, xmm1", "mulss xmm0, xmm1", "divss xmm0, xmm1",
    "sqrtss xmm0, xmm1", "maxss xmm0, xmm1", "minss xmm0, xmm1",
    "comiss xmm0, xmm1", "ucomiss xmm0, xmm1",
    "addps xmm0, xmm1", "addpd xmm0, xmm1", "subpd xmm0, xmm1", "mulpd xmm0, xmm1",
    "divpd xmm0, xmm1", "maxpd xmm0, xmm1", "minps xmm0, xmm1",
    # conversions that are not modeled
    "cvtsd2si eax, xmm0", "cvtsd2si rax, xmm0",
    "cvtsi2ss xmm0, eax", "cvttss2si eax, xmm0",
    "cvttpd2dq xmm0, xmm1",
    # other FP forms
    "cmpsd xmm0, xmm1, 1", "roundsd xmm0, xmm1, 3",
    # nothing lifted may read or write MXCSR directly
    "ldmxcsr dword ptr [rax]", "stmxcsr dword ptr [rax]", "fxsave [rax]",
    "fxrstor [rax]", "xsave [rax]", "xrstor [rax]",
    # VEX
    "vaddsd xmm0, xmm1, xmm2", "vsubsd xmm0, xmm1, xmm2", "vmulsd xmm0, xmm1, xmm2",
    "vdivsd xmm0, xmm1, xmm2", "vmaxsd xmm0, xmm1, xmm2", "vsqrtsd xmm0, xmm1, xmm2",
    "vcomisd xmm0, xmm1", "vucomisd xmm0, xmm1", "vcvtsi2sd xmm0, xmm1, rax",
    "vcvttsd2si eax, xmm0",
    # operand forms outside the model
    "addsd xmm0, qword ptr fs:[rax]", "comisd xmm0, qword ptr fs:[0x30]",
    "addsd xmm0, qword ptr [eax]", "cvttsd2si eax, qword ptr [ebx + ecx]",
    "cvtsi2sd xmm0, dword ptr [eax]",
])
def test_unmodeled_floating_point_forms_fail_closed(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


@pytest.mark.parametrize("code", [
    bytes.fromhex("c5f8ae10"),          # vldmxcsr dword ptr [rax]
    bytes.fromhex("c5f8ae18"),          # vstmxcsr dword ptr [rax]
    bytes.fromhex("62b1f70858c0"),      # vaddsd xmm0, xmm1, xmm16 (EVEX)
    bytes.fromhex("62f1fd082fc1"),      # vcomisd xmm0, xmm1 (EVEX)
    bytes.fromhex("62f1f71858c2"),      # vaddsd xmm0, xmm1, xmm2 {rn-sae}
])
def test_vex_mxcsr_access_and_evex_forms_fail_closed(code: bytes) -> None:
    decoded = next(iter(Decoder(64, code)))
    assert not decoded.is_invalid, "a real instruction, refused by the lifter"
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(code)


def test_only_the_modeled_mnemonics_reach_an_f64_opcode() -> None:
    """Every accepted instruction emits exactly its own opcode, and the
    32-bit CVTSI2SD emits none (integer path)."""
    expected = {
        "addsd xmm0, xmm1": "f64add", "subsd xmm0, xmm1": "f64sub",
        "mulsd xmm0, xmm1": "f64mul", "divsd xmm0, xmm1": "f64div",
        "maxsd xmm0, xmm1": "f64max", "minsd xmm0, xmm1": "f64min",
        "sqrtsd xmm0, xmm1": "f64sqrt", "comisd xmm0, xmm1": "f64comi",
        "ucomisd xmm0, xmm1": "f64ucomi", "cvtsi2sd xmm0, rax": "i64tof64",
        "cvttsd2si eax, xmm0": "f64toi32t", "cvttsd2si rax, xmm0": "f64toi64t",
        "cvtsi2sd xmm0, eax": None,
    }
    for source, opcode in expected.items():
        emitted = [line.strip() for line in lifter.lift_function(_asm(source)).splitlines()
                   if line.strip() in fp.OPCODES]
        assert emitted == ([opcode] if opcode else []), source


def test_decoder_has_no_other_form_of_the_modeled_mnemonics() -> None:
    """The lifter dispatches on the mnemonic. The decoder gives VEX and EVEX
    forms their own mnemonics (VADDSD ...), so each modeled one exists only
    as the legacy two-operand encodings below, with these operand kinds and
    memory sizes. That is why the lifter's encoding, operand-count and
    operand-width checks on these instructions cannot be reached from decoded
    code (removing them changes no test); if a decoder upgrade adds a form,
    this fails before those checks are the only thing refusing it."""
    from iced_x86 import Code, EncodingKind, MemorySize, OpCodeInfo
    from iced_x86 import OpCodeOperandKind as Kind

    modeled = set(lifter._FP_BINARY) | set(lifter._FP_COMPARE) | {
        Mnemonic.SQRTSD, Mnemonic.CVTSI2SD, Mnemonic.CVTTSD2SI}
    assert len(modeled) == 11
    found = {}
    for name, code in vars(Code).items():
        if not isinstance(code, int):
            continue
        info = OpCodeInfo(code)
        if info.mnemonic in modeled:
            assert info.encoding == EncodingKind.LEGACY and info.op_count == 2, name
            found[name] = (info.op0_kind, info.op1_kind, info.memory_size)
    xmm = (Kind.XMM_REG, Kind.XMM_OR_MEM, MemorySize.FLOAT64)
    assert found == {
        **{f"{op.upper()}_XMM_XMMM64": xmm
           for op in ARITH + ("sqrtsd", "comisd", "ucomisd")},
        "CVTSI2SD_XMM_RM32": (Kind.XMM_REG, Kind.R32_OR_MEM, MemorySize.INT32),
        "CVTSI2SD_XMM_RM64": (Kind.XMM_REG, Kind.R64_OR_MEM, MemorySize.INT64),
        "CVTTSD2SI_R32_XMMM64": (Kind.R32_REG, Kind.XMM_OR_MEM, MemorySize.FLOAT64),
        "CVTTSD2SI_R64_XMMM64": (Kind.R64_REG, Kind.XMM_OR_MEM, MemorySize.FLOAT64),
    }


@pytest.mark.parametrize("source", [
    "sub rsp, 0x28; cvttsd2si esp, xmm0; add rsp, 0x28; ret",
    "sub rsp, 0x28; cvttsd2si rsp, xmm0; add rsp, 0x28; ret",
    "push rbp; mov rbp, rsp; sub rsp, 0x20; cvttsd2si rbp, xmm0; "
    "mov rsp, rbp; pop rbp; ret",
    "push rbp; mov rbp, rsp; sub rsp, 0x20; cvttsd2si ebp, xmm0; "
    "mov rsp, rbp; pop rbp; ret",
])
def test_conversion_into_a_stack_register_breaks_the_proven_frame(source: str) -> None:
    """CVTTSD2SI is the one scalar-double form that writes a GPR. Production
    lifting tracks the stack through it like through any other writer."""
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(source), strict_frame=True)


def test_production_lifting_accepts_a_complete_scalar_double_function() -> None:
    source = ("sub rsp, 0x28; movsd qword ptr [rsp + 0x20], xmm0; "
              "cvttsd2si eax, xmm0; cvtsi2sd xmm1, rax; "
              "addsd xmm0, qword ptr [rsp + 0x20]; comisd xmm0, xmm1; jbe done; "
              "sqrtsd xmm0, xmm0; done: add rsp, 0x28; ret")
    code = _asm(source)
    analysis = lifter.analyze_internal_calls(code, base=oracle.BASE)
    assert analysis.max_stack_bytes == 0x28
    assert "f64comi" in lifter.lift_function(code, strict_frame=True)


# ---------------------------------------------------------------------------
# SQRTPD: two SQRTSD lanes, both read before either is written
# ---------------------------------------------------------------------------

def _sqrtpd_lanes(low: int, high: int) -> int:
    return low | (high << 64)


def test_sqrtpd_over_the_special_values_in_both_lanes() -> None:
    values = list(corpus.SPECIALS)
    rng = random.Random(0x5A9D)
    for number in range(48):
        mxcsr = MODES[number % len(MODES)]
        low, high = rng.choice(values), rng.choice(values)
        (low_root, low_flags) = fp.compute("sqrtsd", 0, low, mxcsr)
        (high_root, high_flags) = fp.compute("sqrtsd", 0, high, mxcsr)
        if (fp.unicorn_divergence("sqrtsd", 0, low, mxcsr)
                or fp.unicorn_divergence("sqrtsd", 0, high, mxcsr)):
            continue        # Unicorn's value differs from the CPU's in that lane
        xmm = [rng.getrandbits(128) for _ in range(16)]
        xmm[9] = _sqrtpd_lanes(low, high)
        _u, (_r, _f, out), _m = oracle.check_fp(
            _asm("sqrtpd xmm3, xmm9"), xmm_init=xmm, mxcsr=mxcsr,
            expect_mxcsr=mxcsr | low_flags | high_flags)
        assert out[3] == _sqrtpd_lanes(low_root, high_root)
        assert out[9] == xmm[9]


def test_sqrtpd_in_place_and_from_aligned_memory() -> None:
    a, b = corpus.d(2.25), corpus.d(16.0)
    xmm = [0] * 16
    xmm[5] = _sqrtpd_lanes(a, b)
    _u, (_r, _f, out), _m = oracle.check_fp(
        _asm("sqrtpd xmm5, xmm5"), xmm_init=xmm, expect_mxcsr=0x1F80)
    assert out[5] == _sqrtpd_lanes(corpus.d(1.5), corpus.d(4.0))
    memory = _memory_with(32, corpus.d(9.0))
    struct.pack_into("<Q", memory, 40, corpus.d(0.25))
    _u, (_r, _f, out), _m = oracle.check_fp(
        _asm("sqrtpd xmm1, xmmword ptr [rax + 32]"),
        init=_gprs(rax=oracle.MEM_BASE), xmm_init=[0] * 16, mem=memory,
        expect_mxcsr=0x1F80)
    assert out[1] == _sqrtpd_lanes(corpus.d(3.0), corpus.d(0.5))


def test_sqrtpd_unaligned_memory_faults_before_any_lane_is_written() -> None:
    import daedalus_asm
    from daedalus_ref import DaedalusError, RefVM

    blob = daedalus_asm.assemble(
        lifter.lift_function(_asm("sqrtpd xmm0, xmmword ptr [rbx + 8]")))
    data_size = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + data_size:], blob[2:2 + data_size], args=[],
               mem=bytes(64), mem_base=oracle.MEM_BASE)
    vm.locals[24:32] = oracle.MEM_BASE.to_bytes(8, "little")          # rbx
    vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] = bytes(range(16))
    vm.mxcsr = 0x1F80
    with pytest.raises(DaedalusError, match="unaligned"):
        vm.run()
    assert vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] == bytes(range(16))
    assert vm.mxcsr == 0x1F80


@pytest.mark.parametrize("instruction", [
    "vsqrtpd xmm0, xmm1", "vsqrtpd ymm0, ymm1", "sqrtps xmm0, xmm1",
    "sqrtss xmm0, xmm1"])
def test_sqrtpd_neighbours_stay_refused(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


# ---------------------------------------------------------------------------
# CVTSS2SD through the host-executed f32tof64 opcode
# ---------------------------------------------------------------------------

_F32_CASES = (0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x007FFFFF,
              0x00800000, 0x7F7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000,
              0x7FA00001, 0xFFBFFFFF, 0x3F800000, 0xBF800000, 0x3EAAAAAB)


@pytest.mark.parametrize("mxcsr", MODES)
def test_cvtss2sd_register_form_over_every_float32_class(mxcsr: int) -> None:
    code = _asm("cvtss2sd xmm3, xmm9")
    assert "f32tof64" in lifter.lift_function(code)
    for value in _F32_CASES:
        xmm = [0] * 16
        xmm[9] = value | (0xDEADBEEF << 32) | (0x1234 << 64)   # upper bits ignored
        xmm[3] = 0x55 | (HIGH << 64)
        expected, flags = fp.compute("cvtss2sd", 0, value, mxcsr)
        _u, (_r, _f, out), _m = oracle.check_fp(
            code, xmm_init=xmm, mxcsr=mxcsr, expect_mxcsr=mxcsr | flags)
        assert out[3] == expected | (HIGH << 64)
        assert out[9] == xmm[9]


def test_cvtss2sd_memory_form_reads_exactly_four_bytes() -> None:
    code = _asm("cvtss2sd xmm0, dword ptr [rax + 12]")
    memory = bytearray((index * 31 + 5) & 0xFF for index in range(64))
    struct.pack_into("<I", memory, 12, 0x3FC00000)               # 1.5f
    _u, (_r, _f, out), _m = oracle.check_fp(
        code, init=_gprs(rax=oracle.MEM_BASE), xmm_init=[0] * 16, mem=memory,
        expect_mxcsr=0x1F80)
    assert _low(out[0]) == corpus.d(1.5)


def test_cvtss2sd_faulting_memory_operand_commits_nothing() -> None:
    import daedalus_asm
    from daedalus_ref import DaedalusError, RefVM

    blob = daedalus_asm.assemble(
        lifter.lift_function(_asm("cvtss2sd xmm0, dword ptr [rbx]")))
    data_size = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + data_size:], blob[2:2 + data_size], args=[],
               mem=bytes(64), mem_base=oracle.MEM_BASE)
    vm.locals[24:32] = (0xDEAD0000).to_bytes(8, "little")          # rbx
    vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] = bytes(range(16))
    vm.mxcsr = 0x1F80
    with pytest.raises(DaedalusError):
        vm.run()
    assert vm.locals[lifter.XMM_BASE:lifter.XMM_BASE + 16] == bytes(range(16))


@pytest.mark.parametrize("instruction", [
    "vcvtss2sd xmm0, xmm1, xmm2", "cvtps2pd xmm0, xmm1"])
def test_cvtss2sd_neighbours_stay_refused(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))
