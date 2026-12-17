"""Shared operand corpus for the scalar-double (f64) opcodes. Not a test.

One deterministic list of (a, b, mxcsr) cases per instruction, used three ways:

  * tests/test_fp64_hardware.py runs it on the live CPU;
  * tests/test_daedalus_fp_model.py runs it through daedalus/daedalus_fp.py and
    requires the digests recorded from hardware (tests/vectors/
    fp64_hardware_v1.json);
  * the lifter and native stub tests draw their operands and modes from it.

A case stream is the little-endian u64 pairs (result, mxcsr_out | eflags << 32)
of every case in order. For the compares the six arithmetic flags are captured
after starting with all six set; for every other instruction they must come
back untouched.

Changing anything here changes CORPUS_SHA256 and invalidates the fixture; it
then has to be recorded again on real hardware (see test_fp64_hardware.py).
"""
from __future__ import annotations

import hashlib
import random
import struct
from array import array

MASK64 = (1 << 64) - 1
EFLAGS_MASK = 0x8D5              # CF PF AF ZF SF OF
SEED = 0x4C45544845463634


def d(value: float) -> int:
    """The bit pattern of a Python float."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


ZERO, NEG_ZERO = 0, 1 << 63
MIN_DENORMAL, MAX_DENORMAL = 1, 0x000FFFFFFFFFFFFF
MIN_NORMAL, MAX_FINITE = 0x0010000000000000, 0x7FEFFFFFFFFFFFFF
ONE, ONE_PLUS_ULP, ONE_MINUS_HALF_ULP = (
    0x3FF0000000000000, 0x3FF0000000000001, 0x3FEFFFFFFFFFFFFF)
INF, NEG_INF = 0x7FF0000000000000, 0xFFF0000000000000
QNAN, NEG_QNAN = 0x7FF8000000000000, 0xFFF8000000000000
QNAN_PAYLOAD, QNAN_ALL_ONES = 0x7FF8000000001234, 0xFFFFFFFFFFFFFFFF
SNAN, NEG_SNAN_PAYLOAD, SNAN_MAX = (
    0x7FF0000000000001, 0xFFF0000000005678, 0x7FF7FFFFFFFFFFFF)
QNANS = (QNAN, NEG_QNAN, QNAN_PAYLOAD, QNAN_ALL_ONES)
SNANS = (SNAN, NEG_SNAN_PAYLOAD, SNAN_MAX)

SPECIALS = (
    ZERO, NEG_ZERO,
    MIN_DENORMAL, MIN_DENORMAL | NEG_ZERO, MAX_DENORMAL, MAX_DENORMAL | NEG_ZERO,
    0x0008000000000000, 0x0000000000000003,
    MIN_NORMAL, MIN_NORMAL | NEG_ZERO, 0x0010000000000001,
    0x001FFFFFFFFFFFFF, 0x0020000000000000,
    ONE, d(-1.0), d(1.5), d(-2.0), d(3.0), d(0.1), d(-0.1), d(0.5), d(-0.5),
    d(-1.5), d(2.5), d(-2.5),
    ONE_PLUS_ULP, ONE_MINUS_HALF_ULP,
    d(2.0 ** 53), d(2.0 ** 53) + 1,
    MAX_FINITE, MAX_FINITE | NEG_ZERO, d(2.0 ** 1023), d(2.0 ** 1022),
    d(2.0 ** -53), d(2.0 ** -54), d(2.0 ** -512), d(2.0 ** 512),
    INF, NEG_INF,
    *QNANS, *SNANS,
    # int32 / int64 conversion boundaries
    d(2147483647.0), d(2147483648.0), d(-2147483648.0), d(-2147483649.0),
    d(2147483647.5), d(-2147483648.5), d(2.0 ** 63), d(-(2.0 ** 63)),
    d(9223372036854774784.0), d(-9223372036854777856.0),
    d(0.49999999999999994), d(-0.9999999999999999), d(4294967295.0),
    d(4294967296.0), d(1e300), d(-1e-300),
)

# Results that separate the rounding rules; each in both operand orders.
_CORNER_PAIRS = (
    (ONE_PLUS_ULP, MAX_DENORMAL),            # tininess after rounding (mulsd)
    (ONE_PLUS_ULP | NEG_ZERO, MAX_DENORMAL),
    (MIN_NORMAL, ONE_PLUS_ULP),              # divsd just under the normal range
    (MAX_DENORMAL, MIN_DENORMAL),            # addsd: denormals sum to min normal
    (MIN_NORMAL, MIN_DENORMAL),              # subsd: normal - denormal is tiny
    (MIN_NORMAL, d(0.5)),                    # mulsd: exact tiny result
    (MAX_FINITE, d(2.0 ** 970)),             # addsd: half an ulp from overflow
    (MAX_FINITE, d(2.0 ** 969)),
    (d(2.0 ** 53), ONE),                     # addsd: an exact tie
    (d(2.0 ** 53) + 1, ONE),
    (ONE, d(3.0)),                           # divsd: inexact in every mode
    (d(2.0), d(2.0)),
)

INT_VALUES = (
    0, 1, MASK64, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
    0xFFFFFFFF80000000, 0xFFFFFFFF7FFFFFFF,
    1 << 53, (1 << 53) + 1, (1 << 53) + 2, (1 << 53) + 3, (1 << 54) + 2,
    (1 << 54) + 6, (1 << 62) + 1, 0x7FFFFFFFFFFFFC00, 0x7FFFFFFFFFFFFDFF,
    0x7FFFFFFFFFFFFE00, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
    0x8000000000000001, 0x80000000000003FF, 0x8000000000000400,
    0x8000000000000401, 0xFFE0000000000001, 0x0020000000000001,
    0x123456789ABCDEF0, 0xFEDCBA9876543211,
)

# Rounding mode x DAZ x FTZ, then two modes entered with status flags already
# set (they are sticky and must only accumulate).
MODES = tuple(
    0x1F80 | (rc << 13) | (0x0040 if daz else 0) | (0x8000 if ftz else 0)
    for rc in range(4) for daz in (0, 1) for ftz in (0, 1)
) + (0x1F80 | 0x3F, 0x1F80 | (3 << 13) | 0x15)
DEFAULT_MXCSR = 0x1F80

BINARY_OPS = ("addsd", "subsd", "mulsd", "divsd", "maxsd", "minsd",
              "comisd", "ucomisd")
FLOAT_UNARY_OPS = ("sqrtsd", "cvttsd2si32", "cvttsd2si64")
INT_UNARY_OPS = ("cvtsi2sd64", "cvtsi2sd32")
OPS = BINARY_OPS + FLOAT_UNARY_OPS + INT_UNARY_OPS
# CVTSS2SD takes a float32 in its operand's low dword. It is kept out of OPS,
# so CORPUS_SHA256 and the recorded hardware fixture stay as they are; its
# cases are checked against the live CPU wherever a test runs them.
F32_UNARY_OPS = ("cvtss2sd",)
# CVTSD2SS likewise (a double in, rounded to the float32 range).
NARROW_OPS = ("cvtsd2ss",)
COMPARES = ("comisd", "ucomisd")


def _pack(sign: int, exponent: int, fraction: int) -> int:
    return (sign << 63) | ((exponent & 0x7FF) << 52) | (fraction & ((1 << 52) - 1))


def _random_pairs() -> list[tuple[int, int]]:
    rng = random.Random(SEED)
    frac = lambda: rng.getrandbits(52)
    sgn = lambda: rng.getrandbits(1)
    pairs: list[tuple[int, int]] = []
    for _ in range(300):                     # any two bit patterns
        pairs.append((rng.getrandbits(64), rng.getrandbits(64)))
    for _ in range(300):                     # close exponents: cancellation
        e = rng.randrange(2, 2045)
        pairs.append((_pack(sgn(), e, frac()),
                      _pack(sgn(), e + rng.randrange(-1, 2), frac())))
    for _ in range(300):                     # products near the underflow edge
        ea = rng.randrange(1, 1023)
        eb = 1023 - 1022 - (ea - 1023) + rng.randrange(-3, 4)
        if 1 <= eb <= 2046:
            pairs.append((_pack(sgn(), ea, frac()), _pack(sgn(), eb, frac())))
    for _ in range(300):                     # quotients near the underflow edge
        eb = rng.randrange(1023, 2046)
        ea = eb - 1022 + rng.randrange(-3, 4)
        if 1 <= ea <= 2046:
            pairs.append((_pack(sgn(), ea, frac()), _pack(sgn(), eb, frac())))
    for _ in range(300):                     # products and sums near overflow
        ea = rng.randrange(1024, 2046)
        eb = 1023 + 1023 - (ea - 1023) + rng.randrange(-2, 3)
        pairs.append((_pack(sgn(), ea, frac()), _pack(sgn(), eb, frac())))
        pairs.append((_pack(sgn(), 2046, frac()),
                      _pack(sgn(), 2046 - rng.randrange(0, 3), frac())))
    for _ in range(300):                     # denormals and the smallest normals
        pairs.append((_pack(sgn(), rng.randrange(0, 3), frac()),
                      _pack(sgn(), rng.randrange(0, 3), frac())))
        pairs.append((_pack(sgn(), 0, frac()),
                      _pack(sgn(), rng.randrange(1000, 1100), frac())))
    for _ in range(400):                     # few significant bits: exact, ties
        def sparse() -> int:
            fraction = 0
            for _bit in range(rng.randrange(0, 4)):
                fraction |= 1 << rng.randrange(0, 52)
            return _pack(sgn(), rng.randrange(960, 1090), fraction)
        pairs.append((sparse(), sparse()))
    return pairs


def _random_values() -> list[int]:
    rng = random.Random(SEED ^ 0xFFFF)
    values = [rng.getrandbits(64) for _ in range(300)]
    # magnitudes around the int32 / int64 limits, and perfect squares
    for _ in range(300):
        values.append(_pack(rng.getrandbits(1),
                            rng.choice((1022, 1023, 1053, 1054, 1085, 1086)),
                            rng.getrandbits(52)))
    for _ in range(200):
        root = rng.randrange(1, 1 << 26)
        values.append(d(float(root * root)))
    for _ in range(100):
        values.append(_pack(0, rng.randrange(0, 2), rng.getrandbits(52)))
    return values


def _random_ints() -> list[int]:
    rng = random.Random(SEED ^ 0xABCD)
    values = [rng.getrandbits(64) for _ in range(300)]
    for _ in range(300):                     # 54..64 significant bits: inexact
        values.append((rng.getrandbits(rng.randrange(54, 65)) | 1)
                      * rng.choice((1, -1)) & MASK64)
    return values


BINARY_PAIRS = tuple(
    [(a, b) for a in SPECIALS for b in SPECIALS]
    + [pair for a, b in _CORNER_PAIRS for pair in ((a, b), (b, a))]
    + _random_pairs()
)
FLOAT_VALUES = tuple(list(SPECIALS) + _random_values())


def _f32_inputs() -> list[int]:
    """float32 patterns in the low dword over junk upper dwords, which the
    instruction must ignore: every class (zeros, denormals, normals at both
    ends of the exponent range, infinities, quiet and signalling NaNs with
    payloads) and a random spread."""
    rng = random.Random(SEED ^ 0xF32)
    specials = (0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x007FFFFF,
                0x807FFFFF, 0x00400000, 0x00800000, 0x80800000, 0x7F7FFFFF,
                0xFF7FFFFF, 0x3F800000, 0xBF800000, 0x3EAAAAAB, 0x7F800000,
                0xFF800000, 0x7FC00000, 0xFFC00000, 0x7FC00001, 0x7FFFFFFF,
                0x7F800001, 0xFF800001, 0x7FA00001, 0x7FBFFFFF)
    values = [v | (rng.getrandbits(32) << 32) for v in specials]
    values += [rng.getrandbits(64) for _ in range(400)]
    values += [rng.getrandbits(23) | (rng.getrandbits(1) << 31)
               | (rng.getrandbits(32) << 32) for _ in range(100)]    # denormals
    return values


F32_INPUTS = tuple(_f32_inputs())


def _narrow_inputs() -> list[int]:
    """Doubles for CVTSD2SS: the double specials, and values around every
    float32 boundary: halfway and near-halfway roundings at 24 bits, the
    overflow threshold 2^128 (and just below, where rounding up overflows),
    the normal/denormal edge 2^-126 (tininess after rounding), the denormal
    range down to 2^-149 and below it, and double denormals (#D, DAZ)."""
    rng = random.Random(SEED ^ 0x5D25)
    values = list(SPECIALS)
    for exponent in list(range(-155, -120)) + list(range(124, 130)) + [0, -1, 20, 60]:
        for _ in range(12):
            mantissa = rng.getrandbits(52)
            if rng.random() < 0.5:          # exactly or nearly halfway at 24 bits
                mantissa = (mantissa & ~((1 << 29) - 1)) | (1 << 28)
                mantissa += rng.choice((-1, 0, 0, 1))
                mantissa &= (1 << 52) - 1
            values.append(_pack(rng.getrandbits(1), exponent + 1023, mantissa))
        values.append(_pack(0, exponent + 1023, (1 << 52) - 1))   # all ones
    values += [rng.getrandbits(64) for _ in range(300)]
    return values


NARROW_INPUTS = tuple(_narrow_inputs())
INT_INPUTS = tuple(list(INT_VALUES) + _random_ints())


def operands(op: str) -> tuple[tuple[int, int], ...]:
    """(a, b) per case, before the mode sweep. Unary instructions take their
    operand in b; a is then a fixed nonzero pattern that must not matter."""
    if op in BINARY_OPS:
        return BINARY_PAIRS
    if op in FLOAT_UNARY_OPS:
        return tuple((0x4005BF0A8B145769, value) for value in FLOAT_VALUES)
    if op in INT_UNARY_OPS:
        return tuple((0x4005BF0A8B145769, value) for value in INT_INPUTS)
    if op in F32_UNARY_OPS:
        return tuple((0x4005BF0A8B145769, value) for value in F32_INPUTS)
    if op in NARROW_OPS:
        return tuple((0x4005BF0A8B145769, value) for value in NARROW_INPUTS)
    raise KeyError(op)


def cases(op: str):
    """Every (a, b, mxcsr) case of one instruction, in stream order."""
    for a, b in operands(op):
        for mxcsr in MODES:
            yield a, b, mxcsr


def case_count(op: str) -> int:
    return len(operands(op)) * len(MODES)


def input_array(op: str) -> array:
    """The cases as u64 triples (a, b, mxcsr) for the hardware runner."""
    out = array("Q")
    for a, b, mxcsr in cases(op):
        out.extend((a, b, mxcsr))
    return out


def _corpus_sha256() -> str:
    digest = hashlib.sha256()
    for op in OPS:
        digest.update(op.encode() + b"\0")
        digest.update(input_array(op).tobytes())
    return digest.hexdigest()


CORPUS_SHA256 = _corpus_sha256()


def expected_eflags(op: str, value: int) -> int:
    """EFLAGS (masked) after the instruction, having started with all six
    arithmetic flags set."""
    return value if op in COMPARES else EFLAGS_MASK


def model_stream(op: str, model) -> array:
    """The case stream daedalus_fp predicts for one instruction."""
    out = array("Q")
    compare = op in COMPARES
    for a, b, mxcsr in cases(op):
        value, flags = model.compute(op, a, b, mxcsr)
        if compare:
            out.extend((0, (mxcsr | flags) | (value << 32)))
        else:
            out.extend((value, (mxcsr | flags) | (EFLAGS_MASK << 32)))
    return out


def stream_sha256(stream: array) -> str:
    return hashlib.sha256(stream.tobytes()).hexdigest()


# Named single cases recorded with their full hardware result in the fixture:
# one or more per rule in daedalus/daedalus_fp.py's docstring.
NAMED = {
    # first NaN operand wins, quieted; #I only for a signalling NaN
    "nan_first_operand_wins": ("addsd", QNAN_PAYLOAD, NEG_QNAN, 0x1F80),
    "nan_second_when_first_is_number": ("mulsd", ONE, NEG_SNAN_PAYLOAD, 0x1F80),
    "snan_first_quieted_over_qnan": ("subsd", SNAN, QNAN_PAYLOAD, 0x1F80),
    "snan_second_ignored_value_but_invalid": ("divsd", QNAN_PAYLOAD, SNAN_MAX, 0x1F80),
    "nan_with_denormal_no_de": ("addsd", MIN_DENORMAL, QNAN, 0x1F80),
    # divide
    "div_by_zero": ("divsd", ONE, ZERO, 0x1F80),
    "div_denormal_by_zero_no_de": ("divsd", MIN_DENORMAL, NEG_ZERO, 0x1F80),
    "div_zero_by_zero": ("divsd", ZERO, ZERO, 0x1F80),
    "div_exact": ("divsd", d(3.0), d(-2.0), 0x1F80),
    "div_inexact_nearest": ("divsd", ONE, d(3.0), 0x1F80),
    "div_inexact_down": ("divsd", ONE, d(3.0), 0x3F80),
    "div_inexact_up": ("divsd", ONE, d(3.0), 0x5F80),
    "div_inexact_zero": ("divsd", d(-1.0), d(3.0), 0x7F80),
    # denormal operands
    "denormal_operand_sets_de": ("addsd", ONE, MIN_DENORMAL, 0x1F80),
    "denormal_operand_daz": ("addsd", ONE, MIN_DENORMAL, 0x1FC0),
    "inf_plus_denormal_sets_de": ("addsd", INF, MIN_DENORMAL, 0x1F80),
    "inf_times_denormal_sets_de": ("mulsd", NEG_INF, MAX_DENORMAL, 0x1F80),
    # tininess after rounding, flush to zero
    "tiny_after_rounding_nearest": ("mulsd", ONE_PLUS_ULP, MAX_DENORMAL, 0x1F80),
    "tiny_after_rounding_zero": ("mulsd", ONE_PLUS_ULP, MAX_DENORMAL, 0x7F80),
    "exact_tiny_no_flags": ("mulsd", MIN_NORMAL, d(0.5), 0x1F80),
    "exact_tiny_flushed": ("mulsd", MIN_NORMAL, d(0.5), 0x9F80),
    "inexact_tiny_flushed_negative": ("divsd", MIN_NORMAL | NEG_ZERO, d(3.0), 0x9F80),
    # overflow per rounding mode
    "overflow_nearest": ("mulsd", MAX_FINITE, d(2.0), 0x1F80),
    "overflow_down": ("mulsd", MAX_FINITE, d(2.0), 0x3F80),
    "overflow_up_negative": ("mulsd", MAX_FINITE | NEG_ZERO, d(2.0), 0x5F80),
    "overflow_zero": ("addsd", MAX_FINITE, MAX_FINITE, 0x7F80),
    # signed zeros
    "exact_zero_sum_nearest": ("addsd", ONE, d(-1.0), 0x1F80),
    "exact_zero_sum_down": ("addsd", ONE, d(-1.0), 0x3F80),
    "inf_minus_inf": ("subsd", INF, INF, 0x1F80),
    # sticky flags only accumulate
    "sticky_flags_kept": ("addsd", ONE, ONE, 0x1F80 | 0x3F),
    "sticky_flags_accumulate": ("divsd", ONE, d(3.0), 0x1F80 | (3 << 13) | 0x15),
    # maxsd / minsd
    "max_zeros_returns_second": ("maxsd", ZERO, NEG_ZERO, 0x1F80),
    "max_zeros_returns_second_swapped": ("maxsd", NEG_ZERO, ZERO, 0x1F80),
    "min_zeros_returns_second": ("minsd", NEG_ZERO, ZERO, 0x1F80),
    "max_nan_first_returns_second": ("maxsd", QNAN_PAYLOAD, ONE, 0x1F80),
    "max_nan_second_returns_second": ("maxsd", ONE, QNAN_PAYLOAD, 0x1F80),
    "min_snan_second_returned_unquieted": ("minsd", ONE, SNAN, 0x1F80),
    "max_daz_returns_zero_for_denormal": ("maxsd", NEG_ZERO, MIN_DENORMAL, 0x1FC0),
    "max_daz_nan_returns_converted_second": ("maxsd", QNAN, MAX_DENORMAL | NEG_ZERO, 0x1FC0),
    "min_denormal_sets_de": ("minsd", ONE, MIN_DENORMAL, 0x1F80),
    # compares
    "comisd_greater": ("comisd", d(2.5), ONE, 0x1F80),
    "comisd_less": ("comisd", d(-2.0), ONE, 0x1F80),
    "comisd_equal_zeros": ("comisd", ZERO, NEG_ZERO, 0x1F80),
    "comisd_qnan_invalid": ("comisd", ONE, QNAN, 0x1F80),
    "ucomisd_qnan_quiet": ("ucomisd", ONE, QNAN, 0x1F80),
    "ucomisd_snan_invalid": ("ucomisd", SNAN, ONE, 0x1F80),
    "comisd_denormal_sets_de": ("comisd", MIN_DENORMAL, ONE, 0x1F80),
    "comisd_denormal_daz_equal_zero": ("comisd", MIN_DENORMAL, ZERO, 0x1FC0),
    # square root
    "sqrt_inexact": ("sqrtsd", 0, d(2.0), 0x1F80),
    "sqrt_inexact_up": ("sqrtsd", 0, d(2.0), 0x5F80),
    "sqrt_exact": ("sqrtsd", 0, d(9.0), 0x1F80),
    "sqrt_negative": ("sqrtsd", 0, d(-1.0), 0x1F80),
    "sqrt_negative_zero": ("sqrtsd", 0, NEG_ZERO, 0x1F80),
    "sqrt_denormal": ("sqrtsd", 0, MIN_DENORMAL, 0x1F80),
    # integer to double
    "cvtsi2sd64_exact": ("cvtsi2sd64", 0, 1 << 53, 0x1F80),
    "cvtsi2sd64_tie_even": ("cvtsi2sd64", 0, (1 << 53) + 1, 0x1F80),
    "cvtsi2sd64_tie_up": ("cvtsi2sd64", 0, (1 << 53) + 1, 0x5F80),
    "cvtsi2sd64_negative_down": ("cvtsi2sd64", 0, MASK64 - (1 << 53), 0x3F80),
    "cvtsi2sd64_int_min": ("cvtsi2sd64", 0, 1 << 63, 0x1F80),
    "cvtsi2sd32_ignores_high_half": ("cvtsi2sd32", 0, 0xDEADBEEF80000000, 0x7F80),
    # double to integer, truncating
    "cvttsd2si32_truncates": ("cvttsd2si32", 0, d(-2.5), 0x1F80),
    "cvttsd2si32_truncates_ignoring_rc": ("cvttsd2si32", 0, d(2.5), 0x5F80),
    "cvttsd2si32_in_range_edge": ("cvttsd2si32", 0, d(-2147483648.5), 0x1F80),
    "cvttsd2si32_out_of_range": ("cvttsd2si32", 0, d(2147483648.0), 0x1F80),
    "cvttsd2si32_nan": ("cvttsd2si32", 0, QNAN, 0x1F80),
    "cvttsd2si32_denormal_no_de": ("cvttsd2si32", 0, MIN_DENORMAL, 0x1F80),
    "cvttsd2si64_exact": ("cvttsd2si64", 0, d(-(2.0 ** 63)), 0x1F80),
    "cvttsd2si64_out_of_range": ("cvttsd2si64", 0, d(2.0 ** 63), 0x1F80),
    "cvttsd2si64_inf": ("cvttsd2si64", 0, NEG_INF, 0x1F80),
    "cvttsd2si64_large_exact": ("cvttsd2si64", 0, d(9223372036854774784.0), 0x1F80),
}
