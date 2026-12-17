"""Exact model of the SSE2 scalar-double instructions behind the Daedalus f64 opcodes.

The shipping interpreter executes the host CPU's own instruction for each f64
opcode under the thread's live MXCSR (stub/src/daedalus_fp64.asm). This module
is the reference VM's implementation of the same opcodes: 64-bit patterns in,
64-bit pattern and MXCSR status flags out, computed in exact rational
arithmetic so every rounding mode, DAZ, FTZ and every sticky flag is decided
rather than approximated.

Hardware is the authority, not IEEE 754 prose and not QEMU. Each rule below was
fitted to a real x64 CPU and is pinned by tests/test_daedalus_fp_model.py
(recorded digests) and tests/test_fp64_hardware.py (the live CPU):

  * add/sub/mul/div with a NaN operand return the FIRST operand quieted when it
    is a NaN, else the second quieted; #I only for a signalling NaN; no #D.
  * finite / zero raises #Z alone, even for a denormal dividend.
  * a denormal operand that is consumed raises #D unless DAZ is set.
  * tininess is detected AFTER rounding; FTZ flushes every tiny result, exact
    or not, to a signed zero with #U and #P.
  * MAXSD/MINSD return the SECOND operand when either is a NaN (with #I) or
    both are zero, and the returned value is DAZ-converted.
  * COMISD raises #I on any NaN, UCOMISD only on a signalling one.
  * CVTTSD2SI yields the integer indefinite value with #I for a NaN, an
    infinity or an out-of-range value; a denormal input converts to 0 with #P
    and no #D.

Unmasked exceptions are not modeled: `execute` refuses to run with any of the
six mask bits clear (see FpUnmasked).
"""
from __future__ import annotations

from fractions import Fraction
from math import isqrt

IE, DE, ZE, OE, UE, PE = 1, 2, 4, 8, 16, 32
STATUS = 0x3F
DAZ, FTZ, MASKS = 1 << 6, 1 << 15, 0x1F80
RC_SHIFT = 13
MXCSR_DEFAULT = 0x1F80
MXCSR_WRITABLE = 0xFFFF
SIGN, FRAC, QUIET, INF = 1 << 63, (1 << 52) - 1, 1 << 51, 0x7FF << 52
DEFAULT_NAN, MAXF = 0xFFF8000000000000, INF - 1
MASK64 = (1 << 64) - 1
TWO = Fraction(2)
MIN_NORMAL, QUANTUM, OVERFLOW = TWO ** -1022, TWO ** -1074, TWO ** 1024

# COMISD/UCOMISD outcome as the opcode pushes it: CF | PF << 2 | ZF << 6.
COMI_GREATER, COMI_LESS, COMI_EQUAL, COMI_UNORDERED = 0x00, 0x01, 0x40, 0x45

#: x86 mnemonic -> Daedalus opcode mnemonic, for every instruction an f64
#: opcode implements.
X86_TO_VM = {
    "addsd": "f64add", "subsd": "f64sub", "mulsd": "f64mul", "divsd": "f64div",
    "maxsd": "f64max", "minsd": "f64min", "sqrtsd": "f64sqrt",
    "comisd": "f64comi", "ucomisd": "f64ucomi",
    "cvtsi2sd64": "i64tof64",
    "cvttsd2si32": "f64toi32t", "cvttsd2si64": "f64toi64t",
    "cvtss2sd": "f32tof64", "cvtsd2ss": "f64tof32",
}
VM_TO_X86 = {vm: x86 for x86, vm in X86_TO_VM.items()}
#: Opcodes that pop two operands (first = x86 destination, second = source).
BINARY_OPCODES = frozenset({
    "f64add", "f64sub", "f64mul", "f64div", "f64max", "f64min",
    "f64comi", "f64ucomi",
})
#: Opcodes that replace the top of the stack.
UNARY_OPCODES = frozenset({"f64sqrt", "i64tof64", "f64toi32t", "f64toi64t",
                           "f32tof64", "f64tof32"})
OPCODES = BINARY_OPCODES | UNARY_OPCODES


class FpUnmasked(Exception):
    """An f64 opcode was executed with an SSE exception unmasked.

    The real CPU would raise #XM before committing anything when the operation
    signals that exception; the reference VM has no fault delivery to compare
    against (and Unicorn never raises one), so it refuses the whole mode."""


def _exp(x): return (x >> 52) & 0x7FF
def is_nan(x): return _exp(x) == 0x7FF and (x & FRAC) != 0
def is_snan(x): return is_nan(x) and not (x & QUIET)
def is_inf(x): return (x & ~SIGN) == INF
def is_zero(x): return (x & ~SIGN) == 0
def is_den(x): return _exp(x) == 0 and (x & FRAC) != 0
def sign(x): return x >> 63


def to_frac(x):
    """Exact value of a finite double."""
    e, f = _exp(x), x & FRAC
    mag = Fraction(f | ((1 << 52) if e else 0)) * TWO ** (max(e, 1) - 1075)
    return -mag if sign(x) else mag


def _round_int(q, rc, negative):
    """Round q >= 0 to an integer in rounding mode rc; -> (n, inexact)."""
    n = q.numerator // q.denominator
    rem = q - n
    if rem == 0:
        return n, False
    if rc == 0:
        if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and (n & 1)):
            n += 1
    elif rc == 1:                         # toward -inf
        n += 1 if negative else 0
    elif rc == 2:                         # toward +inf
        n += 0 if negative else 1
    return n, True


def _floor_log2(mag):
    e = mag.numerator.bit_length() - mag.denominator.bit_length()
    return e - 1 if TWO ** e > mag else e


def round_pack(negative, mag, mxcsr):
    """Round the exact magnitude mag > 0 to a double; -> (bits, flags)."""
    rc = (mxcsr >> RC_SHIFT) & 3
    s = SIGN if negative else 0
    e = _floor_log2(mag)
    n_u, inexact_u = _round_int(mag / TWO ** (e - 52), rc, negative)
    value_u = n_u * TWO ** (e - 52)       # rounded with an unbounded exponent
    if value_u >= OVERFLOW:
        to_inf = rc == 0 or (rc == 1 and negative) or (rc == 2 and not negative)
        return s | (INF if to_inf else MAXF), OE | PE
    if value_u >= MIN_NORMAL:             # not tiny: tininess is AFTER rounding
        e2 = _floor_log2(value_u)
        return (s | ((e2 + 1023) << 52)
                | (int(value_u / TWO ** (e2 - 52)) - (1 << 52))), \
            (PE if inexact_u else 0)
    if mxcsr & FTZ:                       # flushes exact tiny results too
        return s, UE | PE
    n, inexact = _round_int(mag / QUANTUM, rc, negative)
    return s | n, ((UE | PE) if inexact else 0)   # n may be 2^52 (min normal)


def _daz(x, mxcsr):
    return (x & SIGN) if (mxcsr & DAZ) and is_den(x) else x


def arith(op, a, b, mxcsr):
    """ADDSD/SUBSD/MULSD/DIVSD a, b -> (bits, flags)."""
    if is_nan(a) or is_nan(b):
        return ((a if is_nan(a) else b) | QUIET), \
            (IE if is_snan(a) or is_snan(b) else 0)
    a, b = _daz(a, mxcsr), _daz(b, mxcsr)
    rc = (mxcsr >> RC_SHIFT) & 3
    de = DE if (is_den(a) or is_den(b)) else 0
    sa, sb = sign(a), sign(b)
    if op == "subsd":
        sb ^= 1
        op = "addsd"
    if op == "addsd":
        if is_inf(a) or is_inf(b):
            if is_inf(a) and is_inf(b) and sa != sb:
                return DEFAULT_NAN, IE
            return INF | ((sa if is_inf(a) else sb) << 63), de
        r = (abs(to_frac(a)) * (-1 if sa else 1)
             + abs(to_frac(b)) * (-1 if sb else 1))
        if r == 0:
            if is_zero(a) and is_zero(b) and sa == sb:
                return sa << 63, de
            return (SIGN if rc == 1 else 0), de
        bits, flags = round_pack(r < 0, abs(r), mxcsr)
        return bits, flags | de
    s = sa ^ sb
    if op == "mulsd":
        if (is_inf(a) and is_zero(b)) or (is_zero(a) and is_inf(b)):
            return DEFAULT_NAN, IE
        if is_inf(a) or is_inf(b):
            return INF | (s << 63), de
        if is_zero(a) or is_zero(b):
            return s << 63, de
        bits, flags = round_pack(
            bool(s), abs(to_frac(a)) * abs(to_frac(b)), mxcsr)
        return bits, flags | de
    if op != "divsd":
        raise ValueError(f"not a scalar-double arithmetic instruction: {op!r}")
    if (is_inf(a) and is_inf(b)) or (is_zero(a) and is_zero(b)):
        return DEFAULT_NAN, IE
    if is_inf(a):
        return INF | (s << 63), de
    if is_inf(b):
        return s << 63, de
    if is_zero(b):
        return INF | (s << 63), ZE          # #Z alone, no #D
    if is_zero(a):
        return s << 63, de
    bits, flags = round_pack(
        bool(s), abs(to_frac(a)) / abs(to_frac(b)), mxcsr)
    return bits, flags | de


def sqrt(b, mxcsr):
    """SQRTSD -> (bits, flags)."""
    if is_nan(b):
        return b | QUIET, (IE if is_snan(b) else 0)
    b = _daz(b, mxcsr)
    if is_zero(b):
        return b, 0
    if sign(b):
        return DEFAULT_NAN, IE
    if is_inf(b):
        return b, 0
    de = DE if is_den(b) else 0
    k = 1200
    scaled = to_frac(b) * TWO ** (2 * k)               # an integer
    root = isqrt(scaled.numerator)
    mag = Fraction(root) / TWO ** k
    if root * root != scaled.numerator:
        mag += Fraction(1, 2 ** (k + 4))               # sticky
    bits, flags = round_pack(False, mag, mxcsr)
    return bits, flags | de


def _cmp_value(x):
    return (Fraction(-1 if sign(x) else 1) * TWO ** 2000
            if is_inf(x) else to_frac(x))


def _minmax_pick(op, a, b, mxcsr):
    """-> (takes_first, flags) for MAXSD/MINSD a, b."""
    if is_nan(a) or is_nan(b):
        return False, IE
    ca, cb = _daz(a, mxcsr), _daz(b, mxcsr)
    de = DE if (is_den(ca) or is_den(cb)) else 0
    if is_zero(ca) and is_zero(cb):
        return False, de
    fa, fb = _cmp_value(ca), _cmp_value(cb)
    if op == "maxsd":
        return fa > fb, de
    if op == "minsd":
        return fa < fb, de
    raise ValueError(f"not MAXSD/MINSD: {op!r}")


def minmax(op, a, b, mxcsr):
    """MAXSD/MINSD a, b -> (bits, flags). The returned operand is
    DAZ-converted, also when it is returned because the other one is a NaN."""
    first, flags = _minmax_pick(op, a, b, mxcsr)
    return _daz(a if first else b, mxcsr), flags


def comi(op, a, b, mxcsr):
    """COMISD/UCOMISD a, b -> (CF | PF << 2 | ZF << 6, flags)."""
    if op not in ("comisd", "ucomisd"):
        raise ValueError(f"not COMISD/UCOMISD: {op!r}")
    if is_nan(a) or is_nan(b):
        return COMI_UNORDERED, \
            (IE if (is_snan(a) or is_snan(b) or op == "comisd") else 0)
    a, b = _daz(a, mxcsr), _daz(b, mxcsr)
    de = DE if (is_den(a) or is_den(b)) else 0
    fa, fb = _cmp_value(a), _cmp_value(b)
    return (COMI_GREATER if fa > fb else COMI_LESS if fa < fb
            else COMI_EQUAL), de


def cvtsi2sd64(value, mxcsr):
    """CVTSI2SD xmm, r/m64 -> (bits, flags): rounds under MXCSR.RC."""
    value &= MASK64
    value -= (1 << 64) if value >> 63 else 0
    if value == 0:
        return 0, 0
    return round_pack(value < 0, Fraction(abs(value)), mxcsr)


def cvtsi2sd32(value):
    """CVTSI2SD xmm, r/m32 -> bits: every int32 is exact, no flag is raised.
    Lifted through integer VM ops (no opcode); here for the hardware tests."""
    value &= 0xFFFFFFFF
    value -= (1 << 32) if value >> 31 else 0
    if value == 0:
        return 0
    bits, flags = round_pack(value < 0, Fraction(abs(value)), MXCSR_DEFAULT)
    assert flags == 0
    return bits


def cvttsd2si(b, bits, mxcsr):
    """CVTTSD2SI r32/r64 -> (zero-extended integer, flags)."""
    indefinite = 1 << (bits - 1)
    if is_nan(b) or is_inf(b):
        return indefinite, IE
    v = to_frac(_daz(b, mxcsr))
    n, inexact = _round_int(abs(v), 3, v < 0)
    n = -n if v < 0 else n
    if not -(1 << (bits - 1)) <= n < (1 << (bits - 1)):
        return indefinite, IE
    return n & ((1 << bits) - 1), (PE if inexact else 0)


def cvtss2sd(b, mxcsr):
    """CVTSS2SD -> (bits, flags). The single in the low dword of `b` widens
    exactly: every float32 value is a double, so nothing rounds and no FTZ,
    #O, #U or #P can arise. A signalling NaN is quieted with #I (the payload
    moves up 29 bits); a denormal input raises #D, or is read as a signed
    zero without #D under DAZ."""
    b &= 0xFFFFFFFF
    negative = b >> 31
    exponent = (b >> 23) & 0xFF
    fraction = b & 0x7FFFFF
    sign_bit = negative << 63
    if exponent == 0xFF:
        if fraction == 0:
            return sign_bit | INF, 0
        quiet = not (fraction & 0x400000)
        return sign_bit | INF | QUIET | (fraction << 29), (IE if quiet else 0)
    if exponent == 0 and fraction == 0:
        return sign_bit, 0
    if exponent == 0 and (mxcsr & DAZ):
        return sign_bit, 0
    if exponent == 0:
        magnitude = Fraction(fraction, 1 << 149)
        flags = DE
    else:
        magnitude = Fraction((1 << 23) | fraction) * TWO ** (exponent - 150)
        flags = 0
    bits, rounding = round_pack(bool(negative), magnitude, mxcsr)
    assert rounding == 0, "every float32 is exact as a double"
    return bits, flags


F32_INF, F32_QUIET, F32_MAXF = 0x7F800000, 0x00400000, 0x7F7FFFFF
F32_MIN_NORMAL, F32_QUANTUM, F32_OVERFLOW = TWO ** -126, TWO ** -149, TWO ** 128


def round_pack32(negative, mag, mxcsr):
    """Round the exact magnitude mag > 0 to a single; -> (bits, flags). The
    same contract as round_pack: tininess after rounding, FTZ flushes every
    tiny result (exact ones too) to a signed zero with #U and #P."""
    rc = (mxcsr >> RC_SHIFT) & 3
    s = (1 << 31) if negative else 0
    e = _floor_log2(mag)
    n_u, inexact_u = _round_int(mag / TWO ** (e - 23), rc, negative)
    value_u = n_u * TWO ** (e - 23)
    if value_u >= F32_OVERFLOW:
        to_inf = rc == 0 or (rc == 1 and negative) or (rc == 2 and not negative)
        return s | (F32_INF if to_inf else F32_MAXF), OE | PE
    if value_u >= F32_MIN_NORMAL:
        e2 = _floor_log2(value_u)
        return (s | ((e2 + 127) << 23)
                | (int(value_u / TWO ** (e2 - 23)) - (1 << 23))), \
            (PE if inexact_u else 0)
    if mxcsr & FTZ:
        return s, UE | PE
    n, inexact = _round_int(mag / F32_QUANTUM, rc, negative)
    return s | n, ((UE | PE) if inexact else 0)   # n may be 2^23 (min normal)


def cvtsd2ss(b, mxcsr):
    """CVTSD2SS -> (bits, flags), the single zero-extended to 64 bits. A NaN
    keeps its sign and the top 22 bits of its payload, quieted (#I for a
    signalling one); a denormal input raises #D, or is a signed zero under
    DAZ; everything else rounds under MXCSR.RC to the float32 range."""
    negative = sign(b)
    if is_nan(b):
        return ((negative << 31) | F32_INF | F32_QUIET
                | ((b & FRAC) >> 29)), (IE if is_snan(b) else 0)
    if is_inf(b):
        return (negative << 31) | F32_INF, 0
    b = _daz(b, mxcsr)
    if is_zero(b):
        return negative << 31, 0
    de = DE if is_den(b) else 0
    bits, flags = round_pack32(bool(negative), abs(to_frac(b)), mxcsr)
    return bits, flags | de


def compute(x86_op, a, b, mxcsr):
    """One instruction by its x86 name -> (value, flags). Binary instructions
    take (a, b) = (destination, source); unary ones take their operand in b."""
    if x86_op in ("addsd", "subsd", "mulsd", "divsd"):
        return arith(x86_op, a, b, mxcsr)
    if x86_op in ("maxsd", "minsd"):
        return minmax(x86_op, a, b, mxcsr)
    if x86_op in ("comisd", "ucomisd"):
        return comi(x86_op, a, b, mxcsr)
    if x86_op == "sqrtsd":
        return sqrt(b, mxcsr)
    if x86_op == "cvtsi2sd64":
        return cvtsi2sd64(b, mxcsr)
    if x86_op == "cvtsi2sd32":
        return cvtsi2sd32(b), 0
    if x86_op == "cvttsd2si32":
        return cvttsd2si(b, 32, mxcsr)
    if x86_op == "cvttsd2si64":
        return cvttsd2si(b, 64, mxcsr)
    if x86_op == "cvtss2sd":
        return cvtss2sd(b, mxcsr)
    if x86_op == "cvtsd2ss":
        return cvtsd2ss(b, mxcsr)
    raise ValueError(f"unmodeled instruction {x86_op!r}")


def execute(mnemonic, a, b, mxcsr):
    """Run one Daedalus f64 opcode -> (value, new_mxcsr).

    `a` is the deeper stack operand and `b` the top one; unary opcodes read
    only `b`. Status flags accumulate (they are sticky); control bits never
    change. Raises FpUnmasked unless all six exceptions are masked."""
    if mnemonic not in VM_TO_X86:
        raise ValueError(f"not an f64 opcode: {mnemonic!r}")
    if mxcsr & ~MXCSR_WRITABLE:
        raise ValueError(f"MXCSR 0x{mxcsr:X} has reserved bits set")
    if (mxcsr & MASKS) != MASKS:
        raise FpUnmasked(
            f"{mnemonic} with an unmasked SSE exception (MXCSR 0x{mxcsr:04X})")
    value, flags = compute(VM_TO_X86[mnemonic], a & MASK64, b & MASK64, mxcsr)
    return value & MASK64, mxcsr | flags


# --- where Unicorn (QEMU softfloat) is not the CPU ---------------------------
#
# Unicorn 2.1.4 never sets an MXCSR status flag, so flags always come from this
# model and from hardware. Its VALUES differ from a real CPU in exactly three
# corners; `unicorn_divergence` names the corner a case falls into so the
# differential oracle can exclude that one value and nothing else.

def _x87_picks_second(a, b):
    """QEMU's x86 NaN choice for two NaN operands (the x87 rule): a quiet NaN
    over a signalling one, otherwise the larger significand, and on a tie the
    positive one. True when it returns the second operand, where SSE returns
    the first."""
    if is_snan(a) != is_snan(b):
        return is_snan(a)
    fa, fb = a & FRAC, b & FRAC
    if fa != fb:
        return fa < fb
    return sign(a) > sign(b)


def unicorn_divergence(x86_op, a, b, mxcsr):
    """Name the documented Unicorn-vs-hardware value corner, or None.

    "ftz-tiny":   FTZ is set and the hardware flush changes the result
                  (Unicorn ignores FTZ and returns the denormal).
    "minmax-daz": MAXSD/MINSD with DAZ set return a denormal operand
                  (hardware returns it DAZ-converted, as a signed zero).
    "two-nan":    ADDSD/SUBSD/MULSD/DIVSD with two NaN operands where the x87
                  choice is the second one (SSE always returns the first)."""
    a &= MASK64
    b &= MASK64
    if x86_op in ("addsd", "subsd", "mulsd", "divsd"):
        if is_nan(a) and is_nan(b):
            return "two-nan" if _x87_picks_second(a, b) else None
    if x86_op in ("addsd", "subsd", "mulsd", "divsd", "sqrtsd"):
        if mxcsr & FTZ:
            flushed, _ = compute(x86_op, a, b, mxcsr)
            kept, _ = compute(x86_op, a, b, mxcsr & ~FTZ)
            if flushed != kept:
                return "ftz-tiny"
        return None
    if x86_op in ("maxsd", "minsd") and (mxcsr & DAZ):
        first, _ = _minmax_pick(x86_op, a, b, mxcsr)
        if is_den(a if first else b):
            return "minmax-daz"
    return None
