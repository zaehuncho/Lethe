"""Exact model of the Daedalus integer opcodes at canonical 0xD0..0xDD.

The reference VM (daedalus_ref.py) executes these through the functions below;
the C interpreter (stub/src/daedalus_vm.c) implements the same contracts. They
are the VM backend for x64 instructions that have no short bytecode form:

* ``udiv128`` / ``sdiv128``: the 128/64-bit division of 64-bit DIV / IDIV.
  Stack ``[hi, lo, divisor] -> [quotient, remainder, ok]``. ``ok`` is 0 when
  the quotient does not fit in 64 bits (unsigned) or in a signed 64-bit value
  (signed); quotient and remainder are then 0. A zero divisor is a VM fault:
  the lifter checks it first and raises the guest's #DE itself.
* ``lzcnt64``: ``[x] -> [count of leading zero bits, 64 for x == 0]``.
* ``cmpxchg{8,16,32,64}``: ``[addr, expected, new] -> [old]``; compare the
  value at ``addr`` (width w) with ``expected`` and store ``new`` when equal,
  as one bus-locked operation.
* ``cpuid``: ``[leaf, subleaf] -> [eax, ebx, ecx, edx]``. The C interpreter
  executes the host CPU's CPUID; the reference VM asks a caller-supplied model.
* ``rep_stos{8,16,32,64}``: ``[dest_cell, count_cell, value] -> []``. The two
  cells are 64-bit VM locals (the guest RDI and RCX). While the count is not
  zero, store the low w bits of ``value`` at the destination, advance it by
  w/8 bytes and decrement the count; both cells are written after every
  element, so a fault leaves the progress a native ``rep stos`` would show.
  DF is assumed clear (the Win64 ABI guarantees it at function entry and at
  every call return, and the lifter refuses STD).
* ``xgetbv``: ``[xcr] -> [eax, edx]``. The C interpreter executes the host's
  XGETBV (a #GP for an unsupported XCR, #UD without OSXSAVE, both presented
  at the guest instruction); the reference VM asks a caller-supplied model.
* ``bsr32``: ``[dst, src] -> [result]``. The C interpreter executes the host's
  ``bsr r32, r32`` with the destination register holding ``dst`` first. For a
  nonzero source that is the zero-extended index of its highest set bit
  (``bsr32_nonzero``); for a zero source it is whatever this CPU leaves, which
  differs between vendors in the upper half, so the reference VM asks a
  caller-supplied model, as for ``cpuid``.
"""
from __future__ import annotations

MASK64 = (1 << 64) - 1
SIGN64 = 1 << 63

DIVIDE_OPCODES = frozenset({"udiv128", "sdiv128"})
CMPXCHG_OPCODES = {"cmpxchg8": 1, "cmpxchg16": 2, "cmpxchg32": 4, "cmpxchg64": 8}
REP_STOS_OPCODES = {"rep_stos8": 1, "rep_stos16": 2, "rep_stos32": 4,
                    "rep_stos64": 8}
OPCODES = (DIVIDE_OPCODES | frozenset(CMPXCHG_OPCODES)
           | frozenset(REP_STOS_OPCODES)
           | frozenset({"lzcnt64", "cpuid", "xgetbv", "bsr32"}))


class DivideByZero(ArithmeticError):
    """udiv128/sdiv128 with a zero divisor (a VM fault, never a guest result)."""


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def udiv128(hi: int, lo: int, divisor: int) -> tuple[int, int, int]:
    """Unsigned (hi:lo) / divisor -> (quotient, remainder, ok)."""
    hi &= MASK64
    lo &= MASK64
    divisor &= MASK64
    if divisor == 0:
        raise DivideByZero("udiv128 by zero")
    if hi >= divisor:                  # quotient needs more than 64 bits
        return 0, 0, 0
    dividend = (hi << 64) | lo
    return dividend // divisor, dividend % divisor, 1


def sdiv128(hi: int, lo: int, divisor: int) -> tuple[int, int, int]:
    """Signed (hi:lo) / divisor truncated toward zero -> (quotient, remainder,
    ok). The remainder takes the dividend's sign, as IDIV's does."""
    divisor &= MASK64
    if divisor == 0:
        raise DivideByZero("sdiv128 by zero")
    dividend = _signed(((hi & MASK64) << 64) | (lo & MASK64), 128)
    d = _signed(divisor, 64)
    quotient = abs(dividend) // abs(d)
    if (dividend < 0) != (d < 0):
        quotient = -quotient
    remainder = dividend - quotient * d
    if not -(1 << 63) <= quotient <= (1 << 63) - 1:
        return 0, 0, 0
    return quotient & MASK64, remainder & MASK64, 1


def lzcnt64(value: int) -> int:
    value &= MASK64
    return 64 - value.bit_length()


def bsr32_nonzero(source: int) -> int:
    """`bsr r32` for a nonzero source: the index of the highest set bit,
    zero-extended into the 64-bit register (a 32-bit write)."""
    source &= 0xFFFFFFFF
    if not source:
        raise ValueError("bsr32 of zero is the host's choice, not modeled here")
    return source.bit_length() - 1


def cmpxchg(old: int, expected: int, new: int, size: int) -> tuple[int, int | None]:
    """(old memory value, value to store or None). Values are width-masked."""
    mask = (1 << (8 * size)) - 1
    old &= mask
    if old == expected & mask:
        return old, new & mask
    return old, None


def fixed_cpuid(table: dict[tuple[int, int], tuple[int, int, int, int]]):
    """A cpuid model answering from ``table``; unknown leaves return zeros
    (what CPUs return above their maximum basic leaf varies, so tests that
    need such a leaf name it)."""
    def model(leaf: int, subleaf: int) -> tuple[int, int, int, int]:
        return table.get((leaf & 0xFFFFFFFF, subleaf & 0xFFFFFFFF), (0, 0, 0, 0))
    return model
