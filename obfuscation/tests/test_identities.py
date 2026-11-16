"""Exhaustive checks of the math the pass relies on (no toolchain needed).

Every MBA identity and every opaque-predicate form in
``obfuscation/src/LetheObfuscation.cpp`` (substituteMBA / emitOpaqueTrue) is
written out here in the same shape and checked:

  * MBA: all 65,536 operand pairs in Z/2^8, all 2^32 would be too slow in
    Python, so Z/2^16 is covered by 300k random pairs plus every pair from a
    set of boundary values, and Z/2^32 / Z/2^64 by random + boundary pairs.
  * predicates: every x in Z/2^16 and 2^20 sampled x in Z/2^32 must make the
    predicate TRUE (a false predicate would divert real control flow into a
    bogus block).

The end-to-end counterpart, which runs the C++ implementation itself over
all Z/2^8 pairs, is tests/corpus/mba_exhaustive.c in the oracle.
"""
from __future__ import annotations

import random

import pytest


def _ops(n: int):
    m = (1 << n) - 1
    return {
        # name: (reference, [identities as lethe emits them])
        "add": (lambda a, b: (a + b) & m, [
            lambda a, b: ((a ^ b) + ((a & b) << 1)) & m,
            lambda a, b: ((a | b) + (a & b)) & m,
        ]),
        "sub": (lambda a, b: (a - b) & m, [
            lambda a, b: ((a ^ b) - (((~a & m) & b) << 1)) & m,
            lambda a, b: ((a & (~b & m)) - ((~a & m) & b)) & m,
        ]),
        "xor": (lambda a, b: a ^ b, [
            lambda a, b: ((a | b) - (a & b)) & m,
            lambda a, b: ((a + b) - ((a & b) << 1)) & m,
        ]),
        "and": (lambda a, b: a & b, [
            lambda a, b: ((a | b) - (a ^ b)) & m,
            lambda a, b: ((a + b) - (a | b)) & m,
        ]),
        "or": (lambda a, b: a | b, [
            lambda a, b: ((a & b) + (a ^ b)) & m,
            lambda a, b: (b + (a & (~b & m))) & m,
        ]),
    }


def _boundary(n: int) -> "list[int]":
    m = (1 << n) - 1
    vals = {0, 1, 2, 3, m, m - 1, m >> 1, (m >> 1) + 1, 0x55 & m, 0xAA & m}
    for k in range(n):
        vals |= {1 << k, (1 << k) - 1, m ^ (1 << k)}
    return sorted(v & m for v in vals)


def _pairs(n: int, count: int, seed: int):
    if n == 8:
        return [(a, b) for a in range(256) for b in range(256)]
    rng = random.Random(seed)
    m = (1 << n) - 1
    b = _boundary(n)
    return [(x, y) for x in b for y in b] + \
           [(rng.getrandbits(n), rng.getrandbits(n)) for _ in range(count)]


@pytest.mark.parametrize("bits,count", [(8, 0), (16, 300_000), (32, 100_000), (64, 100_000)])
def test_mba_identities_are_exact(bits, count):
    pairs = _pairs(bits, count, seed=bits)
    for name, (ref, idents) in _ops(bits).items():
        for k, ident in enumerate(idents):
            bad = next(((a, b) for a, b in pairs if ident(a, b) != ref(a, b)), None)
            assert bad is None, f"{name} identity #{k} wrong in Z/2^{bits} at {bad}"


def _predicates(n: int):
    m = (1 << n) - 1
    return [
        ("x*(x+1) even", lambda x: ((x * ((x + 1) & m)) & m & 1) == 0),
        ("x*x+x even", lambda x: (((x * x) + x) & m & 1) == 0),
        ("x*(x^1) even", lambda x: ((x * (x ^ 1)) & m & 1) == 0),
        ("x*x-x even", lambda x: (((x * x) - x) & m & 1) == 0),
        ("(x|1)^2 == 1 mod 8", lambda x: (((x | 1) * (x | 1)) & m & 7) == 1),
    ]


@pytest.mark.parametrize("bits", [8, 16, 32])
def test_opaque_predicates_are_always_true(bits):
    if bits <= 16:
        xs = range(1 << bits)
    else:
        rng = random.Random(1234)
        xs = _boundary(bits) + [rng.getrandbits(bits) for _ in range(1 << 20)]
    for name, pred in _predicates(bits):
        bad = next((x for x in xs if not pred(x)), None)
        assert bad is None, f"predicate {name!r} is FALSE in Z/2^{bits} for x={bad}"


def test_textbook_predicates_mod_2n_facts():
    """Pins down the facts behind the comment in emitOpaqueTrue (an earlier
    draft got them wrong): 7*y*y - 1 != x*x DOES hold in Z/2^n (squares are
    0/1/4 mod 8, 7y^2-1 is 3/6/7 mod 8), whereas x*x != 3*y*y is false at
    x = y = 0 in any ring, so it can never be used as an opaque-true."""
    m = 0xFF
    assert all(((7 * y * y - 1) & m) != ((x * x) & m)
               for x in range(256) for y in range(256))
    assert any(((x * x) & m) == ((3 * y * y) & m)
               for x in range(256) for y in range(256))
