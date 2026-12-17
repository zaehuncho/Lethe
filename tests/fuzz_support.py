"""Seeded mutators shared by the Python fuzz tests (``tests/test_fuzz_*.py``).

The default run is short so the suite stays fast. Two environment variables
scale it without code changes:

``LETHE_FUZZ_ITERATIONS``  cases per fuzz target (overrides each default)
``LETHE_FUZZ_SEED``        base seed (default fixed, so a failure reproduces)

A failure message always names the seed and case index; rerun with the same
``LETHE_FUZZ_SEED`` and at least that many iterations to reproduce it.
"""
from __future__ import annotations

import base64
import os
import random
import struct
from typing import Callable, Sequence

DEFAULT_SEED = 0x4C455448


def iterations(default: int) -> int:
    raw = os.environ.get("LETHE_FUZZ_ITERATIONS", "").strip()
    return max(1, int(raw, 0)) if raw else default


def seed() -> int:
    raw = os.environ.get("LETHE_FUZZ_SEED", "").strip()
    return int(raw, 0) if raw else DEFAULT_SEED


def rng(target: str) -> random.Random:
    """One independent, reproducible stream per fuzz target."""
    return random.Random(f"{seed()}:{target}")


_INTERESTING_32 = (0, 1, 2, 4, 5, 12, 16, 32, 64, 65, 127, 128, 255, 256, 1023, 1024,
                   1025, 2047, 2048, 2304, 4096, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
                   0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
_INTERESTING_8 = (0, 1, 2, 3, 4, 5, 0x7F, 0x80, 0xFE, 0xFF)


def mutate_bytes(r: random.Random, data: bytes, splice: Sequence[bytes] = (),
                 *, max_size: int = 1 << 16, rounds: int | None = None) -> bytes:
    """Byte-level mutation in the style of libFuzzer's default mutators."""
    buf = bytearray(data)
    for _ in range(rounds if rounds is not None else r.randint(1, 6)):
        op = r.randrange(12)
        pos = r.randrange(len(buf)) if buf else 0
        if op in (0, 1) and buf:
            buf[pos] ^= 1 << r.randrange(8)
        elif op == 2 and buf:
            buf[pos] = r.randrange(256)
        elif op == 3 and buf:
            buf[pos] = r.choice(_INTERESTING_8)
        elif op in (4, 5) and len(buf) >= 4:
            at = r.randrange(len(buf) - 3)
            fmt = r.choice((">I", "<I", "<H", ">H"))
            value = r.choice(_INTERESTING_32) & (0xFFFF if fmt.endswith("H") else 0xFFFFFFFF)
            struct.pack_into(fmt, buf, at, value)
        elif op == 6:
            del buf[r.randrange(len(buf) + 1):]
        elif op == 7:
            buf[pos:pos] = r.randbytes(r.randint(1, 64))
        elif op == 8 and buf:
            del buf[pos:pos + r.randint(1, 64)]
        elif op == 9 and buf:
            start = r.randrange(len(buf))
            buf[pos:pos] = buf[start:start + r.randint(1, 128)]
        elif op == 10 and splice:
            other = r.choice(splice)
            if other:
                start = r.randrange(len(other))
                chunk = other[start:start + r.randint(1, len(other))]
                buf[pos:pos + len(chunk)] = chunk
        else:
            buf += r.randbytes(r.randint(1, 32))
        if len(buf) > max_size:
            del buf[max_size:]
    return bytes(buf)


_STRINGS = ("", "a", "\x00", "\ud800", "\udfff", " ", "￿", "€", "😀", "null",
            "0", "-1", "1e309", "NaN", "{}", "[]", "=", "====", "AAAA", "AA==", "A",
            "AAAAAAAAAAAAAAAAAAAAAA==", "../../etc/passwd", "%00", "\\", "\"", " " * 70,
            "3.0.0", "9.9.9", "f" * 64, "F" * 64, "0" * 64, "x" * 5000)


def random_json(r: random.Random, depth: int = 0):
    kind = r.randrange(10 if depth < 3 else 7)
    if kind == 0:
        return None
    if kind == 1:
        return r.choice((True, False))
    if kind == 2:
        return r.choice((0, 1, -1, 2 ** 31, 2 ** 63, 2 ** 64, -(2 ** 63) - 1, 10 ** 30,
                         1_800_000_000_000, r.randint(-10 ** 6, 10 ** 6)))
    if kind == 3:
        return r.choice((0.0, -0.0, 1.5, 1e308, -1e308, 1e-308))
    if kind == 4:
        return r.choice(_STRINGS)
    if kind == 5:
        return base64.b64encode(r.randbytes(r.choice((0, 1, 16, 31, 32, 33, 64, 65, 144,
                                                       r.randint(0, 600))))).decode()
    if kind == 6:
        return "".join(chr(r.randrange(0x20, 0x2FFF)) for _ in range(r.randint(0, 40)))
    if kind == 7:
        return [random_json(r, depth + 1) for _ in range(r.randint(0, 4))]
    if kind == 8:
        return {r.choice(_STRINGS[:12]) + str(i): random_json(r, depth + 1)
                for i in range(r.randint(0, 4))}
    return {}


def mutate_b64_value(r: random.Random, value: str) -> str:
    """Decode a base64 field, mutate the bytes, re-encode (keeps it reaching parsers)."""
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raw = value.encode("utf-8", "surrogatepass")
    return base64.b64encode(mutate_bytes(r, raw, max_size=4096)).decode()


def mutate_json(r: random.Random, value, *, mutate_leaf: Callable | None = None):
    """Structure-aware JSON mutation: one change somewhere in the tree."""
    if isinstance(value, dict) and value and r.randrange(4):
        key = r.choice(sorted(value))
        out = dict(value)
        op = r.randrange(6)
        if op == 0:
            del out[key]
        elif op == 1:
            out[key + r.choice(("", "_", "\x00"))] = random_json(r)
            if r.randrange(2):
                out.pop(key, None)
        elif op == 2:
            out[r.choice(_STRINGS[:10]) or "extra"] = random_json(r)
        else:
            out[key] = mutate_json(r, value[key], mutate_leaf=mutate_leaf)
        return out
    if isinstance(value, list) and value and r.randrange(3):
        out = list(value)
        index = r.randrange(len(out))
        out[index] = mutate_json(r, out[index], mutate_leaf=mutate_leaf)
        return out
    if isinstance(value, str) and r.randrange(3) == 0:
        return mutate_b64_value(r, value)
    if isinstance(value, int) and not isinstance(value, bool) and r.randrange(2):
        return value + r.choice((-1, 1, -1000, 1000, 10 ** 12, -(10 ** 12), 2 ** 64))
    if mutate_leaf is not None and r.randrange(2):
        return mutate_leaf(r, value)
    return random_json(r)
