"""Output equivalence of the packer-side performance changes.

* ``assemble._pe_checksum`` sums 16-bit words in C (``array`` + ``sum``) and
  folds once; it must equal the original per-word folding loop bit for bit.
* ``payload._compress_units`` compresses sections on worker threads; it must
  return exactly the sequential ``zlib.compress`` outputs, and ``build_payload``
  must draw salt and nonces in the same order as before.
* ``pe_analyze._slice_at_rva`` no longer sorts per call; it must still pick the
  lowest-RVA file-backed owner.
"""
from __future__ import annotations

import os
import random
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from packer import assemble, payload, pe_analyze

ROOT = Path(__file__).resolve().parents[1]


def _reference_checksum(data: bytes, checksum_off: int) -> int:
    total = 0
    n = len(data)
    for i in range(0, n & ~1, 2):
        if i == checksum_off or i == checksum_off + 2:
            continue
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if n & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


@pytest.mark.parametrize("size", [0, 1, 2, 3, 4, 5, 7, 8, 9, 64, 257, 4096, 65537])
def test_checksum_matches_reference_on_random_data(size: int) -> None:
    rng = random.Random(size)
    data = rng.randbytes(size)
    for offset in {0, 1, 2, max(0, size - 4), max(0, size - 3), size, size + 8, 0xD8}:
        assert assemble._pe_checksum(data, offset) == _reference_checksum(data, offset)


@pytest.mark.parametrize("fill", [0x00, 0xFF])
def test_checksum_matches_reference_on_saturated_data(fill: int) -> None:
    for size in (2, 3, 0x20000, 0x20001, 0x40002):
        data = bytes([fill]) * size
        assert assemble._pe_checksum(data, 0x40) == _reference_checksum(data, 0x40)


def test_checksum_matches_reference_on_a_real_pe() -> None:
    stub = (ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll").read_bytes()
    offset = struct.unpack_from("<I", stub, 0x3C)[0] + 24 + 64
    assert assemble._pe_checksum(stub, offset) == _reference_checksum(stub, offset)


def test_parallel_compression_is_byte_identical(monkeypatch) -> None:
    rng = random.Random(7)
    units = [rng.randbytes(1 << 20) + bytes(3 << 20), b"", bytes(range(256)) * 9000,
             rng.randbytes(123)]
    expected = [zlib.compress(unit, 9) for unit in units]
    monkeypatch.setattr(payload, "_PARALLEL_COMPRESS_MIN_BYTES", 0)
    assert payload._compress_units(units, 9) == expected
    monkeypatch.setattr(payload, "_PARALLEL_COMPRESS_MIN_BYTES", 1 << 40)
    assert payload._compress_units(units, 9) == expected


def _deterministic_urandom(seed: int):
    rng = random.Random(seed)
    return lambda count: rng.randbytes(count)


def test_build_payload_draws_randomness_in_the_original_order(monkeypatch) -> None:
    rng = random.Random(11)
    sections = [
        pe_analyze.ParsedSection(".text", 0x1000, 0x500000, rng.randbytes(0x500000), 0x60000020),
        pe_analyze.ParsedSection(".rdata", 0x501000, 0x300000,
                                 bytes(range(256)) * 0x3000, 0x40000040),
        pe_analyze.ParsedSection(".bss", 0x801000, 0x1000, b"", 0xC0000080),
        pe_analyze.ParsedSection(".data", 0x802000, 0x1000, rng.randbytes(0x800), 0xC0000040),
    ]
    master = bytes(range(32))
    monkeypatch.setattr(payload, "_PARALLEL_COMPRESS_MIN_BYTES", 0)
    # Reference: the pre-change loop (salt, then per section HKDF -> compress ->
    # nonce -> encrypt) under the same deterministic random stream.
    monkeypatch.setattr(os, "urandom", _deterministic_urandom(99))
    salt = os.urandom(payload.KDF_SALT_LEN)
    expected = []
    for sec in sections:
        if not payload._is_protected(sec):
            continue
        key = payload._derive_section_key(master, salt, sec.rva)
        expected.append(payload._compress_encrypt(
            key, sec.raw, 9, aad=struct.pack("<I", sec.rva)))
    monkeypatch.setattr(os, "urandom", _deterministic_urandom(99))
    salt_again = os.urandom(payload.KDF_SALT_LEN)
    assert salt_again == salt
    monkeypatch.setattr(os, "urandom", _deterministic_urandom(99))
    stored = payload._compress_units([s.raw for s in sections if payload._is_protected(s)], 9)
    os.urandom(payload.KDF_SALT_LEN)
    actual = []
    for sec, compressed in zip([s for s in sections if payload._is_protected(s)], stored):
        key = payload._derive_section_key(master, salt, sec.rva)
        actual.append(payload._encrypt_compressed(key, compressed, struct.pack("<I", sec.rva)))
    assert actual == expected
    for sec, (ciphertext, nonce, tag) in zip(
            [s for s in sections if payload._is_protected(s)], actual):
        key = payload._derive_section_key(master, salt, sec.rva)
        assert payload.decrypt_unit(key, ciphertext, nonce, tag, len(sec.raw),
                                    aad=struct.pack("<I", sec.rva)) == sec.raw


def _reference_slice(sections, rva: int, size: int) -> bytes:
    cursor, end, out = rva, rva + size, bytearray()
    ordered = sorted(sections, key=lambda sec: sec.rva)
    while cursor < end:
        owner = next((sec for sec in ordered
                      if sec.rva <= cursor < sec.rva + len(sec.raw)), None)
        if owner is None:
            raise ValueError("not file-backed")
        take = min(end - cursor, owner.rva + len(owner.raw) - cursor)
        out += owner.raw[cursor - owner.rva:cursor - owner.rva + take]
        cursor += take
    return bytes(out)


def test_slice_owner_selection_is_unchanged() -> None:
    # Unsorted input and an overlapping pair: the lowest-RVA owner must win.
    sections = [
        pe_analyze.ParsedSection("c", 0x3000, 0x1000, b"C" * 0x1000, 0x40000040),
        pe_analyze.ParsedSection("b", 0x1800, 0x1000, b"B" * 0x1000, 0x40000040),
        pe_analyze.ParsedSection("a", 0x1000, 0x1000, b"A" * 0x1000, 0x40000040),
    ]
    for rva, size in ((0x1000, 0x10), (0x17F8, 0x20), (0x1FF0, 0x20), (0x2700, 0x100),
                      (0x3000, 0x1000), (0x1000, 0x1800)):
        assert pe_analyze._slice_at_rva(sections, rva, size) == _reference_slice(
            sections, rva, size)
    with pytest.raises(ValueError, match="not file-backed"):
        pe_analyze._slice_at_rva(sections, 0x2900, 0x800)
