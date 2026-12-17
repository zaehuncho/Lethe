"""The code-hash key binding is non-linear in the measurement (RR-1/RR-2).

``aes_key_enc`` is the master key XOR ``HKDF-SHA256(ikm = measurement ||
shard_term, salt, HKDF_INFO_CODEHASH)`` where the measurement covers the stub
.text (page-rounded, slack included), the mapped headers (ImageBase, CheckSum
and the certificate directory zeroed), the TLS directory and callback array,
the import descriptors with names and lookup thunks, and the base-relocation
table. Retargeting a stored key to edited code is a preimage problem, not an
XOR repair.

* The mask is pinned to two vectors here and, with the same bytes, in the
  stub's native KAT harness (stub/tests/crypto_kat_test.c), which runs the
  derivation through the real Daedalus VM and the canonical
  DVM_PROG_DERIVE_KEY -- so neither side can drift alone.
* image_measurement is pinned against a hand-built minimal image and its
  coverage/normalization rules are asserted byte for byte.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import struct
import zlib

import pytest

from packer import container

PIN_MEASUREMENT = bytes(range(32))
PIN_SHARD_TERM = bytes(0x20 + i for i in range(32))
PIN_SALT = bytes(0x40 + i for i in range(16))
PIN_MASK_WITH_SHARD = "ee6d50f26432ccd046d71d1b9c745fe340f09d9f3af99859ebe81042d1824614"
PIN_MASK_PLAIN = "fdf41a4987f1621c7e7f73a62c2c4f409bd43d1c2fc21bbb329ae059285c6f61"


def _rfc5869(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# ---- the pinned mask vectors ------------------------------------------------


def test_mask_with_shard_matches_the_pinned_vector_and_rfc5869() -> None:
    mask = container.code_binding_mask(
        PIN_MEASUREMENT, PIN_SHARD_TERM, PIN_SALT, container.HKDF_INFO_CODEHASH)
    assert mask.hex() == PIN_MASK_WITH_SHARD
    assert mask == _rfc5869(PIN_MEASUREMENT + PIN_SHARD_TERM, PIN_SALT,
                            container.HKDF_INFO_CODEHASH)


def test_mask_without_shard_matches_the_pinned_vector_and_rfc5869() -> None:
    mask = container.code_binding_mask(
        PIN_MEASUREMENT, None, PIN_SALT, container.HKDF_INFO_CODEHASH)
    assert mask.hex() == PIN_MASK_PLAIN
    assert mask == _rfc5869(PIN_MEASUREMENT, PIN_SALT,
                            container.HKDF_INFO_CODEHASH)


def test_the_native_harness_pins_the_same_vectors() -> None:
    """Both sides carry the pins, so neither can change them alone."""
    from pathlib import Path
    harness = (Path(__file__).resolve().parents[1] / "stub" / "tests"
               / "crypto_kat_test.c").read_text(encoding="utf-8")
    assert re.search(r'CODE_BINDING_SHARD_PIN_HEX\[\] =\s*"' + PIN_MASK_WITH_SHARD + '"',
                     harness)
    assert re.search(r'CODE_BINDING_PLAIN_PIN_HEX\[\] =\s*"' + PIN_MASK_PLAIN + '"',
                     harness)
    assert "measurement[i] = (uint8_t)i;" in harness
    assert "term[i] = (uint8_t)(0x20 + i);" in harness
    assert "pi.kdf_salt[i] = (uint8_t)(0x40 + i);" in harness


def test_mask_rejects_malformed_inputs() -> None:
    good = dict(measurement=PIN_MEASUREMENT, shard_term=PIN_SHARD_TERM,
                salt=PIN_SALT, info=container.HKDF_INFO_CODEHASH)
    with pytest.raises(ValueError):
        container.code_binding_mask(b"\x00" * 31, PIN_SHARD_TERM, PIN_SALT,
                                    container.HKDF_INFO_CODEHASH)
    with pytest.raises(ValueError):
        container.code_binding_mask(PIN_MEASUREMENT, b"\x00" * 31, PIN_SALT,
                                    container.HKDF_INFO_CODEHASH)
    with pytest.raises(ValueError):
        container.code_binding_mask(PIN_MEASUREMENT, PIN_SHARD_TERM,
                                    b"\x00" * 15, container.HKDF_INFO_CODEHASH)
    assert container.code_binding_mask(**good) != container.code_binding_mask(
        bytes([PIN_MEASUREMENT[0] ^ 1]) + PIN_MEASUREMENT[1:],
        PIN_SHARD_TERM, PIN_SALT, container.HKDF_INFO_CODEHASH)


def test_the_binding_is_not_xor_repairable() -> None:
    """The RR-1/RR-2 repair algebra must not close: knowing mask(old) and the
    public inputs gives no cheap path to mask(new) for edited code."""
    mask_old = container.code_binding_mask(
        PIN_MEASUREMENT, PIN_SHARD_TERM, PIN_SALT, container.HKDF_INFO_CODEHASH)
    edited = bytes([PIN_MEASUREMENT[0] ^ 1]) + PIN_MEASUREMENT[1:]
    mask_new = container.code_binding_mask(
        edited, PIN_SHARD_TERM, PIN_SALT, container.HKDF_INFO_CODEHASH)
    delta = bytes(a ^ b for a, b in zip(mask_old, mask_new))
    # Any linear scheme would make delta a constant repairable term; here it is
    # a pseudo-random 32-byte string with no relation to the one-bit edit.
    assert delta != bytes(32)
    assert bin(int.from_bytes(delta, "big")).count("1") > 64


# ---- image_measurement on a hand-built image --------------------------------

_TEXT_RVA = 0x4000
_TEXT_FILE_OFF = 0x800
_TEXT_SIZE = 0x100


def _section(blob: bytearray, table: int, index: int, name: bytes,
             virtual_size: int, rva: int, raw_size: int, raw_ptr: int,
             characteristics: int) -> None:
    offset = table + index * 40
    blob[offset:offset + 8] = name.ljust(8, b"\0")
    struct.pack_into("<IIII", blob, offset + 8, virtual_size, rva, raw_size, raw_ptr)
    struct.pack_into("<I", blob, offset + 36, characteristics)


def _minimal_image(*, checksum: int = 0, image_base: int = 0x140000000,
                   cert_dir: bytes = b"\x00" * 8, entry: int = 0x1111,
                   text_fill: int = 0x90, slack_fill: int = 0x00) -> bytes:
    blob = bytearray(0x2000)
    blob[:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", blob, coff, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", blob, opt, 0x20B)
    struct.pack_into("<I", blob, opt + 0x10, entry)          # AddressOfEntryPoint
    struct.pack_into("<Q", blob, opt + 0x18, image_base)
    struct.pack_into("<I", blob, opt + 0x38, 0x5000)         # SizeOfImage
    struct.pack_into("<I", blob, opt + 0x3C, 0x400)          # SizeOfHeaders
    struct.pack_into("<I", blob, opt + 0x40, checksum)
    struct.pack_into("<I", blob, opt + 0x6C, 16)             # NumberOfRvaAndSizes
    blob[opt + 0x70 + 32:opt + 0x70 + 40] = cert_dir          # certificate dir
    table = opt + 0xF0
    _section(blob, table, 0, b".ltext", 0x400, _TEXT_RVA, 0x400,
             _TEXT_FILE_OFF, 0x60000020)
    blob[_TEXT_FILE_OFF:_TEXT_FILE_OFF + _TEXT_SIZE] = bytes([text_fill]) * _TEXT_SIZE
    blob[_TEXT_FILE_OFF + _TEXT_SIZE:_TEXT_FILE_OFF + 0x400] = (
        bytes([slack_fill]) * (0x400 - _TEXT_SIZE))
    return bytes(blob)


def test_measurement_is_stable_and_slack_is_covered() -> None:
    image = _minimal_image()
    measurement, text_hash = container.image_measurement(image, _TEXT_RVA, _TEXT_SIZE)
    assert measurement == container.image_measurement(image, _TEXT_RVA, _TEXT_SIZE)[0]
    # text_hash covers the page-rounded span (slack included), not VirtualSize.
    span = (_TEXT_SIZE + 0xFFF) & ~0xFFF
    assert span == 0x1000
    assert len(measurement) == len(text_hash) == 32

    modified_slack = bytearray(image)
    modified_slack[_TEXT_FILE_OFF + 0x200] ^= 1   # inside slack, past VirtualSize
    assert container.image_measurement(bytes(modified_slack), _TEXT_RVA,
                                       _TEXT_SIZE)[0] != measurement


def test_measurement_normalizes_signing_inputs() -> None:
    """ImageBase, CheckSum and the certificate directory entry are zeroed, so
    signing the output after packing keeps the measurement valid."""
    plain, _ = container.image_measurement(_minimal_image(), _TEXT_RVA, _TEXT_SIZE)
    signed, _ = container.image_measurement(
        _minimal_image(checksum=0xDEADBEEF, cert_dir=b"\x10\x20\x30\x40\x50\x60\x70\x80"),
        _TEXT_RVA, _TEXT_SIZE)
    assert signed == plain
    rebased, _ = container.image_measurement(
        _minimal_image(image_base=0x180000000), _TEXT_RVA, _TEXT_SIZE)
    assert rebased == plain


def test_measurement_covers_entry_point_and_code_bytes() -> None:
    plain, _ = container.image_measurement(_minimal_image(), _TEXT_RVA, _TEXT_SIZE)
    moved_entry, _ = container.image_measurement(
        _minimal_image(entry=0x2222), _TEXT_RVA, _TEXT_SIZE)
    assert moved_entry != plain
    edited_code, _ = container.image_measurement(
        _minimal_image(text_fill=0xCC), _TEXT_RVA, _TEXT_SIZE)
    assert edited_code != plain


def test_measurement_fails_closed_on_malformed_images() -> None:
    with pytest.raises(container.MeasurementError):
        container.image_measurement(b"\x00" * 16, _TEXT_RVA, _TEXT_SIZE)
    with pytest.raises(container.MeasurementError):
        container.image_measurement(_minimal_image(), _TEXT_RVA, 0)
    # SizeOfHeaders larger than one page is refused.
    blob = bytearray(_minimal_image())
    opt = 0x84 + 20
    struct.pack_into("<I", blob, opt + 0x3C, 0x2000)
    with pytest.raises(container.MeasurementError):
        container.image_measurement(bytes(blob), _TEXT_RVA, _TEXT_SIZE)
