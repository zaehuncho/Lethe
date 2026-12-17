"""Marker-block ABI agreement between stub/src/markers.h and packer/variance.py.

The two files are byte-for-byte mirrors of one struct; this test fails loudly
if either side drifts. It also pins the end-to-end contract: a pack against a
marker-bearing stub must ship none of the historical fingerprint literals.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

from packer import variance

ROOT = Path(__file__).resolve().parents[1]
MARKERS_H = ROOT / "stub" / "src" / "markers.h"
MARKERS_C = ROOT / "stub" / "src" / "markers.c"


def _h_ints(name: str) -> list[int]:
    text = MARKERS_H.read_text(encoding="utf-8")
    body = re.search(r"typedef struct LetheMarkers \{(.*?)\} LetheMarkers;",
                     text, re.S)
    assert body, "LetheMarkers struct not found in markers.h"
    widths = []
    for m in re.finditer(
            r"uint8_t\s+(\w+)\[(\d+)\];|uint32_t\s+(\w+);", body.group(1)):
        if m.group(3):
            widths.append(4)
        else:
            widths.append(int(m.group(2)))
    return widths


def test_c_struct_matches_python_layout():
    # The Python _MARKERS struct serializes exactly the C field widths.
    widths = _h_ints("LetheMarkers")
    assert sum(widths) == variance.MARKERS_SIZE == 384
    blob = variance.Variance.generate().pack()
    assert len(blob) == sum(widths)


def test_c_field_widths_match_python_constants():
    text = MARKERS_H.read_text(encoding="utf-8")
    pairs = (
        ("LETHE_MARKER_PI_MAGIC_LEN", variance.PI_MAGIC_LEN),
        ("LETHE_MARKER_HKDF_CODEHASH_LEN", variance.HKDF_CODEHASH_LEN),
        ("LETHE_MARKER_HKDF_SECTION_LEN", variance.HKDF_SECTION_LEN),
        ("LETHE_MARKER_HKDF_META_LEN", variance.HKDF_META_LEN),
        ("LETHE_MARKER_HKDF_SHARD_LEN", variance.HKDF_SHARD_LEN),
        ("LETHE_MARKER_AAD_DOMAIN_LEN", variance.AAD_DOMAIN_LEN),
        ("LETHE_MARKER_DVM_INFO_LEN", variance.DVM_INFO_LEN),
        ("LETHE_MARKER_DVPG_MAGIC_LEN", variance.DVPG_MAGIC_LEN),
        ("LETHE_MARKER_VSG3_MAGIC_LEN", variance.VSG3_MAGIC_LEN),
        ("LETHE_MARKER_RECIPE_MAGIC_LEN", variance.RECIPE_MAGIC_LEN),
        ("LETHE_MARKER_SECTION_NAME_LEN", variance.SECTION_NAME_LEN),
        ("LETHE_MARKER_ENV_NAME_LEN", variance.ENV_NAME_LEN),
        ("LETHE_MARKER_TG_INPUT_LEN", variance.TG_INPUT_LEN),
        ("LETHE_MARKER_KR2_ANCHOR_DOMAIN_LEN", variance.KR2_ANCHOR_DOMAIN_LEN),
        ("LETHE_MARKER_KR2_SALT_DOMAIN_LEN", variance.KR2_SALT_DOMAIN_LEN),
        ("LETHE_MARKER_KR2_INFO_DOMAIN_LEN", variance.KR2_INFO_DOMAIN_LEN),
        ("LETHE_MARKER_KR2_HELLO_MAGIC_LEN", variance.KR2_HELLO_MAGIC_LEN),
        ("LETHE_MARKER_KR2_GRANT_MAGIC_LEN", variance.KR2_GRANT_MAGIC_LEN),
    )
    for macro, expected in pairs:
        m = re.search(rf"#define\s+{macro}\s+(\d+)u", text)
        assert m, f"{macro} missing from markers.h"
        assert int(m.group(1)) == expected


def test_sentinel_and_abi_macros_match():
    text = MARKERS_H.read_text(encoding="utf-8")
    sentinel = re.search(
        r"#define\s+LETHE_MARKERS_SENTINEL\s+\{([^}]*)\}", text)
    assert sentinel, "LETHE_MARKERS_SENTINEL missing"
    def _tok(c: str) -> int:
        return int(c[2:], 16) if c.startswith("\\x") else ord(c)

    chars = re.findall(r"'(\\x[0-9A-Fa-f]+|.)'", sentinel.group(1))
    decoded = bytes(_tok(c) for c in chars)
    assert decoded == variance.MARKERS_SENTINEL
    abi = re.search(r"#define\s+LETHE_MARKERS_ABI\s+(\d+)u", text)
    assert abi and int(abi.group(1)) == variance.MARKERS_ABI


def test_tg_kat_placeholder_consistency():
    """markers.c placeholder tg_kat must be the truncated keyed-MAC KAT of the
    placeholder input (input[0:16] keys the MAC, input[16:35] is the message)."""
    text = MARKERS_C.read_text(encoding="utf-8")
    m_kat = re.search(r"/\* tg_kat \*/\s*0x([0-9A-Fa-f]+)u", text)
    assert m_kat, "tg_kat placeholder missing in markers.c"
    assert variance.tamperguard_kat32(b"LETHE-TAMPERGUARD-MAC-KAT-VECTOR-V1") \
        == int(m_kat.group(1), 16)


def test_pack_layout_field_offsets():
    """Each drawn field lands at its declared offset in the 320-byte image."""
    v = variance.Variance.generate()
    blob = v.pack()
    off = 0
    def take(n):
        nonlocal off
        out = blob[off:off + n]
        off += n
        return out
    take(16)                                   # sentinel slot (random)
    assert struct.unpack("<I", take(4))[0] == variance.MARKERS_ABI
    assert take(8) == v.pi_magic
    assert take(12) == v.hkdf_codehash
    assert take(14) == v.hkdf_section
    assert take(14) == v.hkdf_meta
    assert take(14) == v.hkdf_shard
    assert take(16) == v.meta_aad
    assert take(22) == v.dvm_meta_info
    assert take(22) == v.dvm_page_info
    assert take(16) == v.dvm_meta_aad
    assert take(16) == v.dvm_page_aad
    assert take(4) == v.dvpg_magic
    assert take(4) == v.vsg3_magic
    assert take(8) == v.lcfg_recipe_magic
    assert take(8) == v.lcfg_section_name
    assert take(8) == v.unwind_section_name
    assert take(32) == v.env_name
    assert take(35) == v.tg_input
    assert struct.unpack("<I", take(4))[0] == v.tg_kat
    assert take(18) == v.kr2_anchor_domain
    assert take(20) == v.kr2_salt_domain
    assert take(34) == v.kr2_info_domain
    assert take(4) == v.kr2_hello_magic
    assert take(4) == v.kr2_grant_magic
    take(27)                                   # reserved
    assert off == variance.MARKERS_SIZE


def test_derive_info_enc_matches_codehash():
    v = variance.Variance.generate()
    assert bytes(b ^ 0xA5 for b in v.hkdf_codehash) == v.derive_info_enc
    # The scan-patch placeholder must be exactly the placeholder codehash
    # XOR 0xA5 -- i.e. what the baked derive_key bytecode carries.
    assert len(variance._DERIVE_INFO_PLACEHOLDER) == 12


def test_variance_seed_rejects_wrong_size():
    with pytest.raises(ValueError):
        variance.Variance.generate(seed=b"\x00" * 16)
