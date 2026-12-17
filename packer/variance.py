"""Per-pack marker variance — the canonical Python mirror of stub/src/markers.h.

Every two-sided constant that used to be a fixed literal (crypto domain
strings, envelope magics, section-name checks, the memguard env knob, the
tamperguard self-test vector) is generated fresh per pack from a variance
seed and patched into the stub's ``g_lethe_markers`` block — located by a
compile-time sentinel that is itself overwritten. The result: no fixed
identifying byte string ships in two different packed outputs, while every
value the runtime needs is still exactly what the packer computed with.

This is variance, not deception: every byte written is the genuine constant
of *this* build. No fabricated metadata, no decoy content, no chaff.

The C struct and this module MUST stay byte-for-byte identical; tests pin
the agreement (tests/test_marker_variance.py). Layout is little-endian.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass, field
from typing import Optional

# Compile-time placeholder filling g_lethe_markers.sentinel[]: the packer scans
# the stub's writable sections for these bytes to locate the block, then
# overwrites the entire struct — sentinel included — with per-pack values.
MARKERS_SENTINEL = b"LMARK-SENTINEL!\x01"
assert len(MARKERS_SENTINEL) == 16

MARKERS_ABI = 2

# Field widths (mirror markers.h's LETHE_MARKER_*_LEN).
PI_MAGIC_LEN = 8
HKDF_CODEHASH_LEN = 12
HKDF_SECTION_LEN = 14
HKDF_META_LEN = 14
HKDF_SHARD_LEN = 14
AAD_DOMAIN_LEN = 16
DVM_INFO_LEN = 22
DVPG_MAGIC_LEN = 4
VSG3_MAGIC_LEN = 4
RECIPE_MAGIC_LEN = 8
SECTION_NAME_LEN = 8
ENV_NAME_LEN = 32
TG_INPUT_LEN = 35
# Launch-bound (KR2) shard fields (markers.h ABI v2).
KR2_ANCHOR_DOMAIN_LEN = 18    # "lethe-kr2-anchor\n" + NUL
KR2_SALT_DOMAIN_LEN = 20      # "LETHE-KR2-HKDF-SALT" + NUL
KR2_INFO_DOMAIN_LEN = 34      # "LETHE-KR2-RELEASE-SHARE-AES256GCM" + NUL
KR2_HELLO_MAGIC_LEN = 4
KR2_GRANT_MAGIC_LEN = 4
KR2_ANCHOR_TAG_LEN = 8          # packer-side only; not a marker-block field
RESERVED_LEN = 27

_MARKERS = struct.Struct(
    "<16s I 8s 12s 14s 14s 14s 16s 22s 22s 16s 16s 4s 4s 8s 8s 8s 32s 35s I "
    "18s 20s 34s 4s 4s 27s")
MARKERS_SIZE = _MARKERS.size
assert MARKERS_SIZE == 384, f"LetheMarkers must be 384 bytes, got {MARKERS_SIZE}"

# The derive_key VM program carries its HKDF info constant as `.data` bytes
# XOR'd with 0xA5 (see daedalus/programs/derive_key.vasm). The packer scans the
# stub for this exact placeholder and rewrites it as hkdf_codehash ^ 0xA5.
_INFO_XOR_KEY = 0xA5
_DERIVE_INFO_PLACEHOLDER = bytes(b ^ _INFO_XOR_KEY for b in (
    0x8A, 0x3C, 0x01, 0xF7, 0x92, 0xB5, 0x6D, 0xE4, 0x11, 0x0A, 0x7F, 0x53))

# Placeholder values compiled into g_lethe_markers (kept so an unpatched,
# directly-launched stub behaves exactly like the pre-variance build; the
# packer overwrites all of them).
_PLACEHOLDER_PI_MAGIC = b"LETHE01\x00"
_PLACEHOLDER_SECTION_NAME_LCFG = b".lcfg\x00\x00\x00"
_PLACEHOLDER_SECTION_NAME_UNWIND = b".lpdata\x00"
_PLACEHOLDER_ENV_NAME = b"LETHE_MEMGUARD_IDLE_MS"

_ENV_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
_SECTION_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def _derive(seed: bytes, label: bytes, length: int) -> bytes:
    """HKDF-flavoured per-field expansion: HMAC-SHA256 chain under the pack's
    variance seed with a domain-separated label. Deterministic given the seed,
    so a recorded seed reproduces the exact marker set."""
    out = bytearray()
    block = b""
    while len(out) < length:
        block = hmac.new(seed, block + b"lethe-markers/v1|" + label,
                         hashlib.sha256).digest()
        out += block
    return bytes(out[:length])


def integrity_mac64(key16: bytes, data: bytes) -> int:
    """Python mirror of the stub's crypto_integrity_mac (crypto.c):
    SHA256(key16 || len64le || data)[0:8] as a little-endian uint64. Keyed
    runtime-integrity primitive (RR-24/PK-3) — the key lives only in guarded
    memory at runtime; this mirror exists so the builder can pin KAT vectors
    and tests can reproduce the construction byte-for-byte."""
    if len(key16) != 16:
        raise ValueError("integrity MAC key must be 16 bytes")
    digest = hashlib.sha256(
        key16 + len(data).to_bytes(8, "little") + data).digest()
    return int.from_bytes(digest[:8], "little")


def tamperguard_kat32(tg_input: bytes) -> int:
    """The tamperguard boot-time KAT value written into g_lethe_markers.tg_kat
    (a crypto sanity check, not an integrity check): the first 16 input bytes
    key the MAC and the remaining bytes are the message, so no fixed key bytes
    ship in the stub .text. Truncated to digest[0:4] little-endian — the low
    32 bits of the MAC64."""
    if len(tg_input) != TG_INPUT_LEN:
        raise ValueError("tg_input must be 35 bytes")
    return integrity_mac64(tg_input[:16], tg_input[16:]) & 0xFFFFFFFF


def _draw_name(seed: bytes, label: bytes, length: int,
               alphabet: str) -> bytes:
    raw = _derive(seed, label, length)
    return bytes(ord(_SECTION_ALPHABET[b % len(_SECTION_ALPHABET)])
                 if alphabet is _SECTION_ALPHABET
                 else ord(_ENV_ALPHABET[b % len(_ENV_ALPHABET)])
                 for b in raw)


@dataclass
class Variance:
    """One pack's worth of marker bytes + names. ``seed`` reproduces it.

    Generate with :meth:`generate`; serialize with :meth:`pack` (the exact
    320 bytes patched over ``g_lethe_markers``). Field names mirror the C
    struct so the two files can be cross-checked mechanically.
    """

    seed: bytes
    pi_magic: bytes
    hkdf_codehash: bytes
    hkdf_section: bytes
    hkdf_meta: bytes
    hkdf_shard: bytes
    meta_aad: bytes
    dvm_meta_info: bytes
    dvm_page_info: bytes
    dvm_meta_aad: bytes
    dvm_page_aad: bytes
    dvpg_magic: bytes
    vsg3_magic: bytes
    lcfg_recipe_magic: bytes
    lcfg_section_name: bytes
    unwind_section_name: bytes
    env_name: bytes
    tg_input: bytes
    tg_kat: int
    kr2_anchor_domain: bytes        # 18B incl NUL; SHA-256(domain||pubkey) mask
    kr2_salt_domain: bytes          # 20B incl NUL; KR2 HKDF salt domain
    kr2_info_domain: bytes          # 33B incl NUL; KR2 HKDF info domain
    kr2_hello_magic: bytes          # 4B outbound hello frame magic
    kr2_grant_magic: bytes          # 4B inbound grant frame magic
    kr2_anchor_tag: bytes           # 8B cover over LKR2ANCH; packer-side only
    derive_info_enc: bytes          # hkdf_codehash ^ 0xA5, for the scan-patch

    @classmethod
    def generate(cls, seed: Optional[bytes] = None) -> "Variance":
        """Draw a fresh variance set. ``seed`` (32 bytes) reproduces the set;
        omitted => os-level randomness. Callers that need determinism record
        ``v.seed`` in the build manifest."""
        if seed is None:
            seed = secrets.token_bytes(32)
        if len(seed) != 32:
            raise ValueError("variance seed must be 32 bytes")
        codehash = _derive(seed, b"hkdf-codehash", HKDF_CODEHASH_LEN)
        tg_input = _derive(seed, b"tg-input", TG_INPUT_LEN)
        # NUL-terminated env knob name; first byte nonzero => override active.
        env_name = (_draw_name(seed, b"env-name", 16, _ENV_ALPHABET)
                    + b"\x00" * (ENV_NAME_LEN - 16))
        return cls(
            seed=seed,
            pi_magic=_derive(seed, b"pi-magic", PI_MAGIC_LEN),
            hkdf_codehash=codehash,
            hkdf_section=_derive(seed, b"hkdf-section", HKDF_SECTION_LEN),
            hkdf_meta=_derive(seed, b"hkdf-meta", HKDF_META_LEN),
            hkdf_shard=_derive(seed, b"hkdf-shard", HKDF_SHARD_LEN),
            meta_aad=_derive(seed, b"meta-aad", AAD_DOMAIN_LEN),
            dvm_meta_info=_derive(seed, b"dvm-meta-info", DVM_INFO_LEN),
            dvm_page_info=_derive(seed, b"dvm-page-info", DVM_INFO_LEN),
            dvm_meta_aad=_derive(seed, b"dvm-meta-aad", AAD_DOMAIN_LEN),
            dvm_page_aad=_derive(seed, b"dvm-page-aad", AAD_DOMAIN_LEN),
            dvpg_magic=_derive(seed, b"dvpg-magic", DVPG_MAGIC_LEN),
            vsg3_magic=_derive(seed, b"vsg3-magic", VSG3_MAGIC_LEN),
            lcfg_recipe_magic=_derive(seed, b"lcfg-recipe", RECIPE_MAGIC_LEN),
            lcfg_section_name=(
                b"." + _draw_name(seed, b"lcfg-name", 7, _SECTION_ALPHABET)),
            unwind_section_name=(
                b"." + _draw_name(seed, b"unwind-name", 7, _SECTION_ALPHABET)),
            env_name=env_name,
            tg_input=tg_input,
            tg_kat=tamperguard_kat32(tg_input),
            kr2_anchor_domain=_derive(seed, b"kr2-anchor-domain", 17) + b"\x00",
            kr2_salt_domain=_derive(seed, b"kr2-salt-domain", 19) + b"\x00",
            kr2_info_domain=_derive(seed, b"kr2-info-domain", 33) + b"\x00",
            kr2_hello_magic=_derive(seed, b"kr2-hello-magic", KR2_HELLO_MAGIC_LEN),
            kr2_grant_magic=_derive(seed, b"kr2-grant-magic", KR2_GRANT_MAGIC_LEN),
            kr2_anchor_tag=_derive(seed, b"kr2-anchor-tag", KR2_ANCHOR_TAG_LEN),
            derive_info_enc=bytes(b ^ _INFO_XOR_KEY for b in codehash),
        )

    def section_name(self, used: set, label: bytes) -> str:
        """Draw a unique <=8-char output section name for this pack."""
        for attempt in range(64):
            name = (b"." + _draw_name(self.seed, label + attempt.to_bytes(1, "little"),
                                      7, _SECTION_ALPHABET)).decode("ascii")
            if name not in used:
                return name
        raise ValueError(f"could not draw a unique section name for {label!r}")

    def pack(self) -> bytes:
        """Serialize the patch image for g_lethe_markers."""
        return _MARKERS.pack(
            _derive(self.seed, b"sentinel", 16),   # sentinel slot: random too
            MARKERS_ABI,
            self.pi_magic,
            self.hkdf_codehash,
            self.hkdf_section,
            self.hkdf_meta,
            self.hkdf_shard,
            self.meta_aad,
            self.dvm_meta_info,
            self.dvm_page_info,
            self.dvm_meta_aad,
            self.dvm_page_aad,
            self.dvpg_magic,
            self.vsg3_magic,
            self.lcfg_recipe_magic,
            self.lcfg_section_name,
            self.unwind_section_name,
            self.env_name,
            self.tg_input,
            self.tg_kat,
            self.kr2_anchor_domain,
            self.kr2_salt_domain,
            self.kr2_info_domain,
            self.kr2_hello_magic,
            self.kr2_grant_magic,
            _derive(self.seed, b"reserved", RESERVED_LEN),
        )

    def manifest(self) -> dict:
        """The recordable slice for the optional build-manifest sidecar."""
        return {
            "variance_seed": self.seed.hex(),
            "pi_magic": self.pi_magic.hex(),
            "env_name": self.env_name.split(b"\x00", 1)[0].decode(
                "ascii", "replace"),
            "lcfg_section_name": self.lcfg_section_name.decode("ascii"),
            "unwind_section_name": self.unwind_section_name.decode("ascii"),
        }


__all__ = [
    "MARKERS_SENTINEL", "MARKERS_ABI", "MARKERS_SIZE", "Variance",
    "_DERIVE_INFO_PLACEHOLDER",
]
