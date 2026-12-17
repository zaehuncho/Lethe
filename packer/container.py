"""
Lethe container ABI -- the single source of truth for the on-disk / in-image
format shared between the Python builder and the native C stub loader.

This module is the canonical Python mirror of ``stub/src/pack_info.h``. The two
MUST stay byte-for-byte identical; both carry size self-checks and the round-trip
tests assert they agree. Do not change one without the other.

Conventions
-----------
* All integers little-endian.
* ``*_rva`` fields are RVAs within the packed module (add the runtime image base
  to dereference).
* ``*_off`` fields are byte offsets within the *decrypted metadata buffer*.
* String-pool offsets are relative to the first byte of the string pool.

Layout at a glance
------------------
* ``PackInfo`` (192 bytes) is patched into the stub image in the clear. It holds
  the image params, OEP, key material, and the locator for the *metadata
  envelope*.
* The **metadata envelope** is ``[SectionDesc[]][import blob][reloc blob]
  [tls blob]`` zlib (deflate)-compressed then AES-256-GCM encrypted as ONE unit
  (this hides the import table). It lives at ``PackInfo.meta_rva`` and is
  authenticated by ``meta_nonce`` / ``meta_tag``.
* Each original section's bytes are zlib (deflate)-compressed then AES-256-GCM
  encrypted *individually* (own nonce/tag in its ``SectionDesc``) and stored at
  ``SectionDesc.stored_rva``.
* Compression is **zlib (deflate)** throughout. The stub decompresses with miniz
  ``mz_uncompress()``. Do not use lzma -- the stub cannot decode it.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

# PackInfo locator sentinel. This is the *compile-time placeholder* the builder
# scans the prebuilt stub for -- the shipped PackInfo.magic is a per-pack value
# drawn from the pack's Variance (packer/variance.py), so this string only ever
# exists inside the stub image, never in packed output.
MAGIC = b"LETHE01\x00"          # 8 bytes incl. trailing NUL; identifies PackInfo
FORMAT_VERSION = 3

# PackInfo.flags bits
FLAG_HAS_TLS        = 1 << 0
FLAG_HAS_EXCEPTIONS = 1 << 1
FLAG_ANTIDEBUG      = 1 << 2
FLAG_MEMGUARD       = 1 << 3
FLAG_PAGED_DVM      = 1 << 4
FLAG_LOAD_CONFIG    = 1 << 5
FLAG_DLL_PRELOAD_IAT = 1 << 6
FLAG_PROCESS_HARDENING = 1 << 7
FLAG_TAMPER_MONITOR = 1 << 8   # opt-in periodic runtime tamper monitor (0x100)
FLAG_SERVER_SHARD_PIPE = 1 << 9  # require one VSG3 stdin frame from the broker
# Experimental memguard refinements (both require FLAG_MEMGUARD, EXE-only):
FLAG_MEMGUARD_EVICT = 1 << 10  # background eviction of idle guarded pages (0x400)
FLAG_MEMGUARD_BIND  = 1 << 11  # fold stub-code integrity into page keys   (0x800)
# Launch-bound shard (0x1000): the stub sends a per-pack-magic hello (its
# per-launch P-256 key + challenge) on stdout and accepts only a KR2 release,
# signed by the key in g_kr2_anchor, on stdin. Replaces FLAG_SERVER_SHARD_PIPE;
# never both. The broker learns the frame magics from the packer's
# ``<exe>.vsg.json`` sidecar (assemble._write_launch_config).
FLAG_SERVER_SHARD_KR2 = 1 << 12
# Opt-in strict DLL search (0x2000, requires FLAG_PROCESS_HARDENING, EXE-only):
# once the EXE's static imports are loaded, the default DLL search is System32
# alone, so a later bare-name LoadLibrary never takes a same-named DLL from
# the application folder (red-team RR-14). docs/PROCESS_HARDENING.md.
FLAG_STRICT_DLL_SEARCH = 1 << 13
# Build-record bits for the virtualization variants (both require
# FLAG_PAGED_DVM). The stub accepts and otherwise ignores them; they let the
# release gate tell from a packed file alone which variant a capture ran:
# the older 1 KiB page envelope (--virtualize-paged) and whole-program
# selection (--virtualize-all).
FLAG_DVM_PAGED_FORMAT = 1 << 14
FLAG_DVM_WHOLE_PROGRAM = 1 << 15

# g_kr2_anchor (stub .data): magic | P-256 release public key (SEC1, 65) | pad.
# KR2_ANCHOR_MAGIC is the compile-time scan sentinel the packer uses to locate
# the struct; it is overwritten by variance.kr2_anchor_tag (random cover bytes)
# at pack time and never survives into output. KR2_ANCHOR_DOMAIN is the
# placeholder mirror of markers.kr2_anchor_domain (variance draws a fresh one).
KR2_ANCHOR_MAGIC = b"LKR2ANCH"
KR2_ANCHOR_SIZE = 80
KR2_ANCHOR_DOMAIN = b"lethe-kr2-anchor\n"     # placeholder kr2_anchor_fold salt


def kr2_anchor_fold(anchor_domain: bytes, shard: bytes,
                    release_pubkey: bytes) -> bytes:
    """The value a launch-bound build folds into its unpack key.

    ``HKDF-SHA256(ikm=shard, salt=anchor_domain, info=release_pubkey, L=32)``,
    where ``anchor_domain`` is the pack's ``kr2_anchor_domain`` marker without
    its NUL and ``release_pubkey`` the 65-byte SEC1 key baked into
    ``g_kr2_anchor``. ``lethe_kr2_anchor_fold`` in stub/src/crypto.c computes
    the same bytes (pinned on both sides by tests/test_kr2_anchor_fold.py).

    The fold is one-way. Knowing a build's shard and its fold under the baked
    key gives no shard whose fold under another key is the same value: finding
    one is an HKDF preimage. So a swapped release key cannot be compensated by
    choosing the shard a self-signed release carries, as it could when the
    binding was ``shard XOR SHA-256(domain || key)``. It does not stop a shard
    holder who also rewrites ``aes_key_enc`` (unauthenticated) to pair the
    build with a shard of their own (red-team RT-1/RT-2, open).
    """
    if not anchor_domain:
        raise ValueError("KR2 anchor domain is empty")
    if len(shard) != 32:
        raise ValueError("KR2 server shard must be 32 bytes")
    if len(release_pubkey) != 65 or release_pubkey[0] != 0x04:
        raise ValueError("KR2 release key must be an uncompressed P-256 point")
    prk = hmac.new(bytes(anchor_domain), bytes(shard), hashlib.sha256).digest()
    return hmac.new(prk, bytes(release_pubkey) + b"\x01", hashlib.sha256).digest()

# The v1 release profile: x64 EXEs and DLLs with the experimental runtime
# options off. FLAG_DLL_PRELOAD_IAT is how every DLL pack binds its imports,
# so it is part of v1.
V1_SCOPE = "v1"

# Each promotable runtime flag -- the runtime-hardening options and
# selected-function virtualization -- and the production-gate row
# (docs/production_compatibility.json) that qualifies it. FLAG_PAGED_DVM marks
# every virtualized pack (both bytecode formats run on authenticated paging). Promotion is
# "approved opt-in": once a row is listed in V1_PROMOTED_ROWS its flags are
# allowed in --v1-release builds, but stay off unless the publisher asks for
# them. Promoting a row is one reviewed change in two places -- add it here and
# remove it from tools/production_gate.V1_EXCLUDED_FEATURES -- and
# tests/test_v1_promotion.py fails unless both move together (and unless a
# row's prerequisites, production_gate.HARDENING_ROW_PREREQUISITES, moved
# first). The gate then requires the row's native checks and its per-feature
# clean-VM matrix for a v1 claim.
HARDENING_FLAG_ROWS = MappingProxyType({
    FLAG_ANTIDEBUG: "hardening.anti_debug",
    FLAG_MEMGUARD: "hardening.memory_guard",
    FLAG_MEMGUARD_EVICT: "hardening.memory_guard",
    FLAG_MEMGUARD_BIND: "hardening.memory_guard_bind",
    FLAG_TAMPER_MONITOR: "hardening.tamper_monitor",
    FLAG_PROCESS_HARDENING: "hardening.process_hardening",
    FLAG_PAGED_DVM: "virtualization.selected_functions",
    FLAG_STRICT_DLL_SEARCH: "hardening.strict_dll_search",
    FLAG_DVM_PAGED_FORMAT: "virtualization.paged_format",
    FLAG_DVM_WHOLE_PROGRAM: "virtualization.whole_program",
})
# Promotable rows no PackInfo flag records: compile-time obfuscation happens
# before packing (obfuscation/), so its capture is a v1 pack of an obfuscated
# first-party build and its proof that the build was obfuscated is the native
# corpus lane that builds and checks it (tools/obfuscation_fixture.py).
FLAGLESS_FEATURE_ROWS: frozenset[str] = frozenset(("obfuscation.compile_time",))
# Promoted 2026-12-16 for 1.0.0 (owner decision): every row proved on clean
# Windows (Windows Sandbox, 24H2) with its native checks. Virtualization is
# promoted for the functions the lifter accepts, each verified at pack time
# (lifter/lift_verify.py, always required in v1), in the default block format.
V1_PROMOTED_ROWS: frozenset[str] = frozenset((
    "virtualization.selected_functions",
    "hardening.anti_debug",
    "hardening.memory_guard",
    "hardening.memory_guard_bind",
    "hardening.tamper_monitor",
    "hardening.process_hardening",
    "hardening.strict_dll_search",
    "virtualization.paged_format",
    "virtualization.whole_program",
    "obfuscation.compile_time",
))

# Never in v1, whatever is promoted: the server-shard key channels.
V1_ALWAYS_EXCLUDED_FLAGS = FLAG_SERVER_SHARD_PIPE | FLAG_SERVER_SHARD_KR2


def hardening_row_flags(row_id: str) -> int:
    """The PackInfo flag bits that ``row_id`` qualifies (0 for unknown rows)."""
    flags = 0
    for flag, row in HARDENING_FLAG_ROWS.items():
        if row == row_id:
            flags |= flag
    return flags


def v1_excluded_flags(promoted_rows: frozenset[str] = V1_PROMOTED_ROWS) -> int:
    """PackInfo flags a v1 release build may not carry, given the promoted rows."""
    excluded = V1_ALWAYS_EXCLUDED_FLAGS
    for flag, row in HARDENING_FLAG_ROWS.items():
        if row not in promoted_rows:
            excluded |= flag
    return excluded


V1_EXCLUDED_FLAGS = v1_excluded_flags()

LOAD_CONFIG_INDEX_MAGIC = b"LCFGIDX1"
_LOAD_CONFIG_INDEX = struct.Struct("<8sII")
LOAD_CONFIG_INDEX_SIZE = _LOAD_CONFIG_INDEX.size

# Import descriptor: a function is imported by ordinal when this bit is set in
# its ``id`` field (low 16 bits = ordinal); otherwise ``id`` is a string-pool
# offset to the function name.
IMPORT_BY_ORDINAL = 0x80000000   # LEGACY (v0 blob format); kept for reference only

# New (v1) import blob: ordinal detection is via the hint_or_ordinal field; hash-
# based resolution replaces plaintext string-pool lookups. The sentinel is 0xFFFF
# which collides with the (extremely rare) legitimate ordinal 65535 -- build_import_blob
# rejects that ordinal at pack time rather than silently misclassifying it.
IMPORT_HINT_BY_HASH = 0xFFFF     # hint_or_ordinal sentinel: resolve by FNV-1a hash


def _import_hash(s: str) -> int:
    """FNV-1a hash with avalanche mixing.

    Matches the C stub's ``import_hash()`` exactly (same offset basis, prime,
    and final XOR-shift).  Both sides MUST produce identical output for every
    input; change one => change the other.
    """
    h = 0x811c9dc5                         # FNV offset basis
    for c in s:
        h ^= ord(c) & 0xFF
        h = (h * 0x01000193) & 0xFFFFFFFF  # FNV prime, keep 32-bit
    h ^= (h >> 16)                         # avalanche
    return h & 0xFFFFFFFF


def _import_name_check(s: str) -> int:
    """Second, independent 32-bit check of an import name.

    ``_import_hash`` alone lets a 32-bit collision resolve a different export
    silently (red-team RR-31): the stub takes the first name in the export
    table with a matching hash. The stub now also requires this value, a
    length-seeded multiply/xor-shift hash with a murmur3 finalizer, so a name
    must match both functions. Matches the C stub's ``import_name_check()``.
    """
    data = bytes(ord(c) & 0xFF for c in s)   # the bytes _import_hash hashes
    h = (0x9E3779B9 ^ len(data)) & 0xFFFFFFFF
    for c in data:
        h = ((h ^ c) * 0x5BD1E995) & 0xFFFFFFFF
        h ^= h >> 15
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h

# HKDF-SHA256 ``info`` strings (domain separation) -- CANONICAL SOURCE OF TRUTH.
# assemble.py and payload.py import these; the native stub hard-codes the exact
# same byte strings. Changing any value here REQUIRES the identical change in
# stub/src, or the stub derives the wrong key and every AES-GCM auth fails.
HKDF_INFO_CODEHASH = b"\x8a\x3c\x01\xf7\x92\xb5\x6d\xe4\x11\x0a\x7f\x53"
HKDF_INFO_SECTION  = b"\x8a\x3c\x01\xf7\x92\xb5\x6d\xe4\x11\x0a\x7f\x53\x2e\x73"
HKDF_INFO_META     = b"\x8a\x3c\x01\xf7\x92\xb5\x6d\xe4\x11\x0a\x7f\x53\x2e\x6d"
HKDF_INFO_SHARD    = b"\x8a\x3c\x01\xf7\x92\xb5\x6d\xe4\x11\x0a\x7f\x53\x2e\x67"

# Canonical metadata AES-GCM AAD (format v2). The explicit domain prevents the
# same tag from being meaningful in another protocol; every integer is encoded
# little-endian at its declared PackInfo width, and the 32-byte image
# measurement (image_measurement) closes it. Keep metadata_aad.[ch] in the C
# loader byte-for-byte identical.
METADATA_AAD_DOMAIN = b"LETHE-META-AAD2\x00"
_METADATA_AAD = struct.Struct("<16sIIQ" + "I" * 19 + "16s32s")
METADATA_AAD_SIZE = _METADATA_AAD.size
assert len(METADATA_AAD_DOMAIN) == 16
assert METADATA_AAD_SIZE == 156

# ---------------------------------------------------------------------------
# PackInfo (fixed 192 bytes)
# ---------------------------------------------------------------------------
#
# magic(8s) format_ver(I) flags(I) original_image_base(Q)
# original_size_of_image(I) oep_rva(I) is_dll(I) section_count(I)
# meta_rva(I) meta_stored_size(I) meta_uncompressed_size(I)
# meta_nonce(12s) meta_tag(16s)
# sections_off(I) imports_off(I) imports_size(I) relocs_off(I) relocs_size(I)
# tls_off(I) pdata_rva(I) pdata_count(I)
# aes_key_enc(32s) kdf_salt(16s) stub_text_rva(I) stub_text_size(I)
# dll_export_rva(I) dll_export_size(I) dll_export_sha256_128(16s)
_PACKINFO = struct.Struct("<8sIIQIIIIIII12s16sIIIIIIII32s16sIIII16s")
PACKINFO_SIZE = _PACKINFO.size
assert PACKINFO_SIZE == 192, f"PackInfo must be 192 bytes, got {PACKINFO_SIZE}"


@dataclass
class PackInfo:
    original_image_base: int = 0
    original_size_of_image: int = 0
    oep_rva: int = 0
    is_dll: int = 0
    flags: int = 0
    section_count: int = 0
    # metadata envelope locator (module RVA + AES-GCM params)
    meta_rva: int = 0
    meta_stored_size: int = 0
    meta_uncompressed_size: int = 0
    meta_nonce: bytes = b"\x00" * 12
    meta_tag: bytes = b"\x00" * 16
    # offsets within the decrypted metadata buffer
    sections_off: int = 0
    imports_off: int = 0
    imports_size: int = 0
    relocs_off: int = 0
    relocs_size: int = 0
    tls_off: int = 0
    # exception table (module RVA into the restored .pdata section)
    pdata_rva: int = 0
    pdata_count: int = 0
    # key material + tamper-evident binding
    aes_key_enc: bytes = b"\x00" * 32
    kdf_salt: bytes = b"\x00" * 16
    stub_text_rva: int = 0
    stub_text_size: int = 0
    # The loader-visible export snapshot exists before DLL initialization.
    # Its truncated SHA-256 is authenticated by the metadata AAD and verified
    # by the stub before any protected source section is restored.
    dll_export_rva: int = 0
    dll_export_size: int = 0
    dll_export_sha256_128: bytes = b"\x00" * 16
    # NOT a PackInfo wire field (pack() ignores it, from_bytes() leaves it
    # zero): the image measurement (image_measurement) that the metadata AAD
    # binds. The stub measures it itself before any IAT call; the assembler
    # computes it from the finished file and seals the metadata with it.
    code_binding: bytes = b"\x00" * 32

    def pack(self, magic: bytes = MAGIC) -> bytes:
        if len(magic) != 8:
            raise ValueError("PackInfo magic must be 8 bytes")
        if len(self.aes_key_enc) != 32:
            raise ValueError("aes_key_enc must be 32 bytes")
        if len(self.meta_nonce) != 12:
            raise ValueError("meta_nonce must be 12 bytes")
        if len(self.meta_tag) != 16:
            raise ValueError("meta_tag must be 16 bytes")
        if len(self.kdf_salt) != 16:
            raise ValueError("kdf_salt must be 16 bytes")
        if len(self.dll_export_sha256_128) != 16:
            raise ValueError("dll_export_sha256_128 must be 16 bytes")
        return _PACKINFO.pack(
            magic, FORMAT_VERSION, self.flags, self.original_image_base,
            self.original_size_of_image, self.oep_rva, self.is_dll,
            self.section_count, self.meta_rva, self.meta_stored_size,
            self.meta_uncompressed_size, self.meta_nonce, self.meta_tag,
            self.sections_off, self.imports_off, self.imports_size,
            self.relocs_off, self.relocs_size, self.tls_off,
            self.pdata_rva, self.pdata_count, self.aes_key_enc, self.kdf_salt,
            self.stub_text_rva, self.stub_text_size, self.dll_export_rva,
            self.dll_export_size, self.dll_export_sha256_128,
        )

    @classmethod
    def from_bytes(cls, data: bytes,
                   expected_magic: Optional[bytes] = MAGIC) -> "PackInfo":
        (magic, ver, flags, imgbase, soi, oep, is_dll, sc, meta_rva,
         meta_stored, meta_uncomp, meta_nonce, meta_tag, sections_off,
         imports_off, imports_size, relocs_off, relocs_size, tls_off, pdata_rva,
         pdata_count, key, salt, st_rva, st_sz, export_rva, export_size,
         export_hash) = _PACKINFO.unpack(
            data[:PACKINFO_SIZE])
        if expected_magic is not None and magic != expected_magic:
            raise ValueError("bad PackInfo magic")
        if ver != FORMAT_VERSION:
            raise ValueError(f"unsupported PackInfo format version {ver}")
        return cls(imgbase, soi, oep, is_dll, flags, sc, meta_rva, meta_stored,
                   meta_uncomp, meta_nonce, meta_tag, sections_off, imports_off,
                   imports_size, relocs_off, relocs_size, tls_off, pdata_rva,
                   pdata_count, key, salt, st_rva, st_sz, export_rva,
                   export_size, export_hash)


def build_metadata_aad(info: PackInfo,
                       domain: bytes = METADATA_AAD_DOMAIN) -> bytes:
    """Serialize the format-v2 metadata AES-GCM authentication context.

    Only fields available before metadata is opened are included. Crypto key
    bytes and nonce/tag are excluded. The stable stub code locator is included,
    and so is ``info.code_binding``, the image measurement of the finished file
    (:func:`image_measurement`): a file whose stub code or loader-visible
    headers were edited then fails the metadata tag even if ``aes_key_enc``
    was re-derived for the new measurement, so moving a build onto edited code
    takes a decrypt and re-seal, never a 32-byte fix-up (red-team RR-1/RR-2).

    ``domain`` is the per-pack AAD domain marker (``Variance.meta_aad``); it
    defaults to the compile-time placeholder for unpatched stubs.
    """
    if not isinstance(info, PackInfo):
        raise TypeError("metadata AAD requires a PackInfo instance")
    if len(domain) != 16:
        raise ValueError("metadata AAD domain must be 16 bytes")
    if len(info.code_binding) != 32:
        raise ValueError("metadata AAD code binding must be 32 bytes")
    return _METADATA_AAD.pack(
        domain,
        FORMAT_VERSION,
        info.flags,
        info.original_image_base,
        info.original_size_of_image,
        info.oep_rva,
        info.is_dll,
        info.section_count,
        info.meta_rva,
        info.meta_stored_size,
        info.meta_uncompressed_size,
        info.sections_off,
        info.imports_off,
        info.imports_size,
        info.relocs_off,
        info.relocs_size,
        info.tls_off,
        info.pdata_rva,
        info.pdata_count,
        info.stub_text_rva,
        info.stub_text_size,
        info.dll_export_rva,
        info.dll_export_size,
        info.dll_export_sha256_128,
        bytes(info.code_binding),
    )


# ---------------------------------------------------------------------------
# code-hash key binding: image measurement and the non-linear mask
# ---------------------------------------------------------------------------
#
# The stub (pe_loader_measure, stub/src/pe_loader.c) measures the mapped image
# as its first action, before any call through the IAT, and derives
#
#   mask    = HKDF-SHA256(ikm  = measurement || shard_term,
#                         salt = kdf_salt, info = hkdf_codehash)
#   master  = aes_key_enc XOR mask
#
# (crypto_derive_key / DVM_PROG_DERIVE_KEY). shard_term is the server shard
# (static VSG3) or its KR2 anchor fold, absent on a build without a shard.
# image_measurement and code_binding_mask below are the packer's halves and
# must stay byte-identical to the C (pinned by tests/test_code_binding.py and
# stub/tests/crypto_kat_test.c).

MEASURE_PAGE = 0x1000
MEASURE_VERSION = 1
_MEASURE_MAX_TLS_CALLBACKS = 64
_MEASURE_MAX_DESCRIPTORS = 1024
_MEASURE_MAX_THUNKS = 65536
_MEASURE_MAX_NAME = 512
_MEASURE_MAX_RELOCS = 64 << 20
_MASK64 = (1 << 64) - 1


class MeasurementError(ValueError):
    """The image cannot be measured (the stub fails closed on the same input)."""


def code_binding_mask(measurement: bytes, shard_term: Optional[bytes],
                      salt: bytes, info: bytes) -> bytes:
    """``HKDF-SHA256(ikm = measurement || shard_term, salt, info)``, 32 bytes.

    The measurement and the shard term enter ONE HKDF, so the mask for other
    code is unknown to anyone without the shard: re-targeting a stored
    ``aes_key_enc`` to edited code is no longer ``enc ^ M(old) ^ M(new)`` from
    public data (red-team RR-1/RR-2). Without a shard the mask is public; the
    metadata AAD then binds the measurement so that edited code still needs a
    full decrypt and re-seal.
    """
    if len(measurement) != 32:
        raise ValueError("image measurement must be 32 bytes")
    if shard_term is not None and len(shard_term) != 32:
        raise ValueError("server shard term must be 32 bytes")
    if len(salt) != 16:
        raise ValueError("kdf_salt must be 16 bytes")
    ikm = bytes(measurement) + (bytes(shard_term) if shard_term is not None
                                else b"")
    prk = hmac.new(bytes(salt), ikm, hashlib.sha256).digest()
    return hmac.new(prk, bytes(info) + b"\x01", hashlib.sha256).digest()


class _MappedFile:
    """Read a PE file as the Windows loader maps it (headers + sections)."""

    def __init__(self, data: bytes):
        self.data = bytes(data)
        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise MeasurementError("not a PE image")
        self.e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.e_lfanew + 24 + 0x70 > len(self.data):
            raise MeasurementError("PE header is truncated")
        if self.data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise MeasurementError("bad PE signature")
        fh = self.e_lfanew + 4
        nsec, = struct.unpack_from("<H", self.data, fh + 2)
        opt_size, = struct.unpack_from("<H", self.data, fh + 16)
        self.opt = fh + 20
        self.image_base, = struct.unpack_from("<Q", self.data, self.opt + 0x18)
        self.size_of_image, = struct.unpack_from("<I", self.data, self.opt + 0x38)
        self.size_of_headers, = struct.unpack_from("<I", self.data, self.opt + 0x3C)
        self.num_dirs, = struct.unpack_from("<I", self.data, self.opt + 0x6C)
        self.sections = []
        st = self.opt + opt_size
        for i in range(nsec):
            name, vsize, rva, raw_size, raw_ptr = struct.unpack_from(
                "<8sIIII", self.data, st + 40 * i)
            span = (vsize + MEASURE_PAGE - 1) & ~(MEASURE_PAGE - 1)
            self.sections.append((rva, span, raw_ptr, min(raw_size, span)))

    def read(self, rva: int, n: int) -> bytes:
        if n < 0 or rva < 0 or rva + n > self.size_of_image:
            raise MeasurementError("measured range lies outside the image")
        out = bytearray(n)
        # headers
        hdr_end = min(self.size_of_headers, len(self.data))
        if rva < hdr_end:
            take = min(n, hdr_end - rva)
            out[:take] = self.data[rva:rva + take]
        for srva, span, ptr, raw in self.sections:
            lo = max(rva, srva)
            hi = min(rva + n, srva + raw)
            if lo < hi:
                chunk = self.data[ptr + (lo - srva):ptr + (hi - srva)]
                out[lo - rva:lo - rva + len(chunk)] = chunk
        return bytes(out)

    def cstr(self, rva: int, limit: int) -> bytes:
        out = bytearray()
        for k in range(limit):
            b = self.read(rva + k, 1)
            out += b
            if b == b"\x00":
                return bytes(out)
        raise MeasurementError("unterminated name in a measured structure")

    def directory(self, index: int) -> Tuple[int, int]:
        if index >= self.num_dirs:
            return (0, 0)
        return struct.unpack_from("<II", self.data, self.opt + 0x70 + 8 * index)


def image_measurement(image: bytes, stub_text_rva: int,
                      stub_text_size: int) -> Tuple[bytes, bytes]:
    """The stub's image measurement of a packed file: ``(measurement, text_hash)``.

    ``text_hash`` is SHA-256 of the whole mapped stub ``.text``:
    ``[stub_text_rva, +align_up(stub_text_size, 0x1000))``, so file slack past
    VirtualSize (which the loader maps executable) is covered. The measurement
    is SHA-256 over, in order:

    * version byte 1, then ``text_hash``;
    * u32 SizeOfHeaders, then the mapped headers ``[0, SizeOfHeaders)`` with
      ImageBase (the loader rewrites it on relocation), CheckSum and the
      certificate directory entry zeroed (so signing the output after packing
      keeps it valid). This covers AddressOfEntryPoint, every data directory
      and the section table with each section's flags;
    * the outer TLS directory: u32 presence, its 40 bytes with each VA turned
      into an RVA, the callback array (as RVAs) and a zero terminator;
    * the import descriptors: u32 presence, each 20-byte descriptor up to the
      one the loader stops at (Name or FirstThunk zero), with its DLL name and,
      when OriginalFirstThunk is set, every lookup thunk and hint/name entry;
    * u32 size of the base-relocation table, then the table.

    Only bytes the Windows loader does not write are measured (the IAT, the
    load-config slots and relocated values other than the normalized VAs above
    are not). Raises :class:`MeasurementError` where the stub fails closed.
    """
    view = _MappedFile(image)
    return _measure(view, view.image_base, stub_text_rva, stub_text_size)


def _measure(view: "_MappedFile", base: int, stub_text_rva: int,
             stub_text_size: int) -> Tuple[bytes, bytes]:
    if stub_text_size <= 0:
        raise MeasurementError("stub .text size is zero")
    span = (stub_text_size + MEASURE_PAGE - 1) & ~(MEASURE_PAGE - 1)
    text_hash = hashlib.sha256(view.read(stub_text_rva, span)).digest()
    h = hashlib.sha256()
    h.update(bytes([MEASURE_VERSION]))
    h.update(text_hash)

    opt = view.opt
    soh = view.size_of_headers
    if (soh > MEASURE_PAGE or view.num_dirs > 16 or
            opt + 0x70 + 8 * view.num_dirs > soh):
        raise MeasurementError("PE headers do not fit the measured page")
    hdr = bytearray(view.read(0, soh))
    hdr[opt + 0x18:opt + 0x20] = bytes(8)        # ImageBase
    hdr[opt + 0x40:opt + 0x44] = bytes(4)        # CheckSum
    if view.num_dirs > 4:                        # certificate directory
        hdr[opt + 0x70 + 32:opt + 0x70 + 40] = bytes(8)
    h.update(struct.pack("<I", soh))
    h.update(bytes(hdr))

    def norm(value: int) -> int:
        return (value - base) & _MASK64 if value else 0

    tls_rva, _tls_size = view.directory(9)
    if not tls_rva:
        h.update(struct.pack("<I", 0))
    else:
        h.update(struct.pack("<I", 1))
        start, end, index, callbacks, zero_fill, chars = struct.unpack(
            "<QQQQII", view.read(tls_rva, 40))
        h.update(struct.pack("<QQQQII", norm(start), norm(end), norm(index),
                             norm(callbacks), zero_fill, chars))
        if callbacks:
            cb_rva = norm(callbacks)
            if cb_rva >= view.size_of_image:
                raise MeasurementError("TLS callback array lies outside the image")
            for k in range(_MEASURE_MAX_TLS_CALLBACKS + 1):
                if k == _MEASURE_MAX_TLS_CALLBACKS:
                    raise MeasurementError("TLS callback array is unterminated")
                value, = struct.unpack("<Q", view.read(cb_rva + 8 * k, 8))
                if value == 0:
                    break
                h.update(struct.pack("<Q", norm(value)))
        h.update(struct.pack("<Q", 0))

    imp_rva, _imp_size = view.directory(1)
    if not imp_rva:
        h.update(struct.pack("<I", 0))
    else:
        h.update(struct.pack("<I", 1))
        for i in range(_MEASURE_MAX_DESCRIPTORS + 1):
            if i == _MEASURE_MAX_DESCRIPTORS:
                raise MeasurementError("import descriptor table is unterminated")
            desc = view.read(imp_rva + 20 * i, 20)
            h.update(desc)
            oft, _tds, _fwd, name, first_thunk = struct.unpack("<IIIII", desc)
            if name == 0 or first_thunk == 0:
                break
            h.update(view.cstr(name, _MEASURE_MAX_NAME))
            if not oft:
                continue
            for k in range(_MEASURE_MAX_THUNKS + 1):
                if k == _MEASURE_MAX_THUNKS:
                    raise MeasurementError("import lookup table is unterminated")
                thunk_bytes = view.read(oft + 8 * k, 8)
                h.update(thunk_bytes)
                thunk, = struct.unpack("<Q", thunk_bytes)
                if thunk == 0:
                    break
                if not thunk >> 63:
                    by_name = thunk & 0xFFFFFFFF
                    h.update(view.read(by_name, 2))
                    h.update(view.cstr(by_name + 2, _MEASURE_MAX_NAME))

    rel_rva, rel_size = view.directory(5)
    if not rel_rva or not rel_size:
        h.update(struct.pack("<I", 0))
    else:
        if rel_size > _MEASURE_MAX_RELOCS:
            raise MeasurementError("base-relocation table is too large")
        h.update(struct.pack("<I", rel_size))
        h.update(view.read(rel_rva, rel_size))
    return h.digest(), text_hash


# ---------------------------------------------------------------------------
# SectionDesc (fixed 52 bytes)
# ---------------------------------------------------------------------------
#
# rva(I) virtual_size(I) stored_size(I) uncompressed_size(I) stored_rva(I)
# characteristics(I) gcm_nonce(12s) gcm_tag(16s)
_SECTIONDESC = struct.Struct("<IIIIII12s16s")
SECTIONDESC_SIZE = _SECTIONDESC.size
assert SECTIONDESC_SIZE == 52, f"SectionDesc must be 52 bytes, got {SECTIONDESC_SIZE}"


@dataclass
class SectionDesc:
    rva: int
    virtual_size: int
    stored_size: int          # compressed+encrypted byte count at stored_rva
    uncompressed_size: int
    stored_rva: int           # module RVA of the stored (compressed+enc) bytes
    characteristics: int      # IMAGE_SCN_* -> final page protection
    gcm_nonce: bytes = b"\x00" * 12
    gcm_tag: bytes = b"\x00" * 16

    def pack(self) -> bytes:
        if len(self.gcm_nonce) != 12:
            raise ValueError("gcm_nonce must be 12 bytes")
        if len(self.gcm_tag) != 16:
            raise ValueError("gcm_tag must be 16 bytes")
        return _SECTIONDESC.pack(self.rva, self.virtual_size, self.stored_size,
                                 self.uncompressed_size, self.stored_rva,
                                 self.characteristics, self.gcm_nonce,
                                 self.gcm_tag)

    @classmethod
    def from_bytes(cls, data: bytes) -> "SectionDesc":
        return cls(*_SECTIONDESC.unpack(data[:SECTIONDESC_SIZE]))


def pack_section_descs(descs: List[SectionDesc]) -> bytes:
    return b"".join(d.pack() for d in descs)


# ---------------------------------------------------------------------------
# Import blob (hash-based, v1)
# ---------------------------------------------------------------------------
#
# No plaintext function or DLL names are stored.  DLL resolution uses PEB
# InMemoryOrderModuleList (hash match) with XOR-encrypted name fallback for
# LoadLibraryA; function resolution walks the export directory by hash.
#
#   u32 enc_pool_size
#   u8  enc_pool[enc_pool_size]      XOR-encrypted DLL name fallback strings
#
#   ImportEntry[] (terminated by dll_name_hash == 0):
#     u32 dll_name_hash              FNV-1a of lowercase DLL name
#     u8  dll_name_xor_key           random byte; decrypt pool entry with XOR
#     u32 dll_name_enc_offset        offset into enc_pool of the XOR'd name
#     u32 func_count
#     FuncEntry[func_count]:
#       u32 iat_rva                  where the stub writes the resolved ptr
#       u16 hint_or_ordinal          0xFFFF = by-hash; else ordinal number
#       u32 func_name_hash           FNV-1a of function name (case-sensitive)
#       u32 preload_iat_rva          outer DLL IAT slot, zero for EXEs
#       u32 func_name_check          _import_name_check of the name; 0 for
#                                    ordinal imports (format v3)
#   u32 terminator (0)               marks end of DLL entries

IMPORT_FUNC_ENTRY_SIZE = 18

@dataclass
class ImportFunc:
    iat_rva: int
    by_ordinal: bool = False
    ordinal: int = 0
    name: str = ""
    preload_iat_rva: int = 0


@dataclass
class ImportDll:
    name: str
    funcs: List[ImportFunc] = field(default_factory=list)


def build_import_blob(dlls: List[ImportDll]) -> bytes:
    """Serialize imports into the hash-based v1 blob consumed by the stub.

    DLL names are hashed (FNV-1a, lowercase) for PEB matching and XOR-encrypted
    into a fallback pool for LoadLibraryA.  Function names are hashed (FNV-1a,
    case-sensitive) and carry a second, independent check value
    (``_import_name_check``).  Ordinal imports store the ordinal directly.
    """
    enc_pool = bytearray()
    entries = bytearray()

    for d in dlls:
        # DLL name hash (lowercase, matching the stub's PEB walk)
        dll_hash = _import_hash(d.name.lower())
        if dll_hash == 0:
            dll_hash = 1                   # 0 is the terminator sentinel

        # XOR-encrypt the DLL name for LoadLibraryA fallback.  The NUL
        # terminator XOR'd with the key produces the key byte itself; since no
        # other plaintext byte is 0, the key byte uniquely marks the end of the
        # encrypted string.
        name_bytes = d.name.encode("ascii") + b"\x00"
        xor_key = os.urandom(1)[0] or 1   # ensure non-zero
        while xor_key == 0:               # belt-and-suspenders
            xor_key = os.urandom(1)[0]
        enc_offset = len(enc_pool)
        enc_pool.extend(b ^ xor_key for b in name_bytes)

        # ImportEntry header
        entries += struct.pack("<I", dll_hash)
        entries += struct.pack("<B", xor_key)
        entries += struct.pack("<I", enc_offset)
        entries += struct.pack("<I", len(d.funcs))

        for f in d.funcs:
            entries += struct.pack("<I", f.iat_rva)
            if f.by_ordinal:
                if not (0 <= f.ordinal <= 0xFFFF):
                    raise ValueError(
                        f"{d.name}: ordinal {f.ordinal} out of range for a "
                        f"PE u16 ordinal field")
                if f.ordinal == IMPORT_HINT_BY_HASH:
                    raise ValueError(
                        f"{d.name}: ordinal 0x{f.ordinal:04X} collides with the "
                        f"by-hash sentinel (IMPORT_HINT_BY_HASH); "
                        f"Lethe cannot import this function by ordinal")
                entries += struct.pack("<H", f.ordinal)
                entries += struct.pack("<I", 0)            # hash unused
                entries += struct.pack("<I", f.preload_iat_rva)
                entries += struct.pack("<I", 0)            # check unused
            else:
                entries += struct.pack("<H", IMPORT_HINT_BY_HASH)
                entries += struct.pack("<I", _import_hash(f.name))
                entries += struct.pack("<I", f.preload_iat_rva)
                entries += struct.pack("<I", _import_name_check(f.name))

    # Terminator
    entries += struct.pack("<I", 0)

    out = bytearray()
    out += struct.pack("<I", len(enc_pool))
    out += enc_pool
    out += entries
    return bytes(out)


def parse_import_blob(blob: bytes) -> List[ImportDll]:
    """Reference parser for the hash-based v1 import blob.

    DLL names are recovered from the XOR-encrypted pool.  Function names are
    NOT recoverable (hashed); by-name imports are returned with ``name=""``.
    Ordinal imports preserve their ordinal value.  Used by structural tests.
    """
    enc_pool_size = struct.unpack_from("<I", blob, 0)[0]
    enc_pool = blob[4:4 + enc_pool_size]
    pos = 4 + enc_pool_size

    dlls: List[ImportDll] = []
    while True:
        (dll_hash,) = struct.unpack_from("<I", blob, pos)
        if dll_hash == 0:
            break
        pos += 4
        (xor_key,) = struct.unpack_from("<B", blob, pos)
        pos += 1
        (enc_offset,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        (func_count,) = struct.unpack_from("<I", blob, pos)
        pos += 4

        # Decrypt DLL name: scan for byte == xor_key (encrypted NUL)
        end = enc_offset
        while end < len(enc_pool) and enc_pool[end] != xor_key:
            end += 1
        dll_name = bytes(
            b ^ xor_key for b in enc_pool[enc_offset:end]
        ).decode("ascii")

        funcs: List[ImportFunc] = []
        for _ in range(func_count):
            (iat_rva,) = struct.unpack_from("<I", blob, pos)
            pos += 4
            (hint_or_ordinal,) = struct.unpack_from("<H", blob, pos)
            pos += 2
            (_func_hash,) = struct.unpack_from("<I", blob, pos)
            pos += 4
            (preload_iat_rva,) = struct.unpack_from("<I", blob, pos)
            pos += 4
            pos += 4                       # func_name_check

            if hint_or_ordinal == IMPORT_HINT_BY_HASH:
                funcs.append(ImportFunc(
                    iat_rva, False, 0, "", preload_iat_rva))
            else:
                funcs.append(ImportFunc(
                    iat_rva, True, hint_or_ordinal, "", preload_iat_rva))

        dlls.append(ImportDll(dll_name, funcs))

    return dlls


def bind_preload_iat_rvas(blob: bytes, preload_iat_rvas: List[int]) -> bytes:
    """Bind authenticated source-import entries to outer DLL IAT slots."""
    out = bytearray(blob)
    if len(out) < 8:
        raise ValueError("import blob is truncated")
    enc_pool_size = struct.unpack_from("<I", out, 0)[0]
    if enc_pool_size > len(out) - 4:
        raise ValueError("import blob string pool is truncated")
    pos = 4 + enc_pool_size
    index = 0
    while True:
        if pos + 4 > len(out):
            raise ValueError("import blob terminator is missing")
        dll_hash = struct.unpack_from("<I", out, pos)[0]
        pos += 4
        if dll_hash == 0:
            if pos != len(out):
                raise ValueError("import blob has trailing bytes")
            break
        if pos + 9 > len(out):
            raise ValueError("import blob DLL entry is truncated")
        enc_offset = struct.unpack_from("<I", out, pos + 1)[0]
        func_count = struct.unpack_from("<I", out, pos + 5)[0]
        pos += 9
        if (enc_offset >= enc_pool_size or
                func_count > (len(out) - pos) // IMPORT_FUNC_ENTRY_SIZE):
            raise ValueError("import blob DLL entry is malformed")
        for _ in range(func_count):
            if index >= len(preload_iat_rvas):
                raise ValueError("preload IAT map has too few entries")
            preload_rva = int(preload_iat_rvas[index])
            if not 0 < preload_rva <= 0xFFFF_FFF7 or preload_rva % 8:
                raise ValueError("preload IAT map contains an invalid RVA")
            struct.pack_into("<I", out, pos + 10, preload_rva)
            pos += IMPORT_FUNC_ENTRY_SIZE
            index += 1
    if index != len(preload_iat_rvas):
        raise ValueError("preload IAT map has too many entries")
    return bytes(out)


# ---------------------------------------------------------------------------
# TLS blob
# ---------------------------------------------------------------------------
#
#   u32 index_rva; u32 raw_start_rva; u32 raw_end_rva; u32 zero_fill;
#   u32 characteristics; u32 callback_count; u32 callbacks[callback_count]

def build_tls_blob(index_rva: int, raw_start_rva: int, raw_end_rva: int,
                   zero_fill: int, callback_rvas: List[int],
                   characteristics: int = 0) -> bytes:
    out = struct.pack("<IIIIII", index_rva, raw_start_rva, raw_end_rva,
                      zero_fill, characteristics, len(callback_rvas))
    out += b"".join(struct.pack("<I", r) for r in callback_rvas)
    return out


# ---------------------------------------------------------------------------
# Metadata envelope layout (pre compression/encryption)
# ---------------------------------------------------------------------------

@dataclass
class MetadataOffsets:
    sections_off: int
    imports_off: int
    imports_size: int
    relocs_off: int
    relocs_size: int
    tls_off: int
    load_config_off: int = 0
    load_config_size: int = 0


def build_metadata(section_descs_blob: bytes, import_blob: bytes,
                   reloc_blob: bytes, tls_blob: bytes,
                   load_config_blob: bytes = b"",
                   ) -> Tuple[bytes, MetadataOffsets]:
    """Lay out the metadata buffer: ``[SectionDesc[]][imports][relocs][tls]``,
    each 4-byte aligned. Returns (buffer, offsets); the offsets go into PackInfo.
    The caller zlib (deflate)-compresses then AES-GCM-encrypts the returned
    buffer as one unit and records ``meta_*`` in PackInfo. The stub decompresses
    with miniz ``mz_uncompress()``; do not use lzma -- the stub cannot decode it."""
    buf = bytearray()

    def align4() -> None:
        while len(buf) % 4:
            buf.append(0)

    sections_off = len(buf)
    buf += section_descs_blob
    align4()
    imports_off = len(buf)
    buf += import_blob
    align4()
    relocs_off = len(buf)
    buf += reloc_blob
    align4()
    tls_off = len(buf)
    buf += tls_blob
    load_config_off = 0
    load_config_size = 0
    if load_config_blob:
        align4()
        load_config_off = len(buf)
        load_config_size = len(load_config_blob)
        buf += load_config_blob
        align4()
        buf += _LOAD_CONFIG_INDEX.pack(
            LOAD_CONFIG_INDEX_MAGIC, load_config_off, load_config_size)
    return bytes(buf), MetadataOffsets(
        sections_off, imports_off, len(import_blob),
        relocs_off, len(reloc_blob), tls_off,
        load_config_off, load_config_size)


# ---------------------------------------------------------------------------
# self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    assert PACKINFO_SIZE == 192
    assert SECTIONDESC_SIZE == 52

    pi = PackInfo(original_image_base=0x140000000, original_size_of_image=0x9000,
                  oep_rva=0x1500, is_dll=0, flags=FLAG_HAS_TLS | FLAG_ANTIDEBUG,
                  section_count=3, meta_rva=0x8000, meta_stored_size=1234,
                  meta_uncompressed_size=4096, meta_nonce=b"\x11" * 12,
                  meta_tag=b"\x22" * 16, sections_off=0, imports_off=156,
                  imports_size=64, relocs_off=224, relocs_size=48, tls_off=272,
                  pdata_rva=0x7000, pdata_count=42, aes_key_enc=b"\x33" * 32,
                  kdf_salt=b"\x44" * 16, stub_text_rva=0x8800,
                  stub_text_size=0x600)
    assert PackInfo.from_bytes(pi.pack()) == pi

    sd = SectionDesc(0x1000, 0x2000, 900, 0x1800, 0x8100, 0x60000020,
                     b"\xAA" * 12, b"\xBB" * 16)
    assert SectionDesc.from_bytes(sd.pack()) == sd

    dlls = [
        ImportDll("KERNEL32.dll", [
            ImportFunc(0x2000, name="LoadLibraryA"),
            ImportFunc(0x2008, name="GetProcAddress"),
            ImportFunc(0x2010, by_ordinal=True, ordinal=17),
        ]),
        ImportDll("USER32.dll", [ImportFunc(0x2100, name="MessageBoxA")]),
    ]
    blob = build_import_blob(dlls)
    parsed = parse_import_blob(blob)
    # DLL names survive the XOR-encrypted round trip
    assert [d.name for d in parsed] == [d.name for d in dlls]
    # Function counts match
    assert [len(d.funcs) for d in parsed] == [len(d.funcs) for d in dlls]
    # Ordinal import preserved
    assert parsed[0].funcs[2].by_ordinal is True
    assert parsed[0].funcs[2].ordinal == 17
    # IAT RVAs preserved
    assert parsed[0].funcs[0].iat_rva == 0x2000
    assert parsed[1].funcs[0].iat_rva == 0x2100

    tls = build_tls_blob(0x3000, 0x3100, 0x3200, 64, [0x4000, 0x4008])
    meta, offs = build_metadata(pack_section_descs([sd]), build_import_blob(dlls),
                                b"\x00" * 12, tls)
    assert offs.sections_off == 0
    assert len(meta) >= SECTIONDESC_SIZE

    print(f"OK  PackInfo={PACKINFO_SIZE}B  SectionDesc={SECTIONDESC_SIZE}B  "
          f"metadata={len(meta)}B  offsets={offs}")
