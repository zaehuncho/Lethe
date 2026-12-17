"""Authenticated page and block envelopes for selected-function Daedalus programs.

This module is the pack-time half of ``stub/src/bytecode_pages.[ch]``.  It is
deliberately independent from the PE materializer: the envelope ABI and its
native reader can be proven before selected-function descriptors are upgraded
to point at sealed programs.

Format v1 is canonical.  All integer fields are little-endian and every offset
is relative to the beginning of the envelope::

    header[128]
    page_record[page_count]  # <plaintext_size, ciphertext_offset, tag[16]>
    ciphertext[plaintext_size]

The header authenticates a SHA-256 digest of the complete page table.  Each
page has an independent HKDF-SHA256-derived AES-256-GCM key and nonce, and its
AAD binds the layout, program identity, page index, length, and offset.

Per-page and per-block key material derives as
``HKDF-SHA256(master, salt, info ‖ program_id ‖ u32le(index) ‖
u64le(env_word))`` expanded to 44 bytes (32 key + 12 nonce).  The trailing
environment-measurement slot is the Decision-5 key folding: sealing and
opening always encode ``env_word = 0`` (a pack is sealed for a clean
environment), while the native runtime folds the anti-debug measurement it
takes at every VM entry, so key material under a dirty environment never
matches the sealed envelope and the block/page AEAD open fails.  There is no
branch on the measurement anywhere: the keys themselves are the enforcement.

The block envelope added for the VM redesign is a parallel canonical format,
not a replacement inside the existing page functions::

    header[160]
    block_record[block_count]  # <code_offset, plain_size, ct_offset, tag[16]>
    ciphertext[plaintext_size]

Its first 72 bytes carry flags, block count, plaintext size, maximum block
size, program id, salt, and chain seed.  The table geometry, table SHA-256,
metadata tag, and reserved zeroes complete the fixed 160-byte header.  The
larger header is deliberate: the chain seed and resident-window size do not
fit in the 128-byte page header without overlapping fields.  Every block uses
the same HKDF-SHA256 key/nonce construction as a page, with only the index
interpretation changed, and its AAD additionally binds the block's code
offset.

Block plaintext is the program's code region.  The input program still uses
the VM's ``[u16 data_size][data][code]`` representation, but this format
currently requires an empty data region; the constant two-byte length prefix
is outside the sealed byte stream, so ``plaintext_size`` and ``data_size`` are
the code size.  ``ct_offset`` values are absolute envelope offsets, exactly as
page ciphertext offsets are.  Individual blocks are capped at 64 KiB, the
native runtime's fixed one-block resident-window allocation.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MAGIC: Final = b"DVPG"
VERSION: Final = 1
FLAGS: Final = 0
HEADER_SIZE: Final = 128
RECORD_SIZE: Final = 24
MIN_PAGE_SIZE: Final = 256
MAX_PAGE_SIZE: Final = 4096
MAX_PAGE_COUNT: Final = 4096
MAX_PLAINTEXT_SIZE: Final = MAX_PAGE_SIZE * MAX_PAGE_COUNT
MASTER_KEY_SIZE: Final = 32
PROGRAM_ID_SIZE: Final = 16
SALT_SIZE: Final = 16
TAG_SIZE: Final = 16
NONCE_SIZE: Final = 12
MATERIAL_SIZE: Final = MASTER_KEY_SIZE + NONCE_SIZE

HKDF_INFO_META: Final = b"LetheDvmMetaKeyNonceV1"
HKDF_INFO_PAGE: Final = b"LetheDvmPageKeyNonceV1"
META_AAD_DOMAIN: Final = b"LetheDvmMetaAAD1"
PAGE_AAD_DOMAIN: Final = b"LetheDvmPageAAD1"

BLOCK_MAGIC: Final = b"DVSB"
BLOCK_VERSION: Final = 1
BLOCK_FLAGS: Final = 0
BLOCK_HEADER_SIZE: Final = 160
BLOCK_RECORD_SIZE: Final = 28
MAX_BLOCK_SIZE: Final = 64 * 1024
MAX_BLOCK_COUNT: Final = MAX_PAGE_COUNT
MAX_BLOCK_PLAINTEXT_SIZE: Final = MAX_PLAINTEXT_SIZE
CHAIN_SEED_SIZE: Final = 16
DVM_INFO_SIZE: Final = 22
AAD_DOMAIN_SIZE: Final = 16

_HEADER = struct.Struct("<4sHHIIII16s16sIIII32s16s8s")
_RECORD = struct.Struct("<II16s")
_BLOCK_HEADER = struct.Struct("<4sHHIIII16s16s16sIIII32s16s24s")
_BLOCK_RECORD = struct.Struct("<III16s")
_HEADER_PREFIX_SIZE: Final = 72
_METADATA_TAG_OFFSET: Final = 104
_BLOCK_METADATA_TAG_OFFSET: Final = 120

assert _HEADER.size == HEADER_SIZE
assert _RECORD.size == RECORD_SIZE
assert _BLOCK_HEADER.size == BLOCK_HEADER_SIZE
assert _BLOCK_RECORD.size == BLOCK_RECORD_SIZE
assert len(HKDF_INFO_META) == DVM_INFO_SIZE
assert len(HKDF_INFO_PAGE) == DVM_INFO_SIZE
assert len(META_AAD_DOMAIN) == AAD_DOMAIN_SIZE
assert len(PAGE_AAD_DOMAIN) == AAD_DOMAIN_SIZE


class BytecodePageError(ValueError):
    """Base error for the authenticated bytecode-page format."""


class BytecodePageFormatError(BytecodePageError):
    """The envelope is non-canonical, truncated, or out of bounds."""


class BytecodePageAuthenticationError(BytecodePageError):
    """The metadata or a page failed authentication."""


class BlockEnvelopeError(ValueError):
    """Base error for the authenticated bytecode-block format."""


class BlockEnvelopeFormatError(BlockEnvelopeError):
    """The block envelope is non-canonical, truncated, or out of bounds."""


class BlockEnvelopeAuthenticationError(BlockEnvelopeError):
    """The block metadata or a block failed authentication."""


@dataclass(frozen=True)
class PageRecord:
    plaintext_size: int
    ciphertext_offset: int
    tag: bytes


@dataclass(frozen=True)
class PageEnvelopeView:
    blob: bytes
    page_size: int
    plaintext_size: int
    page_count: int
    program_id: bytes
    salt: bytes
    table_offset: int
    data_offset: int
    table_size: int
    data_size: int
    table_sha256: bytes
    metadata_tag: bytes
    records: tuple[PageRecord, ...]


@dataclass(frozen=True)
class BlockRecord:
    """One canonical block-table record.

    ``ct_offset`` is the wire-format name and is an absolute envelope offset,
    not an offset relative to the ciphertext region.
    """

    code_offset: int
    plain_size: int
    ct_offset: int
    tag: bytes


@dataclass(frozen=True)
class BlockEnvelopeView:
    blob: bytes
    flags: int
    plaintext_size: int
    max_block_size: int
    block_count: int
    program_id: bytes
    salt: bytes
    chain_seed: bytes
    table_offset: int
    table_size: int
    data_offset: int
    data_size: int
    table_sha256: bytes
    metadata_tag: bytes
    records: tuple[BlockRecord, ...]


def _require_exact(
    value: bytes | bytearray | memoryview,
    size: int,
    label: str,
    error_type: type[ValueError] = BytecodePageError,
) -> bytes:
    raw = bytes(value)
    if len(raw) != size:
        raise error_type(f"{label} must be exactly {size} bytes")
    return raw


def _valid_page_size(page_size: int) -> bool:
    return (
        isinstance(page_size, int)
        and MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE
        and page_size & (page_size - 1) == 0
    )


def _derive_material(master_key: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=MATERIAL_SIZE,
        salt=salt,
        info=info,
    ).derive(master_key)


def derive_metadata_key_nonce(
    master_key: bytes | bytearray | memoryview,
    salt: bytes | bytearray | memoryview,
    program_id: bytes | bytearray | memoryview,
    *,
    info: bytes = HKDF_INFO_META,
) -> tuple[bytes, bytes]:
    key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
    checked_salt = _require_exact(salt, SALT_SIZE, "salt")
    checked_id = _require_exact(program_id, PROGRAM_ID_SIZE, "program id")
    material = _derive_material(
        key, checked_salt, info + checked_id
    )
    return material[:MASTER_KEY_SIZE], material[MASTER_KEY_SIZE:]


def _checked_env_word(env_word: int) -> int:
    """The environment measurement slot of the per-page/per-block KDF.

    The wire construction is ``info ‖ program_id ‖ u32le(index) ‖
    u64le(env_word)`` (docs/VM_REDESIGN.md, Decision 5).  Sealing and opening
    always use zero: a pack is sealed for a clean environment, and the native
    runtime re-measures the environment at every VM entry and folds whatever
    it finds, so execution under a dirty environment derives keys that do not
    open the envelopes.  Nonzero values exist for tests that prove exactly
    that failure."""
    if (
        not isinstance(env_word, int)
        or isinstance(env_word, bool)
        or not 0 <= env_word < (1 << 64)
    ):
        raise BytecodePageError("environment word is outside the derivation domain")
    return env_word


def derive_page_key_nonce(
    master_key: bytes | bytearray | memoryview,
    salt: bytes | bytearray | memoryview,
    program_id: bytes | bytearray | memoryview,
    page_index: int,
    *,
    info: bytes = HKDF_INFO_PAGE,
    env_word: int = 0,
) -> tuple[bytes, bytes]:
    key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
    checked_salt = _require_exact(salt, SALT_SIZE, "salt")
    checked_id = _require_exact(program_id, PROGRAM_ID_SIZE, "program id")
    if not isinstance(page_index, int) or not 0 <= page_index < MAX_PAGE_COUNT:
        raise BytecodePageError("page index is outside the derivation domain")
    material = _derive_material(
        key,
        checked_salt,
        info
        + checked_id
        + struct.pack("<I", page_index)
        + struct.pack("<Q", _checked_env_word(env_word)),
    )
    return material[:MASTER_KEY_SIZE], material[MASTER_KEY_SIZE:]


def _pack_header(
    *,
    page_size: int,
    plaintext_size: int,
    page_count: int,
    program_id: bytes,
    salt: bytes,
    table_offset: int,
    data_offset: int,
    table_size: int,
    data_size: int,
    table_sha256: bytes,
    metadata_tag: bytes,
    magic: bytes = MAGIC,
) -> bytes:
    return _HEADER.pack(
        magic,
        VERSION,
        HEADER_SIZE,
        FLAGS,
        page_size,
        plaintext_size,
        page_count,
        program_id,
        salt,
        table_offset,
        data_offset,
        table_size,
        data_size,
        table_sha256,
        metadata_tag,
        bytes(8),
    )


def _pack_block_header(
    *,
    plaintext_size: int,
    max_block_size: int,
    block_count: int,
    program_id: bytes,
    salt: bytes,
    chain_seed: bytes,
    table_offset: int,
    table_size: int,
    data_offset: int,
    data_size: int,
    table_sha256: bytes,
    metadata_tag: bytes,
) -> bytes:
    return _BLOCK_HEADER.pack(
        BLOCK_MAGIC,
        BLOCK_VERSION,
        BLOCK_HEADER_SIZE,
        BLOCK_FLAGS,
        block_count,
        plaintext_size,
        max_block_size,
        program_id,
        salt,
        chain_seed,
        table_offset,
        table_size,
        data_offset,
        data_size,
        table_sha256,
        metadata_tag,
        bytes(24),
    )


def _metadata_aad(
    header: bytes,
    domain: bytes = META_AAD_DOMAIN,
    tag_offset: int = _METADATA_TAG_OFFSET,
) -> bytes:
    canonical = bytearray(header)
    canonical[tag_offset:tag_offset + TAG_SIZE] = bytes(TAG_SIZE)
    return domain + canonical


def _page_aad(header: bytes, page_index: int, plaintext_size: int,
              ciphertext_offset: int,
              domain: bytes = PAGE_AAD_DOMAIN) -> bytes:
    return (
        domain
        + header[:_HEADER_PREFIX_SIZE]
        + struct.pack("<III", page_index, plaintext_size, ciphertext_offset)
    )


def _block_aad(
    header: bytes,
    block_index: int,
    plaintext_size: int,
    ciphertext_offset: int,
    code_offset: int,
    domain: bytes = PAGE_AAD_DOMAIN,
) -> bytes:
    return (
        domain
        + header[:_HEADER_PREFIX_SIZE]
        + struct.pack(
            "<IIII",
            block_index,
            plaintext_size,
            ciphertext_offset,
            code_offset,
        )
    )


def _marker_fields(markers):
    """Per-pack marker bytes from a Variance, or the placeholder constants."""
    if markers is None:
        return (MAGIC, HKDF_INFO_META, HKDF_INFO_PAGE,
                META_AAD_DOMAIN, PAGE_AAD_DOMAIN)
    return (markers.dvpg_magic, markers.dvm_meta_info, markers.dvm_page_info,
            markers.dvm_meta_aad, markers.dvm_page_aad)


def seal_program(
    program: bytes | bytearray | memoryview,
    master_key: bytes | bytearray | memoryview,
    *,
    program_id: bytes | bytearray | memoryview,
    page_size: int = MAX_PAGE_SIZE,
    salt: bytes | bytearray | memoryview | None = None,
    markers=None,
) -> bytes:
    """Seal one complete VM program into a canonical v1 page envelope.

    ``salt`` defaults to 16 CSPRNG bytes.  Supplying it is intended for
    reproducible builds and known-answer vectors; callers must not reuse the
    same master-key/salt/program-id tuple for different plaintext.
    """
    magic, info_meta, info_page, aad_meta, aad_page = _marker_fields(markers)
    plaintext = bytes(program)
    key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
    checked_id = _require_exact(program_id, PROGRAM_ID_SIZE, "program id")
    checked_salt = os.urandom(SALT_SIZE) if salt is None else _require_exact(
        salt, SALT_SIZE, "salt"
    )
    if not _valid_page_size(page_size):
        raise BytecodePageError(
            f"page size must be a power of two from {MIN_PAGE_SIZE} through {MAX_PAGE_SIZE}"
        )
    if not plaintext:
        raise BytecodePageError("program must not be empty")
    if len(plaintext) > MAX_PLAINTEXT_SIZE:
        raise BytecodePageError("program exceeds the authenticated paging limit")
    page_count = (len(plaintext) + page_size - 1) // page_size
    if page_count > MAX_PAGE_COUNT:
        raise BytecodePageError("program requires too many authenticated pages")

    table_offset = HEADER_SIZE
    table_size = page_count * RECORD_SIZE
    data_offset = table_offset + table_size
    data_size = len(plaintext)
    header_without_hash = _pack_header(
        page_size=page_size,
        plaintext_size=len(plaintext),
        page_count=page_count,
        program_id=checked_id,
        salt=checked_salt,
        table_offset=table_offset,
        data_offset=data_offset,
        table_size=table_size,
        data_size=data_size,
        table_sha256=bytes(32),
        metadata_tag=bytes(TAG_SIZE),
        magic=magic,
    )

    records: list[bytes] = []
    ciphertexts: list[bytes] = []
    offset = data_offset
    for page_index in range(page_count):
        start = page_index * page_size
        page = plaintext[start:start + page_size]
        page_key, nonce = derive_page_key_nonce(
            key, checked_salt, checked_id, page_index, info=info_page
        )
        aad = _page_aad(header_without_hash, page_index, len(page), offset,
                        domain=aad_page)
        sealed = AESGCM(page_key).encrypt(nonce, page, aad)
        ciphertext, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
        records.append(_RECORD.pack(len(page), offset, tag))
        ciphertexts.append(ciphertext)
        offset += len(ciphertext)

    table = b"".join(records)
    table_hash = hashlib.sha256(table).digest()
    unauthenticated_header = _pack_header(
        page_size=page_size,
        plaintext_size=len(plaintext),
        page_count=page_count,
        program_id=checked_id,
        salt=checked_salt,
        table_offset=table_offset,
        data_offset=data_offset,
        table_size=table_size,
        data_size=data_size,
        table_sha256=table_hash,
        metadata_tag=bytes(TAG_SIZE),
        magic=magic,
    )
    meta_key, meta_nonce = derive_metadata_key_nonce(
        key, checked_salt, checked_id, info=info_meta
    )
    metadata_tag = AESGCM(meta_key).encrypt(
        meta_nonce, b"", _metadata_aad(unauthenticated_header, domain=aad_meta)
    )
    assert len(metadata_tag) == TAG_SIZE
    header = _pack_header(
        page_size=page_size,
        plaintext_size=len(plaintext),
        page_count=page_count,
        program_id=checked_id,
        salt=checked_salt,
        table_offset=table_offset,
        data_offset=data_offset,
        table_size=table_size,
        data_size=data_size,
        table_sha256=table_hash,
        metadata_tag=metadata_tag,
        magic=magic,
    )
    return header + table + b"".join(ciphertexts)


def parse_envelope(blob: bytes | bytearray | memoryview,
                   expected_magic: bytes = MAGIC) -> PageEnvelopeView:
    raw = bytes(blob)
    if len(raw) < HEADER_SIZE:
        raise BytecodePageFormatError("page envelope header is truncated")
    if len(raw) > HEADER_SIZE + MAX_PAGE_COUNT * RECORD_SIZE + MAX_PLAINTEXT_SIZE:
        raise BytecodePageFormatError("page envelope exceeds the format limit")
    (
        magic,
        version,
        header_size,
        flags,
        page_size,
        plaintext_size,
        page_count,
        program_id,
        salt,
        table_offset,
        data_offset,
        table_size,
        data_size,
        table_sha256,
        metadata_tag,
        reserved,
    ) = _HEADER.unpack_from(raw)
    if magic != expected_magic:
        raise BytecodePageFormatError("page envelope magic is invalid")
    if version != VERSION:
        raise BytecodePageFormatError("page envelope version is unsupported")
    if header_size != HEADER_SIZE:
        raise BytecodePageFormatError("page envelope header size is non-canonical")
    if flags != FLAGS:
        raise BytecodePageFormatError("page envelope flags are unsupported")
    if not _valid_page_size(page_size):
        raise BytecodePageFormatError("page envelope page size is invalid")
    if not 0 < plaintext_size <= MAX_PLAINTEXT_SIZE:
        raise BytecodePageFormatError("page envelope plaintext size is invalid")
    expected_count = (plaintext_size + page_size - 1) // page_size
    if page_count != expected_count or page_count > MAX_PAGE_COUNT:
        raise BytecodePageFormatError("page envelope page count is non-canonical")
    expected_table_size = page_count * RECORD_SIZE
    if table_offset != HEADER_SIZE or table_size != expected_table_size:
        raise BytecodePageFormatError("page envelope table geometry is non-canonical")
    if data_offset != table_offset + table_size or data_size != plaintext_size:
        raise BytecodePageFormatError("page envelope data geometry is non-canonical")
    if data_offset + data_size != len(raw):
        raise BytecodePageFormatError("page envelope length is non-canonical")
    if reserved != bytes(8):
        raise BytecodePageFormatError("page envelope reserved bytes are nonzero")

    records: list[PageRecord] = []
    offset = data_offset
    remaining = plaintext_size
    for page_index in range(page_count):
        record_offset = table_offset + page_index * RECORD_SIZE
        size, ciphertext_offset, tag = _RECORD.unpack_from(raw, record_offset)
        expected_size = min(page_size, remaining)
        if size != expected_size or ciphertext_offset != offset:
            raise BytecodePageFormatError(
                f"page record {page_index} geometry is non-canonical"
            )
        records.append(PageRecord(size, ciphertext_offset, tag))
        offset += size
        remaining -= size
    if remaining != 0 or offset != len(raw):
        raise BytecodePageFormatError("page record coverage is incomplete")
    return PageEnvelopeView(
        blob=raw,
        page_size=page_size,
        plaintext_size=plaintext_size,
        page_count=page_count,
        program_id=program_id,
        salt=salt,
        table_offset=table_offset,
        data_offset=data_offset,
        table_size=table_size,
        data_size=data_size,
        table_sha256=table_sha256,
        metadata_tag=metadata_tag,
        records=tuple(records),
    )


def _verify_metadata(view: PageEnvelopeView, master_key: bytes,
                     info: bytes = HKDF_INFO_META,
                     domain: bytes = META_AAD_DOMAIN) -> None:
    table = view.blob[view.table_offset:view.data_offset]
    actual_hash = hashlib.sha256(table).digest()
    if not hmac.compare_digest(actual_hash, view.table_sha256):
        raise BytecodePageAuthenticationError(
            "page envelope metadata authentication failed"
        )
    meta_key, nonce = derive_metadata_key_nonce(
        master_key, view.salt, view.program_id, info=info
    )
    try:
        AESGCM(meta_key).decrypt(
            nonce,
            view.metadata_tag,
            _metadata_aad(view.blob[:HEADER_SIZE], domain=domain),
        )
    except InvalidTag as exc:
        raise BytecodePageAuthenticationError(
            "page envelope metadata authentication failed"
        ) from exc


def _open_page(view: PageEnvelopeView, master_key: bytes,
               page_index: int,
               info: bytes = HKDF_INFO_PAGE,
               domain: bytes = PAGE_AAD_DOMAIN) -> bytes:
    if not isinstance(page_index, int) or not 0 <= page_index < view.page_count:
        raise BytecodePageError("page index is outside the envelope")
    record = view.records[page_index]
    ciphertext = view.blob[
        record.ciphertext_offset:record.ciphertext_offset + record.plaintext_size
    ]
    page_key, nonce = derive_page_key_nonce(
        master_key, view.salt, view.program_id, page_index, info=info
    )
    aad = _page_aad(
        view.blob[:HEADER_SIZE],
        page_index,
        record.plaintext_size,
        record.ciphertext_offset,
        domain=domain,
    )
    try:
        return AESGCM(page_key).decrypt(
            nonce, ciphertext + record.tag, aad
        )
    except InvalidTag as exc:
        raise BytecodePageAuthenticationError(
            f"bytecode page {page_index} authentication failed"
        ) from exc


def _byte_argument(
    value: bytes | bytearray | memoryview,
    label: str,
    error_type: type[ValueError] = BlockEnvelopeError,
) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise error_type(f"{label} must be a byte string")
    return bytes(value)


def _require_block_exact(
    value: bytes | bytearray | memoryview,
    size: int,
    label: str,
) -> bytes:
    return _require_exact(
        _byte_argument(value, label), size, label, BlockEnvelopeError
    )


def _block_domain_fields(
    markers,
    meta_info,
    page_info,
    meta_domain,
    page_domain,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Resolve explicit/marker/default block domain bytes and enforce ABI widths."""
    if markers is None:
        defaults = (
            HKDF_INFO_META,
            HKDF_INFO_PAGE,
            META_AAD_DOMAIN,
            PAGE_AAD_DOMAIN,
        )
    else:
        defaults = (
            markers.dvm_meta_info,
            markers.dvm_page_info,
            markers.dvm_meta_aad,
            markers.dvm_page_aad,
        )
    chosen = (
        defaults[0] if meta_info is None else meta_info,
        defaults[1] if page_info is None else page_info,
        defaults[2] if meta_domain is None else meta_domain,
        defaults[3] if page_domain is None else page_domain,
    )
    return (
        _require_block_exact(chosen[0], DVM_INFO_SIZE, "metadata HKDF info"),
        _require_block_exact(chosen[1], DVM_INFO_SIZE, "block HKDF info"),
        _require_block_exact(chosen[2], AAD_DOMAIN_SIZE, "metadata AAD domain"),
        _require_block_exact(chosen[3], AAD_DOMAIN_SIZE, "block AAD domain"),
    )


def derive_block_key_nonce(
    master_key: bytes | bytearray | memoryview,
    salt: bytes | bytearray | memoryview,
    program_id: bytes | bytearray | memoryview,
    block_index: int,
    *,
    info: bytes = HKDF_INFO_PAGE,
    env_word: int = 0,
) -> tuple[bytes, bytes]:
    """Derive one block's AES-256-GCM key and nonce.

    This is deliberately the page KDF with the index reinterpreted as a block
    index: ``HKDF-SHA256(master_key, salt, info ‖ program_id ‖ u32le(index) ‖
    u64le(env_word))`` expanded to 44 bytes, split as 32 bytes of key followed
    by a 12-byte nonce.  Keeping the exact page construction means the
    existing native KDF and known-answer vectors carry over without a
    parallel derivation story.  ``env_word`` is the environment measurement
    slot of Decision 5: sealing and opening clean packs always use zero, and
    nonzero exists so tests can prove a dirty-environment derivation fails
    authentication.
    """
    key = _require_block_exact(master_key, MASTER_KEY_SIZE, "master key")
    checked_salt = _require_block_exact(salt, SALT_SIZE, "salt")
    checked_id = _require_block_exact(program_id, PROGRAM_ID_SIZE, "program id")
    checked_info = _byte_argument(info, "block HKDF info")
    if not isinstance(block_index, int) or not 0 <= block_index < MAX_BLOCK_COUNT:
        raise BlockEnvelopeError("block index is outside the derivation domain")
    if (
        not isinstance(env_word, int)
        or isinstance(env_word, bool)
        or not 0 <= env_word < (1 << 64)
    ):
        raise BlockEnvelopeError("environment word is outside the derivation domain")
    return derive_page_key_nonce(
        key, checked_salt, checked_id, block_index,
        info=checked_info, env_word=env_word,
    )


def _program_code_region(program: bytes | bytearray | memoryview) -> bytes:
    raw = _byte_argument(program, "program")
    if len(raw) < 2:
        raise BlockEnvelopeError("program is too short for its data-size prefix")
    data_size = struct.unpack_from("<H", raw)[0]
    if len(raw) < 2 + data_size:
        raise BlockEnvelopeError("program data region is truncated")
    if data_size != 0:
        raise BlockEnvelopeError(
            "block-sealed programs currently require an empty data region"
        )
    code = raw[2:]
    if not code:
        raise BlockEnvelopeError("program code region must not be empty")
    return code


def _checked_block_leaders(leaders, code_size: int) -> tuple[int, ...]:
    if isinstance(leaders, (bytes, bytearray, memoryview)):
        raise BlockEnvelopeError("block leaders must be an iterable of integers")
    try:
        values = tuple(leaders)
    except TypeError as exc:
        raise BlockEnvelopeError("block leaders must be an iterable of integers") from exc
    if not values:
        raise BlockEnvelopeError("block leaders must not be empty")
    for leader in values:
        if not isinstance(leader, int) or isinstance(leader, bool):
            raise BlockEnvelopeError("block leaders must be integers")
        if leader < 0 or leader >= code_size:
            raise BlockEnvelopeError("block leader is outside the code region")
    if values[0] != 0:
        raise BlockEnvelopeError("block leaders must start at code offset 0")
    if any(values[index] <= values[index - 1] for index in range(1, len(values))):
        raise BlockEnvelopeError("block leaders must be strictly sorted")
    return values


def seal_program_blocks(
    program: bytes | bytearray | memoryview,
    master_key: bytes | bytearray | memoryview,
    program_id: bytes | bytearray | memoryview,
    leaders: list[int],
    salt: bytes | bytearray | memoryview | None = None,
    chain_seed: bytes | bytearray | memoryview | None = None,
    *,
    meta_domain: bytes | bytearray | memoryview | None = None,
    page_domain: bytes | bytearray | memoryview | None = None,
    meta_info: bytes | bytearray | memoryview | None = None,
    page_info: bytes | bytearray | memoryview | None = None,
    markers=None,
) -> bytes:
    """Seal one VM program's code region into a canonical v1 block envelope.

    ``leaders`` are code-relative basic-block offsets.  They must begin with
    zero, be strictly sorted, and end before the code region ends; block *i*
    is the half-open span ``[leaders[i], leaders[i+1])``, with the final block
    running to the end of the code.  Blocks therefore cover the complete code
    region exactly once and the record table is canonical by construction.

    ``salt`` and ``chain_seed`` default to independent CSPRNG bytes.  Passing
    them is intended for reproducible builds and known-answer vectors.  The
    chain seed is authenticated here but intentionally does not enter the
    at-rest AEAD keys; it is runtime key-chain material for the redesigned VM.

    The ``*_info`` values are HKDF info domains and the ``*_domain`` values
    are AEAD AAD domains.  Explicit values win; otherwise ``markers`` supplies
    the per-pack ``dvm_*`` bytes, with the fixed page-envelope domains as the
    non-varied fallback.  HKDF infos must be 22 bytes and AAD domains 16
    bytes, the fixed widths of the native marker ABI.  The same selection must
    be passed to :func:`open_program_blocks`.  Reusing one
    master-key/salt/program-id tuple for different plaintext has the same
    nonce-reuse hazard it has in the page format and must not happen.
    """
    code = _program_code_region(program)
    checked_leaders = _checked_block_leaders(leaders, len(code))
    key = _require_block_exact(master_key, MASTER_KEY_SIZE, "master key")
    checked_id = _require_block_exact(program_id, PROGRAM_ID_SIZE, "program id")
    checked_salt = os.urandom(SALT_SIZE) if salt is None else _require_block_exact(
        salt, SALT_SIZE, "salt"
    )
    checked_chain_seed = (
        os.urandom(CHAIN_SEED_SIZE)
        if chain_seed is None
        else _require_block_exact(chain_seed, CHAIN_SEED_SIZE, "chain seed")
    )
    (
        checked_meta_info,
        checked_page_info,
        checked_meta_domain,
        checked_page_domain,
    ) = _block_domain_fields(
        markers, meta_info, page_info, meta_domain, page_domain
    )

    block_count = len(checked_leaders)
    if block_count > MAX_BLOCK_COUNT:
        raise BlockEnvelopeError("program requires too many authenticated blocks")
    if len(code) > MAX_BLOCK_PLAINTEXT_SIZE:
        raise BlockEnvelopeError("program exceeds the authenticated block limit")

    spans: list[tuple[int, bytes]] = []
    for block_index, start in enumerate(checked_leaders):
        end = (
            checked_leaders[block_index + 1]
            if block_index + 1 < block_count
            else len(code)
        )
        spans.append((start, code[start:end]))
    max_block_size = max(len(block) for _start, block in spans)
    if max_block_size > MAX_BLOCK_SIZE:
        raise BlockEnvelopeError("program block exceeds the resident-window limit")

    table_offset = BLOCK_HEADER_SIZE
    table_size = block_count * BLOCK_RECORD_SIZE
    data_offset = table_offset + table_size
    data_size = len(code)
    header_without_hash = _pack_block_header(
        plaintext_size=len(code),
        max_block_size=max_block_size,
        block_count=block_count,
        program_id=checked_id,
        salt=checked_salt,
        chain_seed=checked_chain_seed,
        table_offset=table_offset,
        table_size=table_size,
        data_offset=data_offset,
        data_size=data_size,
        table_sha256=bytes(32),
        metadata_tag=bytes(TAG_SIZE),
    )

    records: list[bytes] = []
    ciphertexts: list[bytes] = []
    offset = data_offset
    for block_index, (code_offset, plaintext) in enumerate(spans):
        block_key, nonce = derive_block_key_nonce(
            key,
            checked_salt,
            checked_id,
            block_index,
            info=checked_page_info,
        )
        aad = _block_aad(
            header_without_hash,
            block_index,
            len(plaintext),
            offset,
            code_offset,
            domain=checked_page_domain,
        )
        sealed = AESGCM(block_key).encrypt(nonce, plaintext, aad)
        ciphertext, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
        records.append(_BLOCK_RECORD.pack(code_offset, len(plaintext), offset, tag))
        ciphertexts.append(ciphertext)
        offset += len(ciphertext)

    table = b"".join(records)
    table_hash = hashlib.sha256(table).digest()
    unauthenticated_header = _pack_block_header(
        plaintext_size=len(code),
        max_block_size=max_block_size,
        block_count=block_count,
        program_id=checked_id,
        salt=checked_salt,
        chain_seed=checked_chain_seed,
        table_offset=table_offset,
        table_size=table_size,
        data_offset=data_offset,
        data_size=data_size,
        table_sha256=table_hash,
        metadata_tag=bytes(TAG_SIZE),
    )
    meta_key, meta_nonce = derive_metadata_key_nonce(
        key, checked_salt, checked_id, info=checked_meta_info
    )
    metadata_tag = AESGCM(meta_key).encrypt(
        meta_nonce,
        b"",
        _metadata_aad(
            unauthenticated_header,
            domain=checked_meta_domain,
            tag_offset=_BLOCK_METADATA_TAG_OFFSET,
        ),
    )
    assert len(metadata_tag) == TAG_SIZE
    header = _pack_block_header(
        plaintext_size=len(code),
        max_block_size=max_block_size,
        block_count=block_count,
        program_id=checked_id,
        salt=checked_salt,
        chain_seed=checked_chain_seed,
        table_offset=table_offset,
        table_size=table_size,
        data_offset=data_offset,
        data_size=data_size,
        table_sha256=table_hash,
        metadata_tag=metadata_tag,
    )
    return header + table + b"".join(ciphertexts)


def parse_block_envelope(blob: bytes | bytearray | memoryview) -> BlockEnvelopeView:
    """Strictly parse one canonical block envelope without authenticating it.

    The canonical record table is contiguous in both dimensions: code offsets
    cover ``[0, plaintext_size)`` without gaps or overlap, and ciphertext
    offsets cover ``[data_offset, len(blob))`` in the same order.  That makes
    sorting, coverage, table geometry, and the resident-window size structural
    properties rather than policy checks.
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise BlockEnvelopeFormatError("block envelope must be a byte string")
    raw = bytes(blob)
    if len(raw) < BLOCK_HEADER_SIZE:
        raise BlockEnvelopeFormatError("block envelope header is truncated")
    if len(raw) > (
        BLOCK_HEADER_SIZE
        + MAX_BLOCK_COUNT * BLOCK_RECORD_SIZE
        + MAX_BLOCK_PLAINTEXT_SIZE
    ):
        raise BlockEnvelopeFormatError("block envelope exceeds the format limit")
    (
        magic,
        version,
        header_size,
        flags,
        block_count,
        plaintext_size,
        max_block_size,
        program_id,
        salt,
        chain_seed,
        table_offset,
        table_size,
        data_offset,
        data_size,
        table_sha256,
        metadata_tag,
        reserved,
    ) = _BLOCK_HEADER.unpack_from(raw)
    if magic != BLOCK_MAGIC:
        raise BlockEnvelopeFormatError("block envelope magic is invalid")
    if version != BLOCK_VERSION:
        raise BlockEnvelopeFormatError("block envelope version is unsupported")
    if header_size != BLOCK_HEADER_SIZE:
        raise BlockEnvelopeFormatError("block envelope header size is non-canonical")
    if flags != BLOCK_FLAGS:
        raise BlockEnvelopeFormatError("block envelope flags are unsupported")
    if not 0 < block_count <= MAX_BLOCK_COUNT:
        raise BlockEnvelopeFormatError("block envelope block count is invalid")
    if not 0 < plaintext_size <= MAX_BLOCK_PLAINTEXT_SIZE:
        raise BlockEnvelopeFormatError("block envelope plaintext size is invalid")
    if (
        not 0 < max_block_size <= plaintext_size
        or max_block_size > MAX_BLOCK_SIZE
    ):
        raise BlockEnvelopeFormatError("block envelope maximum block size is invalid")
    expected_table_size = block_count * BLOCK_RECORD_SIZE
    if table_offset != BLOCK_HEADER_SIZE or table_size != expected_table_size:
        raise BlockEnvelopeFormatError("block envelope table geometry is non-canonical")
    if data_offset != table_offset + table_size or data_size != plaintext_size:
        raise BlockEnvelopeFormatError("block envelope data geometry is non-canonical")
    if data_offset + data_size != len(raw):
        raise BlockEnvelopeFormatError("block envelope length is non-canonical")
    if reserved != bytes(24):
        raise BlockEnvelopeFormatError("block envelope reserved bytes are nonzero")

    records: list[BlockRecord] = []
    expected_code_offset = 0
    expected_ciphertext_offset = data_offset
    largest = 0
    for block_index in range(block_count):
        record_offset = table_offset + block_index * BLOCK_RECORD_SIZE
        code_offset, plain_size, ct_offset, tag = _BLOCK_RECORD.unpack_from(
            raw, record_offset
        )
        if (
            plain_size == 0
            or plain_size > MAX_BLOCK_SIZE
            or code_offset != expected_code_offset
            or ct_offset != expected_ciphertext_offset
        ):
            raise BlockEnvelopeFormatError(
                f"block record {block_index} geometry is non-canonical"
            )
        records.append(BlockRecord(code_offset, plain_size, ct_offset, tag))
        expected_code_offset += plain_size
        expected_ciphertext_offset += plain_size
        largest = max(largest, plain_size)
    if (
        expected_code_offset != plaintext_size
        or expected_ciphertext_offset != len(raw)
    ):
        raise BlockEnvelopeFormatError("block record coverage is incomplete")
    if largest != max_block_size:
        raise BlockEnvelopeFormatError(
            "block envelope maximum block size is non-canonical"
        )
    return BlockEnvelopeView(
        blob=raw,
        flags=flags,
        plaintext_size=plaintext_size,
        max_block_size=max_block_size,
        block_count=block_count,
        program_id=program_id,
        salt=salt,
        chain_seed=chain_seed,
        table_offset=table_offset,
        table_size=table_size,
        data_offset=data_offset,
        data_size=data_size,
        table_sha256=table_sha256,
        metadata_tag=metadata_tag,
        records=tuple(records),
    )


def _verify_block_metadata(
    view: BlockEnvelopeView,
    master_key: bytes,
    info: bytes = HKDF_INFO_META,
    domain: bytes = META_AAD_DOMAIN,
) -> None:
    table = view.blob[view.table_offset:view.table_offset + view.table_size]
    actual_hash = hashlib.sha256(table).digest()
    if not hmac.compare_digest(actual_hash, view.table_sha256):
        raise BlockEnvelopeAuthenticationError(
            "block envelope metadata authentication failed"
        )
    meta_key, nonce = derive_metadata_key_nonce(
        master_key, view.salt, view.program_id, info=info
    )
    try:
        AESGCM(meta_key).decrypt(
            nonce,
            view.metadata_tag,
            _metadata_aad(
                view.blob[:BLOCK_HEADER_SIZE],
                domain=domain,
                tag_offset=_BLOCK_METADATA_TAG_OFFSET,
            ),
        )
    except InvalidTag as exc:
        raise BlockEnvelopeAuthenticationError(
            "block envelope metadata authentication failed"
        ) from exc


def _open_block(
    view: BlockEnvelopeView,
    master_key: bytes,
    block_index: int,
    info: bytes = HKDF_INFO_PAGE,
    domain: bytes = PAGE_AAD_DOMAIN,
) -> bytes:
    if not isinstance(block_index, int) or not 0 <= block_index < view.block_count:
        raise BlockEnvelopeError("block index is outside the envelope")
    record = view.records[block_index]
    ciphertext = view.blob[
        record.ct_offset:record.ct_offset + record.plain_size
    ]
    block_key, nonce = derive_block_key_nonce(
        master_key, view.salt, view.program_id, block_index, info=info
    )
    aad = _block_aad(
        view.blob[:BLOCK_HEADER_SIZE],
        block_index,
        record.plain_size,
        record.ct_offset,
        record.code_offset,
        domain=domain,
    )
    try:
        return AESGCM(block_key).decrypt(
            nonce, ciphertext + record.tag, aad
        )
    except InvalidTag as exc:
        raise BlockEnvelopeAuthenticationError(
            f"bytecode block {block_index} authentication failed"
        ) from exc


def open_program_blocks(
    blob: bytes | bytearray | memoryview,
    master_key: bytes | bytearray | memoryview,
    expected_program_id: bytes | bytearray | memoryview | None = None,
    *,
    meta_domain: bytes | bytearray | memoryview | None = None,
    page_domain: bytes | bytearray | memoryview | None = None,
    meta_info: bytes | bytearray | memoryview | None = None,
    page_info: bytes | bytearray | memoryview | None = None,
    markers=None,
) -> list[tuple[int, bytes]]:
    """Open every block in a block envelope and return ``(code_offset, bytes)``.

    Verification is fail-closed and ordered: canonical structure, caller-
    supplied program id when present, table digest, metadata AEAD tag, then
    each block's independent AEAD tag.  No partially opened block list is
    returned; any authentication failure raises and discards the result.  The
    domain selection is identical to :func:`seal_program_blocks`: explicit
    values win, then ``markers``, then the fixed page-envelope domains.
    """
    key = _require_block_exact(master_key, MASTER_KEY_SIZE, "master key")
    (
        checked_meta_info,
        checked_page_info,
        checked_meta_domain,
        checked_page_domain,
    ) = _block_domain_fields(
        markers, meta_info, page_info, meta_domain, page_domain
    )
    view = parse_block_envelope(blob)
    if expected_program_id is not None:
        checked_id = _require_block_exact(
            expected_program_id, PROGRAM_ID_SIZE, "expected program id"
        )
        if not hmac.compare_digest(checked_id, view.program_id):
            raise BlockEnvelopeAuthenticationError(
                "block envelope program id authentication failed"
            )
    _verify_block_metadata(
        view, key, info=checked_meta_info, domain=checked_meta_domain
    )
    opened: list[tuple[int, bytes]] = []
    for block_index, record in enumerate(view.records):
        plaintext = _open_block(
            view,
            key,
            block_index,
            info=checked_page_info,
            domain=checked_page_domain,
        )
        opened.append((record.code_offset, plaintext))
    return opened


class AuthenticatedPageCache:
    """One-page plaintext cache with explicit wipe-on-evict semantics."""

    def __init__(self, blob: bytes | bytearray | memoryview,
                 master_key: bytes | bytearray | memoryview,
                 markers=None):
        key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
        (self._magic, self._info_meta, self._info_page,
         self._aad_meta, self._aad_page) = _marker_fields(markers)
        self.view = parse_envelope(blob, expected_magic=self._magic)
        _verify_metadata(self.view, key, info=self._info_meta,
                         domain=self._aad_meta)
        self._page = bytearray(self.view.page_size)
        self._cached_index: int | None = None
        self._cached_size = 0

    def _wipe(self) -> None:
        self._page[:] = bytes(len(self._page))
        self._cached_index = None
        self._cached_size = 0

    def get_page(
        self,
        page_index: int,
        master_key: bytes | bytearray | memoryview,
    ) -> memoryview:
        key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
        if page_index == self._cached_index:
            return memoryview(self._page)[:self._cached_size]
        self._wipe()
        try:
            plaintext = _open_page(self.view, key, page_index,
                                   info=self._info_page,
                                   domain=self._aad_page)
        except Exception:
            self._wipe()
            raise
        self._page[:len(plaintext)] = plaintext
        self._cached_index = page_index
        self._cached_size = len(plaintext)
        return memoryview(self._page)[:self._cached_size]

    def read(
        self,
        offset: int,
        size: int,
        master_key: bytes | bytearray | memoryview,
    ) -> bytes:
        if not isinstance(offset, int) or not isinstance(size, int):
            raise BytecodePageError("read offset and size must be integers")
        if offset < 0 or size < 0 or offset + size > self.view.plaintext_size:
            raise BytecodePageError("bytecode read is outside the program")
        output = bytearray(size)
        consumed = 0
        while consumed < size:
            absolute = offset + consumed
            page_index = absolute // self.view.page_size
            within_page = absolute % self.view.page_size
            page = self.get_page(page_index, master_key)
            take = min(size - consumed, len(page) - within_page)
            output[consumed:consumed + take] = page[
                within_page:within_page + take
            ]
            consumed += take
        return bytes(output)

    def close(self) -> None:
        self._wipe()

    def __enter__(self) -> "AuthenticatedPageCache":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def open_program(
    blob: bytes | bytearray | memoryview,
    master_key: bytes | bytearray | memoryview,
    *,
    markers=None,
) -> bytes:
    key = _require_exact(master_key, MASTER_KEY_SIZE, "master key")
    with AuthenticatedPageCache(blob, key, markers=markers) as cache:
        return cache.read(0, cache.view.plaintext_size, key)


__all__ = [
    "AuthenticatedPageCache",
    "BLOCK_FLAGS",
    "BLOCK_HEADER_SIZE",
    "BLOCK_MAGIC",
    "BLOCK_RECORD_SIZE",
    "BLOCK_VERSION",
    "BlockEnvelopeAuthenticationError",
    "BlockEnvelopeError",
    "BlockEnvelopeFormatError",
    "BlockEnvelopeView",
    "BlockRecord",
    "BytecodePageAuthenticationError",
    "BytecodePageError",
    "BytecodePageFormatError",
    "CHAIN_SEED_SIZE",
    "HEADER_SIZE",
    "MAGIC",
    "MAX_BLOCK_COUNT",
    "MAX_BLOCK_PLAINTEXT_SIZE",
    "MAX_BLOCK_SIZE",
    "MAX_PAGE_COUNT",
    "MAX_PAGE_SIZE",
    "MAX_PLAINTEXT_SIZE",
    "MIN_PAGE_SIZE",
    "PageEnvelopeView",
    "PageRecord",
    "RECORD_SIZE",
    "VERSION",
    "derive_block_key_nonce",
    "derive_metadata_key_nonce",
    "derive_page_key_nonce",
    "open_program",
    "open_program_blocks",
    "parse_block_envelope",
    "parse_envelope",
    "seal_program",
    "seal_program_blocks",
]
