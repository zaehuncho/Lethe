"""The Lethe identity record: a documented label in every pack's header.

Lethe output is meant to be recognisable (docs/IDENTIFYING_LETHE_OUTPUT.md).
Instead of leaving analysts to infer that from layout, every pack carries this
64-byte record at file offset 0x80, between the DOS stub and the PE signature
(``e_lfanew`` is 0xC0). Windows never reads that area.

Layout (little-endian):

    0x00  8   magic             b"LETHE-ID"
    0x08  u16 record_version    1
    0x0A  u16 record_size       64
    0x0C  u16 container_format  packer.container.FORMAT_VERSION
    0x0E  u16 kind              1 = EXE pack, 2 = DLL pack
    0x10  16  packer_version    ASCII, NUL-padded (packer.__version__)
    0x20  28  reserved          zero
    0x3C  u32 crc32             CRC-32 of bytes 0x00..0x3B

The record is a label, not proof: anyone can copy it into another file, and
the CRC only catches accidental damage. It says how a file was built, not
whether the file is safe or who built it; judge that by its signature.

It deliberately holds nothing about the protected program, the pack's options
or the customer (see red-team RR-23 and RR-26 on what headers must not reveal).

tools/identify_lethe.py carries its own copy of the parser so that it runs
without the packer; tests/test_identity_record.py keeps the two in step.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

MAGIC = b"LETHE-ID"
RECORD_VERSION = 1
RECORD_SIZE = 0x40
FILE_OFFSET = 0x80          # right after the 0x40 DOS header and 0x40 DOS stub
E_LFANEW = FILE_OFFSET + RECORD_SIZE   # 0xC0
KIND_EXE = 1
KIND_DLL = 2
_VERSION_LEN = 16
_HEAD = struct.Struct("<8sHHHH16s")    # 0x20 bytes
_CRC_OFFSET = RECORD_SIZE - 4


class IdentityRecordError(ValueError):
    """The bytes are not a valid identity record."""


@dataclass(frozen=True)
class IdentityRecord:
    container_format: int
    kind: int
    packer_version: str
    record_version: int = RECORD_VERSION


def build(*, container_format: int, is_dll: bool, packer_version: str) -> bytes:
    """The 64 record bytes for one pack."""
    version = packer_version.encode("ascii")
    if not version or len(version) > _VERSION_LEN or b"\0" in version:
        raise IdentityRecordError(f"packer version {packer_version!r} does not fit the record")
    if not 0 < container_format <= 0xFFFF:
        raise IdentityRecordError(f"container format {container_format} out of range")
    head = _HEAD.pack(MAGIC, RECORD_VERSION, RECORD_SIZE, container_format,
                      KIND_DLL if is_dll else KIND_EXE, version.ljust(_VERSION_LEN, b"\0"))
    body = head + bytes(_CRC_OFFSET - len(head))
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def parse(blob: bytes) -> IdentityRecord:
    """Parse a record (the 64 bytes at FILE_OFFSET). Raises IdentityRecordError."""
    if len(blob) < RECORD_SIZE:
        raise IdentityRecordError("too short")
    blob = bytes(blob[:RECORD_SIZE])
    magic, rversion, rsize, fmt, kind, version = _HEAD.unpack_from(blob)
    if magic != MAGIC:
        raise IdentityRecordError("no LETHE-ID magic")
    if rversion != RECORD_VERSION or rsize != RECORD_SIZE:
        raise IdentityRecordError(f"unknown record version {rversion} / size {rsize}")
    if struct.unpack_from("<I", blob, _CRC_OFFSET)[0] != zlib.crc32(blob[:_CRC_OFFSET]) & 0xFFFFFFFF:
        raise IdentityRecordError("CRC mismatch")
    if kind not in (KIND_EXE, KIND_DLL):
        raise IdentityRecordError(f"unknown kind {kind}")
    if any(blob[_HEAD.size:_CRC_OFFSET]):
        raise IdentityRecordError("reserved bytes are not zero")
    text = version.rstrip(b"\0")
    if b"\0" in text or not text:
        raise IdentityRecordError("malformed packer version")
    return IdentityRecord(container_format=fmt, kind=kind,
                          packer_version=text.decode("ascii", "replace"),
                          record_version=rversion)
