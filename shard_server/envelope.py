"""Shard envelope v2: the layered, Ed25519-signed device credential.

Byte layout (little-endian), per ``docs/SHARD_V3_COMPLETE_DESIGN.md`` §1:

    header     magic "LTHSHARD" | envelope_vsn u16 = 2 | layer_count u16 | total_size u32
    layers     type u16 | length u16 | body          (ascending type, each at most once)
    trailer    kms_key_id u32 | signature 64 bytes    (Ed25519 over every byte before it)

Layer bodies:

    0x0001 Device    license_id 16 | hwid_vector_hash 32 | hwid_components u8 |
                     device_pubkey 32 | issued_at i64 ms                 (89 bytes)
    0x0002 License   product_id 16 | tier u8 | max_devices u8 | license_vsn u32
                                                                         (22 bytes)
    0x0003 Time      not_before i64 ms | not_after i64 ms                (16 bytes)
    0x0004 Feature   capabilities u64                         (optional,  8 bytes)
    0x0005 Rotation  rotation_counter u64 | previous_hash 32             (40 bytes)

The design leaves the License layer's ``grant_set`` open ("tier + capability
bits"); this implementation fixes it to product, tier and device cap, and keeps
capability bits in the optional Feature layer. Parsing is strict: one canonical
encoding per envelope, so the SHA-256 of the bytes identifies an envelope.
"""
from __future__ import annotations

import hashlib
import struct
import uuid
from dataclasses import dataclass

MAGIC = b"LTHSHARD"
ENVELOPE_VERSION = 2
HEADER = struct.Struct("<8sHHI")
LAYER_HEADER = struct.Struct("<HH")
TRAILER = struct.Struct("<I64s")
MAX_ENVELOPE = 1024

LAYER_DEVICE = 0x0001
LAYER_LICENSE = 0x0002
LAYER_TIME = 0x0003
LAYER_FEATURE = 0x0004
LAYER_ROTATION = 0x0005

_DEVICE = struct.Struct("<16s32sB32sq")
_LICENSE = struct.Struct("<16sBBI")
_TIME = struct.Struct("<qq")
_FEATURE = struct.Struct("<Q")
_ROTATION = struct.Struct("<Q32s")

_LAYER_SIZES = {
    LAYER_DEVICE: _DEVICE.size,
    LAYER_LICENSE: _LICENSE.size,
    LAYER_TIME: _TIME.size,
    LAYER_FEATURE: _FEATURE.size,
    LAYER_ROTATION: _ROTATION.size,
}
_REQUIRED = (LAYER_DEVICE, LAYER_LICENSE, LAYER_TIME, LAYER_ROTATION)


class EnvelopeError(ValueError):
    """The bytes are not one canonical, well-formed v2 envelope."""


@dataclass(frozen=True)
class EnvelopeBody:
    license_id: uuid.UUID
    hwid_vector_hash: bytes
    hwid_components: int
    device_pubkey: bytes
    issued_at_ms: int
    product_id: uuid.UUID
    tier: int
    max_devices: int
    license_version: int
    not_before_ms: int
    not_after_ms: int
    capabilities: int | None
    rotation_counter: int
    previous_hash: bytes

    def unsigned_bytes(self) -> bytes:
        layers = [
            (LAYER_DEVICE, _DEVICE.pack(
                self.license_id.bytes, self.hwid_vector_hash, self.hwid_components,
                self.device_pubkey, self.issued_at_ms)),
            (LAYER_LICENSE, _LICENSE.pack(
                self.product_id.bytes, self.tier, self.max_devices, self.license_version)),
            (LAYER_TIME, _TIME.pack(self.not_before_ms, self.not_after_ms)),
        ]
        if self.capabilities is not None:
            layers.append((LAYER_FEATURE, _FEATURE.pack(self.capabilities)))
        layers.append((LAYER_ROTATION, _ROTATION.pack(
            self.rotation_counter, self.previous_hash)))
        body = b"".join(LAYER_HEADER.pack(kind, len(data)) + data for kind, data in layers)
        total = HEADER.size + len(body) + TRAILER.size
        return HEADER.pack(MAGIC, ENVELOPE_VERSION, len(layers), total) + body


@dataclass(frozen=True)
class Envelope:
    body: EnvelopeBody
    kms_key_id: int
    signature: bytes
    raw: bytes

    @property
    def signed_bytes(self) -> bytes:
        return self.raw[:-TRAILER.size]

    @property
    def sha256(self) -> bytes:
        return hashlib.sha256(self.raw).digest()


def assemble(body: EnvelopeBody, kms_key_id: int, signature: bytes) -> bytes:
    if len(signature) != 64:
        raise EnvelopeError("signature must be 64 bytes")
    return body.unsigned_bytes() + TRAILER.pack(kms_key_id, signature)


def parse(data: bytes) -> Envelope:
    """Parse one envelope strictly. Does not check the signature."""
    if not isinstance(data, (bytes, bytearray)):
        raise EnvelopeError("envelope must be bytes")
    data = bytes(data)
    if not HEADER.size + TRAILER.size <= len(data) <= MAX_ENVELOPE:
        raise EnvelopeError("envelope size is out of range")
    magic, version, layer_count, total = HEADER.unpack_from(data, 0)
    if magic != MAGIC:
        raise EnvelopeError("envelope magic is wrong")
    if version != ENVELOPE_VERSION:
        raise EnvelopeError("unsupported envelope version")
    if total != len(data):
        raise EnvelopeError("envelope total_size does not match its length")

    offset = HEADER.size
    end = len(data) - TRAILER.size
    layers: dict[int, bytes] = {}
    last_kind = 0
    for _ in range(layer_count):
        if offset + LAYER_HEADER.size > end:
            raise EnvelopeError("envelope layer table is truncated")
        kind, length = LAYER_HEADER.unpack_from(data, offset)
        offset += LAYER_HEADER.size
        if kind <= last_kind:
            raise EnvelopeError("envelope layers are duplicated or out of order")
        if _LAYER_SIZES.get(kind) != length:
            raise EnvelopeError("envelope layer type or length is not recognized")
        if offset + length > end:
            raise EnvelopeError("envelope layer is truncated")
        layers[kind] = data[offset:offset + length]
        offset += length
        last_kind = kind
    if offset != end:
        raise EnvelopeError("envelope has bytes between its layers and signature")
    missing = [kind for kind in _REQUIRED if kind not in layers]
    if missing:
        raise EnvelopeError("envelope is missing a required layer")

    license_id, hwid_hash, components, device_pubkey, issued_at = _DEVICE.unpack(
        layers[LAYER_DEVICE])
    product_id, tier, max_devices, license_version = _LICENSE.unpack(layers[LAYER_LICENSE])
    not_before, not_after = _TIME.unpack(layers[LAYER_TIME])
    capabilities = (_FEATURE.unpack(layers[LAYER_FEATURE])[0]
                    if LAYER_FEATURE in layers else None)
    counter, previous_hash = _ROTATION.unpack(layers[LAYER_ROTATION])
    if components & ~0x1F:
        raise EnvelopeError("envelope hwid_components has undefined bits")
    if not_after <= not_before:
        raise EnvelopeError("envelope time window is empty")
    kms_key_id, signature = TRAILER.unpack_from(data, end)
    body = EnvelopeBody(
        license_id=uuid.UUID(bytes=license_id), hwid_vector_hash=hwid_hash,
        hwid_components=components, device_pubkey=device_pubkey,
        issued_at_ms=issued_at, product_id=uuid.UUID(bytes=product_id), tier=tier,
        max_devices=max_devices, license_version=license_version,
        not_before_ms=not_before, not_after_ms=not_after, capabilities=capabilities,
        rotation_counter=counter, previous_hash=previous_hash)
    envelope = Envelope(body=body, kms_key_id=kms_key_id, signature=signature, raw=data)
    if body.unsigned_bytes() != envelope.signed_bytes:
        raise EnvelopeError("envelope is not canonically encoded")
    return envelope
