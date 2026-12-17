"""HWID vector: canonical form, hash, and server-side scoring.

Implements ``docs/SHARD_V3_COMPLETE_DESIGN.md`` §2. The client sends five
already-hashed components; the server never sees raw serials or MACs.

Scoring decisions this module makes explicit:

* A component contributes only if it was readable (non-zero) when the device
  was bound; that is the ``hwid_components`` bitmap in the envelope. A device
  that could not read its MAC at issue can still reach 90.
* Grace windows are server-tracked: each component keeps the server time it
  last matched exactly, and a mismatch earns half weight only while
  ``now - last_match < grace``. CPU and OS identity have no grace.
* Half weights are summed in half-points and the score is rounded down, so a
  boundary is never crossed by rounding up.
* ``cpu_id`` is, in both brokers, a hash of the processor's model string
  (``Win32_Processor`` Name|Manufacturer|Description), the same on every
  machine with that model. It therefore weighs less than
  ``os_sid``, the per-machine component without a grace window, so a machine
  that shares only the CPU model stays below the rechallenge band even while
  the bound machine keeps every grace window warm (20 + (30 + 15 + 10) / 2 =
  47). 20 is also the lowest weight that keeps the two common single-window
  repairs, a board replacement with its onboard NIC (30 + 10) and a new system
  drive with a fresh OS (25 + 15), within the default ``hwid_drift`` budget of
  40.
* The scoring weights are server policy. The five weight bytes in the
  canonical form (``CANONICAL_WEIGHTS``) are part of the v3 wire format: the
  brokers hash the same bytes and the device signs that hash in every grant,
  so they keep the original design values and do not follow the scoring
  weights.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

from .errors import ApiError

HOUR_MS = 3_600_000

# name, byte length, scoring weight (sum 100), grace window (ms)
COMPONENTS: tuple[tuple[str, int, int, int], ...] = (
    ("cpu_id", 32, 20, 0),
    ("mb_uuid", 16, 30, 72 * HOUR_MS),
    ("os_sid", 32, 25, 0),
    ("drive_serial", 32, 15, 7 * 24 * HOUR_MS),
    ("mac_primary", 32, 10, 24 * HOUR_MS),
)
# Wire constant, not policy: see the module docstring. broker/src/codec.c
# (hwid_hash) and tools/shard_broker.py hash these same bytes.
CANONICAL_WEIGHTS = bytes((30, 25, 20, 15, 10))
VECTOR_BYTES = sum(size for _, size, _, _ in COMPONENTS)   # 144

PASS_SCORE = 70
RECHALLENGE_SCORE = 50


def _b64(value: object, size: int, name: str) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((size + 2) // 3) + 4:
        raise ApiError(400, "hwid_vector_invalid", f"{name} must be base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError(400, "hwid_vector_invalid", f"{name} must be base64") from None
    if len(raw) != size:
        raise ApiError(400, "hwid_vector_invalid", f"{name} must be {size} bytes")
    return raw


@dataclass(frozen=True)
class HwidVector:
    components: tuple[bytes, ...]      # in COMPONENTS order

    @classmethod
    def from_json(cls, value: object) -> "HwidVector":
        names = {name for name, *_ in COMPONENTS}
        if not isinstance(value, dict) or set(value) != names:
            raise ApiError(400, "hwid_vector_invalid",
                           "hwid_vector must have exactly the five components")
        return cls(tuple(_b64(value[name], size, name) for name, size, _, _ in COMPONENTS))

    @classmethod
    def from_packed(cls, data: bytes) -> "HwidVector":
        if len(data) != VECTOR_BYTES:
            raise ValueError("packed HWID vector has the wrong size")
        parts, offset = [], 0
        for _, size, _, _ in COMPONENTS:
            parts.append(data[offset:offset + size])
            offset += size
        return cls(tuple(parts))

    def to_json(self) -> dict:
        return {name: base64.b64encode(part).decode("ascii")
                for (name, *_), part in zip(COMPONENTS, self.components)}

    def packed(self) -> bytes:
        return b"".join(self.components)

    def canonical(self) -> bytes:
        return self.packed() + CANONICAL_WEIGHTS

    def hash(self) -> bytes:
        return hashlib.sha256(self.canonical()).digest()

    def readable_bitmap(self) -> int:
        bitmap = 0
        for index, part in enumerate(self.components):
            if any(part):
                bitmap |= 1 << index
        return bitmap


@dataclass(frozen=True)
class Score:
    score: int
    last_match_ms: tuple[int, ...]    # updated per-component exact-match times
    drifted: tuple[str, ...]          # components that did not match exactly

    @property
    def band(self) -> str:
        if self.score >= PASS_SCORE:
            return "pass"
        if self.score >= RECHALLENGE_SCORE:
            return "rechallenge"
        return "fail"


def score(bound: HwidVector, bitmap: int, last_match_ms: tuple[int, ...],
          current: HwidVector, now_ms: int) -> Score:
    half_points = 0
    updated = list(last_match_ms)
    drifted = []
    for index, ((name, _, weight, grace), bound_part, current_part) in enumerate(
            zip(COMPONENTS, bound.components, current.components)):
        if not bitmap & (1 << index):
            continue
        if bound_part == current_part:
            half_points += 2 * weight
            updated[index] = now_ms
            continue
        drifted.append(name)
        if grace and now_ms - last_match_ms[index] < grace:
            half_points += weight
    return Score(half_points // 2, tuple(updated), tuple(drifted))
