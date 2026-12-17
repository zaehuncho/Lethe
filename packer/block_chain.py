"""Ciphertext-only block chain for the Daedalus VM redesign.

The construction is the rolling-v2 chain lifted out of the byte-at-a-time
rolling codec and applied to whole AEAD block ciphertexts.  It deliberately
references no plaintext and no execution path: every value can be precomputed
from the envelope's stored ciphertext blocks in static code order.  That is
what preserves correctness at control-flow joins while still giving the
runtime an avalanche check after a ciphertext edit.

For ciphertext block ``ct_block`` and previous chain value ``prev``::

    acc = prev
    for byte in ct_block:
        acc = rotl64(acc ^ byte, 7) + 0x9E3779B97F4A7C15  (mod 2^64)
    digest = u64le(SHA256(seed16 ‖ 'C' ‖ u64le(prev) ‖ u64le(acc))[0:8])

``block_chain`` returns entry values aligned with the input blocks:
``chain[0]`` is zero and ``chain[i]`` folds blocks ``0..i-1``.  The final
folded value after the last block is not appended, matching rolling-v2's
per-leader lookup array.  The functions in this module are pure integer/byte
transformations; authentication remains the block envelope's AEAD layer.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable
from typing import Final


MASK64: Final = (1 << 64) - 1
GOLDEN: Final = 0x9E3779B97F4A7C15
CHAIN_SEED_SIZE: Final = 16


def _rotl64(value: int, rotation: int) -> int:
    value &= MASK64
    rotation &= 63
    return ((value << rotation) | (value >> (64 - rotation))) & MASK64


def _checked_seed(seed16: bytes | bytearray | memoryview) -> bytes:
    if not isinstance(seed16, (bytes, bytearray, memoryview)):
        raise ValueError("chain seed must be a byte string")
    seed = bytes(seed16)
    if len(seed) != CHAIN_SEED_SIZE:
        raise ValueError(f"chain seed must be exactly {CHAIN_SEED_SIZE} bytes")
    return seed


def block_chain_digest(
    seed16: bytes | bytearray | memoryview,
    prev_chain: int,
    ct_block: bytes | bytearray | memoryview,
) -> int:
    """Fold one ciphertext block into the running chain.

    The SHA-256 input binds both the previous chain value and the byte-folded
    ciphertext accumulator under the one-byte ``'C'`` domain.  ``prev_chain``
    is reduced modulo 2^64, mirroring the freestanding rolling implementation;
    a non-integer chain value is rejected rather than coerced.
    """
    seed = _checked_seed(seed16)
    if not isinstance(prev_chain, int) or isinstance(prev_chain, bool):
        raise ValueError("previous chain value must be an integer")
    if not isinstance(ct_block, (bytes, bytearray, memoryview)):
        raise ValueError("ciphertext block must be a byte string")
    acc = prev_chain & MASK64
    for byte in bytes(ct_block):
        acc = _rotl64(acc ^ byte, 7)
        acc = (acc + GOLDEN) & MASK64
    digest = hashlib.sha256(
        seed
        + b"C"
        + struct.pack("<Q", prev_chain & MASK64)
        + struct.pack("<Q", acc)
    ).digest()
    return int.from_bytes(digest[:8], "little")


def block_chain(
    program_ct_blocks: Iterable[bytes | bytearray | memoryview],
    seed16: bytes | bytearray | memoryview,
) -> list[int]:
    """Return the static entry chain for every ciphertext block.

    ``program_ct_blocks`` must already be in canonical code order.  The result
    has the same length as the input: entry value zero for block zero, then
    the fold of all preceding ciphertext blocks for each later block.  Because
    only ciphertext is consumed, the array is path-independent and can be
    computed before any block is decrypted.
    """
    seed = _checked_seed(seed16)
    try:
        blocks = tuple(program_ct_blocks)
    except TypeError as exc:
        raise ValueError("program ciphertext blocks must be iterable") from exc
    for block in blocks:
        if not isinstance(block, (bytes, bytearray, memoryview)):
            raise ValueError("program ciphertext blocks must be byte strings")
    chain: list[int] = []
    acc = 0
    for block in blocks:
        chain.append(acc)
        acc = block_chain_digest(seed, acc, bytes(block))
    return chain


__all__ = [
    "CHAIN_SEED_SIZE",
    "GOLDEN",
    "MASK64",
    "block_chain",
    "block_chain_digest",
]
