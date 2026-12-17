#!/usr/bin/env python3
"""
kalypso.py -- Kalypso: ChaCha20 with per-build constants and an output-word
permutation, plus its reference implementation.

WHAT KALYPSO IS (read this before touching the crypto)
------------------------------------------------------
Kalypso is ChaCha (RFC 8439 block function: rotations 16/12/8/7, 20 rounds by
default) with two per-build changes derived from a build seed:

  * a per-build 16-byte sigma in place of "expand 32-byte k", and
  * a per-build fixed permutation of the 16 output words of every block.

Both changes exist to make each build's keystream layout differ, so that one
build's extracted routine or constants do not drop into another build. They are
obfuscation, not added security: the build seed and both parameters are
recoverable from the build that uses them, the word permutation is a public
reordering of keystream words, and a non-standard sigma moves the construction
outside the published analysis of ChaCha20. Nothing here is a new primitive and
nothing here claims a security property beyond ChaCha20's own.

WHERE THE SECURITY COMES FROM
  Lethe's confidentiality and integrity boundary is AES-256-GCM (the packed
  sections and container). Kalypso is an inner obfuscation/diffusion layer and
  must never be the only layer protecting a secret. Today it is used in two
  places:

  * the native memory guard's page cipher (stub/src/memguard.c, MEMGUARD_KALYPSO),
    which runs ChaCha12 with the standard sigma, no word permutation, a fixed
    zero nonce and a per-page key derived from the master key. It hides idle
    pages of an image the process has already decrypted; it is not a
    confidentiality boundary against code running in that process; and
  * tracing/lethe_tracing.py, which uses derive_params() only to fingerprint a
    build.

TWO MODES
  * RAW STREAM (`crypt`): a keystream XOR. Reusing a (key, nonce) pair on two
    different messages leaks their XOR (two-time pad).
  * AEAD (`aead_encrypt` / `aead_decrypt`): ChaCha20-Poly1305 per RFC 8439. With
    canonical parameters it is byte-identical to RFC 8439 and to the
    `cryptography` library's ChaCha20Poly1305 (checked in tests/test_kalypso.py).
    With per-build parameters it is a non-standard variant; the Poly1305 MAC
    itself is unmodified.

  Both modes need a unique nonce per message under a given key.

KNOWN-ANSWER CHECKS
  With canonical parameters (standard sigma, identity word permutation, 20
  rounds) the keystream equals RFC 8439 ChaCha20: tests/test_kalypso.py checks
  the RFC 8439 vectors and the `cryptography` library, and the C port
  (kalypso.c, KALYPSO_KAT_MAIN) checks the RFC 8439 s2.3.2 block vector. These
  establish that the implementation is ChaCha20; they say nothing about the
  strength of the per-build variant.

The C port (kalypso.c) uses only 32-bit adds, rotates and xors: no tables, no
CRT.
"""
from __future__ import annotations

import hmac
import struct

MASK32 = 0xFFFFFFFF
STD_SIGMA = b"expand 32-byte k"   # RFC 8439 constant


def rotl32(v: int, c: int) -> int:
    v &= MASK32
    return ((v << c) | (v >> (32 - c))) & MASK32


def _qr(x, a, b, c, d):
    """ChaCha quarter-round on state list x (RFC 8439 rotations 16/12/8/7)."""
    x[a] = (x[a] + x[b]) & MASK32; x[d] ^= x[a]; x[d] = rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & MASK32; x[b] ^= x[c]; x[b] = rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & MASK32; x[d] ^= x[a]; x[d] = rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & MASK32; x[b] ^= x[c]; x[b] = rotl32(x[b], 7)


def chacha_block(key: bytes, counter: int, nonce: bytes,
                 rounds: int = 20, sigma: bytes = STD_SIGMA) -> bytes:
    """One 64-byte ChaCha keystream block (RFC 8439 layout).

    key: 32 bytes, nonce: 12 bytes, counter: u32. `rounds` even (20 = ChaCha20).
    `sigma`: 16-byte domain constant (standard by default; per-build otherwise).
    """
    assert len(key) == 32 and len(nonce) == 12 and len(sigma) == 16
    c = list(struct.unpack("<4I", sigma))
    k = list(struct.unpack("<8I", key))
    n = list(struct.unpack("<3I", nonce))
    state = c + k + [counter & MASK32] + n
    x = list(state)
    for _ in range(rounds // 2):
        # column round
        _qr(x, 0, 4, 8, 12); _qr(x, 1, 5, 9, 13)
        _qr(x, 2, 6, 10, 14); _qr(x, 3, 7, 11, 15)
        # diagonal round
        _qr(x, 0, 5, 10, 15); _qr(x, 1, 6, 11, 12)
        _qr(x, 2, 7, 8, 13); _qr(x, 3, 4, 9, 14)
    out = [(x[i] + state[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


# --------------------------------------------------------------------------
# Poly1305 one-time MAC (RFC 8439 s2.5) -- STANDARD, implemented from spec
# --------------------------------------------------------------------------
# Poly1305 is the standard RFC 8439 MAC, not invented here. Combined with the
# ChaCha core it yields ChaCha20-Poly1305; with canonical Kalypso parameters
# that is byte-identical to RFC 8439 (checked in tests/test_kalypso.py). The
# per-build sigma + word-perm change the ChaCha keystream only -- the MAC is
# unmodified.
_POLY1305_P = (1 << 130) - 5
_POLY1305_R_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff


def poly1305_mac(msg: bytes, one_time_key: bytes) -> bytes:
    """RFC 8439 Poly1305. `one_time_key` is 32 bytes (r||s) and MUST be used
    once. Returns a 16-byte tag."""
    if len(one_time_key) != 32:
        raise ValueError("poly1305 key must be 32 bytes")
    r = int.from_bytes(one_time_key[:16], "little") & _POLY1305_R_CLAMP
    s = int.from_bytes(one_time_key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        # a 1 bit is set just above the block's bytes (full or partial block)
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % _POLY1305_P
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"\x00" * (16 - rem) if rem else b""


def _aead_mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    """RFC 8439 s2.8: AAD || pad16 || CT || pad16 || len64(AAD) || len64(CT)."""
    return (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
            + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ciphertext)))


# --------------------------------------------------------------------------
# Per-build parameterization
# --------------------------------------------------------------------------
def derive_params(build_seed: bytes):
    """Return (sigma, word_perm) for a build. sigma is a per-build 16-byte
    domain constant; word_perm is a permutation of range(16) applied to each
    keystream block's output words. Both are recoverable from a build that
    uses them: they vary the keystream layout per build, they add no secrecy.

    Canonical (build_seed == b"") reproduces standard ChaCha20 exactly.
    """
    if not build_seed:
        return STD_SIGMA, list(range(16))
    import hashlib
    # sigma: derive 16 bytes but keep it a *constant* (domain separator).
    sigma = hashlib.sha256(b"kalypso-sigma|" + build_seed).digest()[:16]
    # word_perm: a Fisher-Yates shuffle driven by a keyed stream (deterministic).
    perm = list(range(16))
    stream = hashlib.sha256(b"kalypso-perm|" + build_seed).digest()
    # extend the stream if needed
    j = 0
    buf = bytearray(stream)
    while len(buf) < 16:
        buf += hashlib.sha256(bytes(buf)).digest()
    for i in range(15, 0, -1):
        r = buf[j] % (i + 1); j += 1
        perm[i], perm[r] = perm[r], perm[i]
    return sigma, perm


class Kalypso:
    """ChaCha with per-build sigma and word permutation. AES-256-GCM remains
    the outer authenticated layer that provides the security; this is an inner
    obfuscation/diffusion layer (and, canonical at 12 rounds, the memguard page
    cipher).

    key: 32 bytes. nonce: 12 bytes. rounds: 20 (ChaCha20, default) .. 8;
    the memguard hot path uses 12.
    build_seed: b"" => canonical ChaCha20; otherwise per-build sigma + word perm.
    """

    def __init__(self, key: bytes, build_seed: bytes = b"", rounds: int = 20):
        if len(key) != 32:
            raise ValueError("key must be 32 bytes")
        if rounds % 2 or rounds < 8:
            raise ValueError("rounds must be even and >= 8 (use 20 for secrets)")
        self.key = key
        self.rounds = rounds
        self.sigma, self.perm = derive_params(build_seed)

    def keystream_block(self, counter: int, nonce: bytes) -> bytes:
        blk = chacha_block(self.key, counter, nonce, self.rounds, self.sigma)
        if self.perm == list(range(16)):
            return blk
        words = struct.unpack("<16I", blk)
        permuted = [words[self.perm[i]] for i in range(16)]
        return struct.pack("<16I", *permuted)

    def crypt(self, data: bytes, nonce: bytes, counter0: int = 0) -> bytes:
        """XOR `data` with the keystream (encryption == decryption)."""
        out = bytearray(len(data))
        counter = counter0
        off = 0
        n = len(data)
        while off < n:
            ks = self.keystream_block(counter, nonce)
            chunk = data[off:off + 64]
            for i in range(len(chunk)):
                out[off + i] = chunk[i] ^ ks[i]
            off += 64
            counter = (counter + 1) & MASK32
        return bytes(out)

    encrypt = crypt
    decrypt = crypt

    # -- AEAD: ChaCha20-Poly1305 (RFC 8439) -------------------------------
    def aead_encrypt(self, nonce: bytes, plaintext: bytes,
                     aad: bytes = b"") -> bytes:
        """Authenticated encryption. Returns ciphertext || 16-byte tag.

        The Poly1305 one-time key is the keystream block at counter 0; the
        message is encrypted from counter 1 (RFC 8439). Canonical parameters =>
        RFC 8439 ChaCha20-Poly1305 exactly. A UNIQUE nonce per message (under a
        given key) is still mandatory.
        """
        if len(nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        otk = self.keystream_block(0, nonce)[:32]
        ciphertext = self.crypt(plaintext, nonce, counter0=1)
        tag = poly1305_mac(_aead_mac_data(aad, ciphertext), otk)
        return ciphertext + tag

    def aead_decrypt(self, nonce: bytes, sealed: bytes,
                     aad: bytes = b"") -> "bytes | None":
        """Verify then decrypt. Returns the plaintext, or None on ANY
        authentication failure (wrong key/nonce/AAD, tampered ciphertext or
        tag). The tag check is constant-time; no plaintext is produced on
        failure."""
        if len(nonce) != 12 or len(sealed) < 16:
            return None
        ciphertext, tag = sealed[:-16], sealed[-16:]
        otk = self.keystream_block(0, nonce)[:32]
        expected = poly1305_mac(_aead_mac_data(aad, ciphertext), otk)
        if not hmac.compare_digest(expected, tag):
            return None
        return self.crypt(ciphertext, nonce, counter0=1)


if __name__ == "__main__":
    # tiny smoke demo
    key = bytes(range(32))
    nonce = bytes(12)
    c = Kalypso(key, build_seed=b"build-42", rounds=20)
    ct = c.encrypt(b"Lethe inner layer", nonce)
    print("stream roundtrip ok:", c.decrypt(ct, nonce) == b"Lethe inner layer")
    # AEAD demo
    sealed = c.aead_encrypt(nonce, b"Lethe authenticated", aad=b"hdr")
    print("aead roundtrip ok:  ", c.aead_decrypt(nonce, sealed, aad=b"hdr") == b"Lethe authenticated")
    print("aead rejects tamper:", c.aead_decrypt(nonce, sealed[:-1] + bytes([sealed[-1] ^ 1]), aad=b"hdr") is None)
