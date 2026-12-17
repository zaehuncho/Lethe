"""Signed, human-typeable activation codes.

An activation code stands in for the bare license UUID at ``issue`` when a
license (or the whole deployment) requires one. It is minted by the operator
(``activation-code mint``), carries the license ID, a code serial and an
optional expiry, and is signed with the deployment's Ed25519 *activation key*
(``keys/activation-signing.key``), a key used for nothing else.

Text form::

    LTH1-XXXXX-XXXXX-...-XXXXX-CCCC

* body: Crockford base32 of ``payload (25 B) || Ed25519 signature (64 B)``,
  where payload = ``version 0x01 | license UUID (16) | code serial (u32 BE) |
  expiry unix seconds (u32 BE, 0 = none)``;
* check: 4 more base32 characters, the top 20 bits of a SHA-256 over the body,
  so a mistyped character is caught before the signature is even checked.

Crockford base32 avoids I, L, O and U; decoding is case-insensitive, accepts
``O`` for ``0`` and ``I``/``L`` for ``1``, and ignores dashes and spaces.
The Ed25519 signature is what makes the code long (about 150 characters); it
is what lets the server, or a separate minting host holding only the private
key, issue codes nobody can forge or alter.
"""
from __future__ import annotations

import hashlib
import os
import struct
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PREFIX = "LTH1"
VERSION = 1
PAYLOAD_SIZE = 25
DATA_SIZE = PAYLOAD_SIZE + 64
BODY_CHARS = (DATA_SIZE * 8 + 4) // 5          # 143
CHECK_CHARS = 4
GROUP = 5
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # Crockford
_DECODE = {ch: i for i, ch in enumerate(ALPHABET)}
_DECODE.update({"O": 0, "I": 1, "L": 1})
_SIGN_DOMAIN = b"lethe-shard-activation-v1\n"
_CHECK_DOMAIN = b"lethe-shard-activation-check\n"


class ActivationError(ValueError):
    """The code is malformed, mistyped or not signed by this deployment."""


@dataclass(frozen=True)
class ActivationCode:
    license_id: str
    code_id: int
    expires_s: int | None


def _compact(text: str) -> str | None:
    """Uppercase, without separators, prefix checked (``LTH1``, or ``LTHI``/``LTHL``)."""
    compact = text.strip().upper().replace("-", "").replace(" ", "")
    if compact[:3] != PREFIX[:3] or compact[3:4] not in ("1", "I", "L"):
        return None
    return compact[len(PREFIX):]


def looks_like_code(text: str) -> bool:
    return isinstance(text, str) and _compact(text) is not None


def _b32(data: bytes) -> str:
    bits = int.from_bytes(data, "big") << (BODY_CHARS * 5 - len(data) * 8)
    return "".join(ALPHABET[(bits >> (5 * (BODY_CHARS - 1 - i))) & 31] for i in range(BODY_CHARS))


def _check(body: str) -> str:
    value = int.from_bytes(hashlib.sha256(_CHECK_DOMAIN + body.encode("ascii")).digest()[:3],
                           "big") >> 4
    return "".join(ALPHABET[(value >> (5 * (CHECK_CHARS - 1 - i))) & 31]
                   for i in range(CHECK_CHARS))


def _group(text: str) -> str:
    return "-".join(text[i:i + GROUP] for i in range(0, len(text), GROUP))


def parse(text: str) -> tuple[ActivationCode, bytes, bytes]:
    """Decode a code and check its checksum. Returns (code, signed message, signature)."""
    if not isinstance(text, str) or len(text) > 400:
        raise ActivationError("activation code is malformed")
    compact = _compact(text)
    if compact is None:
        raise ActivationError("activation code is malformed")
    if len(compact) != BODY_CHARS + CHECK_CHARS or any(ch not in _DECODE for ch in compact):
        raise ActivationError("activation code is malformed")
    body = "".join(ALPHABET[_DECODE[ch]] for ch in compact[:BODY_CHARS])
    check = "".join(ALPHABET[_DECODE[ch]] for ch in compact[BODY_CHARS:])
    if check != _check(body):
        raise ActivationError("activation code has a typo (checksum mismatch)")
    bits = 0
    for ch in body:
        bits = (bits << 5) | _DECODE[ch]
    pad = BODY_CHARS * 5 - DATA_SIZE * 8
    if bits & ((1 << pad) - 1):
        raise ActivationError("activation code is malformed")
    data = (bits >> pad).to_bytes(DATA_SIZE, "big")
    payload, signature = data[:PAYLOAD_SIZE], data[PAYLOAD_SIZE:]
    if payload[0] != VERSION:
        raise ActivationError("activation code version is not supported")
    license_id = str(uuid.UUID(bytes=payload[1:17]))
    code_id, expires = struct.unpack(">II", payload[17:25])
    return (ActivationCode(license_id, code_id, expires or None),
            _SIGN_DOMAIN + payload, signature)


class ActivationKey:
    KEY_NAME = "activation-signing.key"
    def __init__(self, private: Ed25519PrivateKey | None, public: Ed25519PublicKey) -> None:
        self._private = private
        self.public_key = public

    PURPOSE = "activation-signing-key"

    @classmethod
    def open_or_create(cls, keys_dir: str, *, mode: str = "local", backend=None,
                       wrap_ref: str = "", allow_plaintext: bool = False,
                       create: bool = False) -> "ActivationKey":
        """``mode`` is ``local`` (a PEM file) or ``wrapped`` (encrypted under the
        deployment's KMS/HSM wrapping key, like the other wrapped roles). Only
        ``create`` (``init``, ``keys create activation``) makes a missing key."""
        from .keys import _role_key
        path = os.path.join(keys_dir, cls.KEY_NAME)

        def check(key) -> None:
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{path} is not an Ed25519 private key")

        key, _created = _role_key(
            keys_dir, cls.KEY_NAME, mode=mode, backend=backend, wrap_ref=wrap_ref,
            key_ref="", purpose=cls.PURPOSE, generate=Ed25519PrivateKey.generate,
            check=check, allow_plaintext=allow_plaintext, create=create)
        return cls(key, key.public_key())

    def mint(self, license_id: str, code_id: int, expires_s: int | None = None) -> str:
        if self._private is None:
            raise ValueError("this activation key has no private half")
        if not 0 <= code_id < 2 ** 32 or not 0 <= (expires_s or 0) < 2 ** 32:
            raise ValueError("code serial and expiry must fit in 32 bits")
        payload = (bytes([VERSION]) + uuid.UUID(license_id).bytes
                   + struct.pack(">II", code_id, expires_s or 0))
        signature = self._private.sign(_SIGN_DOMAIN + payload)
        body = _b32(payload + signature)
        return PREFIX + "-" + _group(body + _check(body))

    def verify(self, text: str) -> ActivationCode:
        code, message, signature = parse(text)
        try:
            self.public_key.verify(signature, message)
        except InvalidSignature:
            raise ActivationError("activation code was not issued by this server") from None
        return code
