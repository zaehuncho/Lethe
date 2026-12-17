"""Audit-chain keys, one per key epoch (see ``audit_chain.py``).

Epoch 0 is derived from ``secrets/ip_salt.key``: every deployment starts
there. ``audit rotate-key`` starts epoch N >= 1 under a fresh random key,
``secrets/audit-chain-N.key`` (``audit-chain-N.key.wrapped`` when ``[kms]
secrets = "wrapped"``). Older epochs' keys stay: rows written under them are
still verified with them. Keys are loaded on first use, so a running server
picks up an epoch that ``audit rotate-key`` started after it was launched.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets

from . import kms

_NAME = re.compile(r"^audit-chain-(\d+)\.key(\.wrapped)?$")
KEY_SIZE = 32


def epoch0_key(ip_salt: bytes) -> bytes:
    return hmac.new(ip_salt, b"lethe-shard-audit-chain-key-v1", hashlib.sha256).digest()


def key_name(epoch: int) -> str:
    return f"audit-chain-{epoch}.key"


def purpose(epoch: int) -> str:
    return f"audit-chain-key-{epoch}"


def _on_disk(secrets_dir: str) -> dict[int, set[str]]:
    """epoch -> {"plain", "wrapped"} for the key files present."""
    found: dict[int, set[str]] = {}
    try:
        names = os.listdir(secrets_dir)
    except FileNotFoundError:
        return found
    for name in names:
        match = _NAME.match(name)
        if match and int(match.group(1)) >= 1:
            found.setdefault(int(match.group(1)), set()).add(
                "wrapped" if match.group(2) else "plain")
    return found


def plaintext_files(secrets_dir: str) -> list[str]:
    """Plaintext audit-chain key files (leftovers when [kms] wraps secrets)."""
    return [os.path.join(secrets_dir, key_name(epoch))
            for epoch, kinds in sorted(_on_disk(secrets_dir).items()) if "plain" in kinds]


class AuditKeys:
    """The audit-chain key of each epoch, read from ``secrets/`` on demand."""

    def __init__(self, secrets_dir: str, ip_salt: bytes, *, mode: str = "local",
                 backend=None, wrap_ref: str = "", allow_plaintext: bool = False) -> None:
        if mode == "wrapped" and backend is None:
            raise kms.KmsError("wrapped audit-chain keys need a KMS backend")
        self.secrets_dir = secrets_dir
        self.mode = mode
        self._backend = backend
        self._wrap_ref = wrap_ref
        self._allow_plaintext = allow_plaintext
        self._cache = {0: epoch0_key(ip_salt)}

    def epochs(self) -> list[int]:
        """Epoch 0 and every epoch with a key file in ``secrets/``."""
        return sorted({0, *_on_disk(self.secrets_dir)})

    def get(self, epoch: int) -> bytes | None:
        if epoch in self._cache:
            return self._cache[epoch]
        if epoch < 1:
            return None
        path = os.path.join(self.secrets_dir, key_name(epoch))
        if self.mode == "wrapped" and os.path.exists(path + ".wrapped"):
            key = kms.read_wrapped(path + ".wrapped", self._backend, purpose(epoch))
        elif os.path.exists(path) and (self.mode != "wrapped" or self._allow_plaintext):
            with open(path, "rb") as handle:
                key = handle.read()
        elif os.path.exists(path):
            raise ValueError(f"{path} is a plaintext key but [kms] wraps secrets: "
                             "run `keys rewrap` to wrap it")
        else:
            return None
        if len(key) != KEY_SIZE:
            raise ValueError(f"{path} must hold {KEY_SIZE} bytes")
        self._cache[epoch] = key
        return key

    def create(self, epoch: int) -> bytes:
        """The key of a new epoch: generated and written, or read back if a
        rotation that was cut short already wrote it."""
        existing = self.get(epoch)
        if existing is not None:
            return existing
        os.makedirs(self.secrets_dir, exist_ok=True)
        path = os.path.join(self.secrets_dir, key_name(epoch))
        key = secrets.token_bytes(KEY_SIZE)
        if self.mode == "wrapped":
            kms.write_wrapped(path + ".wrapped",
                              kms.wrap(self._backend, self._wrap_ref, purpose(epoch), key))
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
        self._cache.pop(epoch, None)
        if self.get(epoch) != key:
            raise kms.KmsError(f"the audit-chain key for epoch {epoch} did not read back")
        return key


def rewrap(secrets_dir: str, backend, target_ref: str, *, remove_plaintext: bool,
           force: bool = False) -> list[str]:
    """``keys rewrap`` for the audit-chain keys of epochs >= 1 (epoch 0 is ip_salt's)."""
    done = []
    for epoch, kinds in sorted(_on_disk(secrets_dir).items()):
        path = os.path.join(secrets_dir, key_name(epoch))
        wrapped_path = path + ".wrapped"
        if "wrapped" in kinds:
            with open(wrapped_path, "rb") as handle:
                blob = handle.read()
            if force or kms.wrapped_key_ref(blob) != target_ref:
                key = kms.unwrap(backend, blob, purpose(epoch))
                kms.write_wrapped(wrapped_path, kms.wrap(backend, target_ref, purpose(epoch), key))
                done.append(f"{key_name(epoch)}: rewrapped under {target_ref}")
        else:
            with open(path, "rb") as handle:
                key = handle.read()
            if len(key) != KEY_SIZE:
                raise ValueError(f"{path} must hold {KEY_SIZE} bytes")
            kms.write_wrapped(wrapped_path, kms.wrap(backend, target_ref, purpose(epoch), key))
            done.append(f"{key_name(epoch)}: plaintext -> wrapped")
        if remove_plaintext and os.path.exists(path):
            with open(path, "rb") as handle:
                if kms.read_wrapped(wrapped_path, backend, purpose(epoch)) != handle.read():
                    raise kms.KmsError(f"{wrapped_path} does not match {path}; not removed")
            os.remove(path)
            done.append(f"removed {path}")
    return done
