"""Signing keyring, at-rest shard encryption, and grant sealing.

Signing
    ``Signer`` is the seam for a cloud KMS/HSM (design §7). ``LocalKeyring``
    is the Ed25519 envelope keyring: each key is a plaintext PEM file
    (``file``), a PKCS#8 key stored only wrapped by a KMS/HSM key
    (``wrapped``), a key that never leaves the KMS/HSM (``kms``), or, once
    superseded, just its public half (``public``). Every verifier accepts any
    key still in the keyring (key history); retiring a key invalidates the
    envelopes it signed. ``ReleaseSigner`` and ``DeviceCA`` take the same
    modes. See ``kms.py`` for the backends and what each mode protects.

At rest
    Published shards are stored AES-256-GCM encrypted under a 32-byte data key,
    with the build ID as associated data, so a database copy alone does not
    release any build. With ``[kms] secrets = "wrapped"`` the data key itself
    is stored only wrapped by the KMS/HSM (envelope encryption). The database
    records which data key its shards are sealed under (``data_key_id``), so
    ``keys rotate-data-key`` can re-seal them all and a server holding any
    other key refuses to start or to store.

Missing keys
    Role keys are made only by ``init`` and the explicit ``keys`` commands
    (``create=True``). Anywhere else a missing key is a ``MissingKeyError``:
    a new key would silently stop every build, device or code that trusts the
    old one.

Grant sealing
    A released shard is sealed with HPKE (RFC 9180 base mode, X25519 /
    HKDF-SHA256 / ChaCha20-Poly1305) to an ephemeral X25519 key the device
    generated for that one request, with the request transcript hash as HPKE
    ``info``. TLS terminators and request logs never see the plaintext shard.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Callable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import fsperm, kms

DAY_MS = 86_400_000
KEY_ROTATION_DAYS = 365

_GRANT_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256,
                          hpke.AEAD.CHACHA20_POLY1305)
_AT_REST_AAD = b"lethe-shard-at-rest-v1\n"
_AT_REST_VERSION = 1
_DATA_KEY_ID_DOMAIN = b"lethe-shard-data-key-id-v1"


class MissingKeyError(RuntimeError):
    """A role key the deployment depends on is not on disk (see "Missing keys")."""


class Signer(Protocol):
    def sign(self, message: bytes) -> tuple[int, bytes]:
        """Return (key_id, 64-byte Ed25519 signature) from the active key."""

    def verify(self, key_id: int, signature: bytes, message: bytes) -> bool:
        """True if ``key_id`` is in the verification history and the signature holds."""

    def status(self) -> dict:
        """``{"kms_status", "active_signing_key_id", "key_rotation_due_in_days"}``."""


@dataclass
class _KeyEntry:
    key_id: int
    created_ms: int
    retired: bool
    kind: str = "file"          # file | wrapped | kms | public
    ref: str = ""               # KMS key reference (kind "kms")
    public: str = ""            # raw public key, hex (kinds "kms" and "public")


KEY_KINDS = ("file", "wrapped", "kms", "public")


class LocalKeyring:
    """The Ed25519 envelope keyring under ``<dir>``, indexed by keyring.json.

    ``mode`` (``[kms] envelope``) decides what ``rotate`` creates: a PEM file
    (``local``), a wrapped PKCS#8 key (``wrapped``, needs ``backend`` and
    ``wrap_ref``), or an entry for a key that lives in the KMS/HSM (``kms``,
    ``rotate(kms_ref=...)``). Older entries of any kind keep verifying.
    """

    INDEX = "keyring.json"

    def __init__(self, directory: str, *, clock_ms=lambda: int(time.time() * 1000),
                 backend: "kms.KmsBackend | None" = None, mode: str = "local",
                 wrap_ref: str = "") -> None:
        if mode not in kms.KEY_MODES:
            raise ValueError(f"unknown envelope key mode {mode}")
        self.directory = directory
        self._clock_ms = clock_ms
        self.backend = backend
        self.mode = mode
        self.wrap_ref = wrap_ref
        self._entries: list[_KeyEntry] = []
        self._private: dict[int, Ed25519PrivateKey] = {}
        self._remote: dict[int, kms.KmsEd25519Signer] = {}
        self._public: dict[int, Ed25519PublicKey] = {}
        self._last_kms_error: str | None = None
        self.reload()

    # -- lifecycle -------------------------------------------------------------
    @classmethod
    def create(cls, directory: str, *, clock_ms=lambda: int(time.time() * 1000),
               backend=None, mode: str = "local", wrap_ref: str = "",
               kms_ref: str = "") -> "LocalKeyring":
        fsperm.make_private_dir(directory)
        if os.path.exists(os.path.join(directory, cls.INDEX)):
            raise FileExistsError("a keyring already exists in this directory")
        if mode == "kms" and not kms_ref:
            raise ValueError('[kms] envelope = "kms" needs envelope_key')
        _write_json(os.path.join(directory, cls.INDEX), {"keys": []})
        keyring = cls(directory, clock_ms=clock_ms, backend=backend, mode=mode,
                      wrap_ref=wrap_ref)
        keyring.rotate(kms_ref=kms_ref or None)
        return keyring

    def reload(self) -> None:
        with open(os.path.join(self.directory, self.INDEX), encoding="utf-8") as handle:
            index = json.load(handle)
        self._entries = [_KeyEntry(int(e["id"]), int(e["created_ms"]), bool(e.get("retired")),
                                   str(e.get("kind", "file")), str(e.get("ref", "")),
                                   str(e.get("public", "")))
                         for e in index["keys"]]
        self._private, self._remote, self._public = {}, {}, {}
        for entry in self._entries:
            if entry.retired:
                continue
            if entry.kind not in KEY_KINDS:
                raise ValueError(f"signing key {entry.key_id} has unknown kind {entry.kind}")
            if entry.kind in ("kms", "public"):
                public = load_ed25519_public(bytes.fromhex(entry.public))
                if entry.kind == "kms":
                    self._remote[entry.key_id] = kms.KmsEd25519Signer(
                        self._need_backend(entry), entry.ref, public)
                self._public[entry.key_id] = public
                continue
            if entry.kind == "wrapped":
                der = kms.read_wrapped(self._wrapped_path(entry.key_id),
                                       self._need_backend(entry), _envelope_purpose(entry.key_id))
                key = serialization.load_der_private_key(der, password=None)
            else:
                with open(self._key_path(entry.key_id), "rb") as handle:
                    key = serialization.load_pem_private_key(handle.read(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"signing key {entry.key_id} is not Ed25519")
            self._private[entry.key_id] = key
            self._public[entry.key_id] = key.public_key()
        if self.active_entry_kind() == "public":
            raise ValueError("the active signing key has no private half; run keys rotate")

    def rotate(self, *, kms_ref: str | None = None) -> int:
        """Make a new active key; older keys stay valid for verification.

        With ``kms_ref`` the new key is that KMS/HSM key (it must be Ed25519:
        a probe signature is made and checked before it is accepted).
        """
        key_id = max((e.key_id for e in self._entries), default=0) + 1
        if kms_ref:
            backend = self._need_backend(None)
            public = backend.public_key(kms_ref)
            if not isinstance(public, Ed25519PublicKey):
                raise kms.KmsUnsupported(
                    f"{kms_ref} is not an Ed25519 key. Envelopes are Ed25519 by protocol; if "
                    f'this provider cannot hold Ed25519 keys, use [kms] envelope = "wrapped"')
            kms.KmsEd25519Signer(backend, kms_ref, public).sign(b"lethe-keyring-probe\n")
            entry = _KeyEntry(key_id, self._clock_ms(), False, "kms", kms_ref,
                              public.public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw).hex())
        elif self.mode == "kms":
            raise ValueError('[kms] envelope = "kms": create a new Ed25519 key in the KMS/HSM '
                             "and pass it (keys rotate --kms-key REF)")
        elif self.mode == "wrapped":
            key = Ed25519PrivateKey.generate()
            kms.write_wrapped(self._wrapped_path(key_id), kms.wrap(
                self._need_backend(None), self.wrap_ref, _envelope_purpose(key_id),
                _pkcs8_der(key)))
            entry = _KeyEntry(key_id, self._clock_ms(), False, "wrapped")
        else:
            key = Ed25519PrivateKey.generate()
            _write_private(self._key_path(key_id), key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            entry = _KeyEntry(key_id, self._clock_ms(), False, "file")
        self._entries.append(entry)
        self._save()
        self.reload()
        return key_id

    def retire(self, key_id: int) -> None:
        """Drop a key from the history: every envelope it signed stops verifying."""
        entry = next((e for e in self._entries if e.key_id == key_id), None)
        if entry is None or entry.retired:
            raise KeyError(f"no live signing key {key_id}")
        if key_id == self.active_key_id:
            raise ValueError("rotate to a new key before retiring the active one")
        entry.retired = True
        self._save()
        for path in (self._key_path(key_id), self._wrapped_path(key_id)):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
        self.reload()

    # -- Signer ----------------------------------------------------------------
    @property
    def active_key_id(self) -> int:
        live = [e.key_id for e in self._entries if not e.retired]
        if not live:
            raise RuntimeError("the keyring has no live signing key")
        return max(live)

    def active_entry_kind(self) -> str | None:
        try:
            active = self.active_key_id
        except RuntimeError:
            return None
        return next(e.kind for e in self._entries if e.key_id == active)

    def sign(self, message: bytes) -> tuple[int, bytes]:
        key_id = self.active_key_id
        remote = self._remote.get(key_id)
        if remote is None:
            return key_id, self._private[key_id].sign(message)
        try:
            signature = remote.sign(message)
        except kms.KmsError as exc:
            self._last_kms_error = str(exc)
            raise
        self._last_kms_error = None
        return key_id, signature

    def verify(self, key_id: int, signature: bytes, message: bytes) -> bool:
        key = self._public.get(key_id)
        if key is None:
            return False
        try:
            key.verify(signature, message)
        except InvalidSignature:
            return False
        return True

    def public_keys(self) -> dict[int, Ed25519PublicKey]:
        return dict(sorted(self._public.items()))

    def describe(self) -> list[dict]:
        """One row per key: id, kind, KMS ref, created, retired, active."""
        active = self.active_key_id if any(not e.retired for e in self._entries) else None
        return [{"id": e.key_id, "kind": e.kind, "ref": e.ref or None,
                 "created_ms": e.created_ms, "retired": e.retired,
                 "active": e.key_id == active} for e in self._entries]

    def status(self) -> dict:
        try:
            active = self.active_key_id
        except RuntimeError:
            return {"kms_status": "unreachable"}
        created = next(e.created_ms for e in self._entries if e.key_id == active)
        age_days = (self._clock_ms() - created) // DAY_MS
        # A failing KMS stops new envelopes, but grants (local verification) go on.
        return {"kms_status": "degraded" if self._last_kms_error else "healthy",
                "active_signing_key_id": active,
                "key_rotation_due_in_days": int(KEY_ROTATION_DAYS - age_days)}

    # -- KMS migration -----------------------------------------------------------
    def plaintext_entries(self) -> list[int]:
        """Live keys whose private half is a plaintext file."""
        return [e.key_id for e in self._entries if not e.retired and e.kind == "file"]

    def leftover_files(self) -> list[str]:
        """Plaintext key files on disk for keys that are no longer ``file`` entries."""
        found = []
        for entry in self._entries:
            if entry.kind != "file" or entry.retired:
                path = self._key_path(entry.key_id)
                if os.path.exists(path):
                    found.append(path)
        return found

    def rewrap(self, target_ref: str | None, *, remove_plaintext: bool,
               force: bool = False) -> list[str]:
        """Move key material out of plaintext files, and (re)wrap wrapped keys.

        * ``wrapped`` entries are re-encrypted under ``target_ref`` (with
          ``force``, even those already under it: after the provider rotated
          the key's backing material, this re-encrypts under the newest).
        * ``file`` entries become ``wrapped`` (mode ``wrapped``), or, when the
          keyring is ``kms`` mode, verify-only ``public`` entries: only the
          KMS key signs from then on, and the old keys only need to verify.
        * Plaintext files are deleted only with ``remove_plaintext``, after the
          new form has been written and read back.
        """
        done = []
        if self.mode == "kms" and self.active_entry_kind() == "file":
            raise ValueError('[kms] envelope = "kms" but the active envelope key is a local file: '
                             "create an Ed25519 key in the KMS/HSM and run "
                             "keys rotate --kms-key REF first")
        for entry in self._entries:
            if entry.retired:
                continue
            purpose = _envelope_purpose(entry.key_id)
            if entry.kind == "wrapped" and target_ref:
                path = self._wrapped_path(entry.key_id)
                with open(path, "rb") as handle:
                    blob = handle.read()
                if force or kms.wrapped_key_ref(blob) != target_ref:
                    der = kms.unwrap(self._need_backend(entry), blob, purpose)
                    kms.write_wrapped(path, kms.wrap(self._need_backend(entry), target_ref,
                                                     purpose, der))
                    done.append(f"envelope key {entry.key_id}: rewrapped under {target_ref}")
            elif entry.kind == "file" and self.mode in ("wrapped", "kms"):
                key = self._private[entry.key_id]
                if self.mode == "wrapped":
                    if not target_ref:
                        raise ValueError("wrapping envelope keys needs [kms] wrap_key")
                    kms.write_wrapped(self._wrapped_path(entry.key_id), kms.wrap(
                        self._need_backend(None), target_ref, purpose, _pkcs8_der(key)))
                    entry.kind = "wrapped"
                    done.append(f"envelope key {entry.key_id}: plaintext -> wrapped")
                else:
                    entry.kind = "public"
                    entry.public = key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
                    done.append(f"envelope key {entry.key_id}: plaintext -> verify-only")
        self._save()
        self.reload()
        if remove_plaintext:
            live = {self._key_path(e.key_id): e.key_id for e in self._entries if not e.retired}
            for path in self.leftover_files():
                if path in live:
                    # Only the private half of the key this entry now holds
                    # (wrapped, or its verify-only public key) may go.
                    with open(path, "rb") as handle:
                        plain = serialization.load_pem_private_key(handle.read(), None)
                    expected = self._public.get(live[path])
                    if expected is None or not kms.same_public_key(plain.public_key(), expected):
                        raise kms.KmsError(f"{path} is not the key that signing key "
                                           f"{live[path]} now holds; not removed")
                os.remove(path)
                done.append(f"removed {path}")
        return done

    # -- internals -------------------------------------------------------------
    def _need_backend(self, entry: "_KeyEntry | None"):
        if self.backend is None:
            what = f"signing key {entry.key_id}" if entry else "this keyring mode"
            raise kms.KmsError(f"{what} needs a KMS backend ([kms] backend)")
        return self.backend

    def _key_path(self, key_id: int) -> str:
        return os.path.join(self.directory, f"signing-{key_id}.pem")

    def _wrapped_path(self, key_id: int) -> str:
        return os.path.join(self.directory, f"signing-{key_id}.key.wrapped")

    def _save(self) -> None:
        rows = []
        for e in self._entries:
            row = {"id": e.key_id, "created_ms": e.created_ms, "retired": e.retired}
            if e.kind != "file":
                row["kind"] = e.kind
            if e.ref:
                row["ref"] = e.ref
            if e.public:
                row["public"] = e.public
            rows.append(row)
        _write_json(os.path.join(self.directory, self.INDEX), {"keys": rows})


def _envelope_purpose(key_id: int) -> str:
    return f"envelope-signing-key:{key_id}"


def _pkcs8_der(key) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def data_key_id(data_key: bytes) -> str:
    """A public name for a data key (an HMAC under the key, so it reveals nothing).

    The database stores it (``meta.data_key_id``) to record which key its
    shards are sealed under.
    """
    return hmac.new(data_key, _DATA_KEY_ID_DOMAIN, hashlib.sha256).hexdigest()[:32]


class ShardVault:
    """AES-256-GCM encryption of stored shards under the deployment data key.

    ``guard(key_id)``, if given, runs before every seal and raises if this
    key is no longer the one the database's shards are sealed under (a
    ``keys rotate-data-key`` ran while this process kept the old key).
    """

    def __init__(self, data_key: bytes, *, guard: Callable[[str], None] | None = None) -> None:
        if len(data_key) != 32:
            raise ValueError("the data key must be 32 bytes")
        self._aead = AESGCM(data_key)
        self.key_id = data_key_id(data_key)
        self._guard = guard

    @staticmethod
    def generate_key() -> bytes:
        return secrets.token_bytes(32)

    def seal(self, build_id: str, shard: bytes) -> bytes:
        if self._guard is not None:
            self._guard(self.key_id)
        nonce = secrets.token_bytes(12)
        return bytes([_AT_REST_VERSION]) + nonce + self._aead.encrypt(
            nonce, shard, _AT_REST_AAD + build_id.encode("ascii"))

    def open(self, build_id: str, blob: bytes) -> bytes:
        if len(blob) < 1 + 12 + 16 or blob[0] != _AT_REST_VERSION:
            raise ValueError("stored shard has an unknown format")
        return self._aead.decrypt(blob[1:13], blob[13:], _AT_REST_AAD + build_id.encode("ascii"))


# purpose -> (`keys create` role, what a replacement key would break)
_ROLE_LOSS = {
    "release-signing-key": ("release", "stop every launch-bound build until it is re-packed"),
    "activation-signing-key": ("activation",
                               "invalidate every activation code already handed out"),
    "device-ca-key": ("device-ca", "invalidate every device's client certificate"),
    "device-ca-p256-key": ("device-ca", "invalidate every TPM-held device certificate"),
}


def missing_key_error(path: str, purpose: str) -> MissingKeyError:
    role, consequence = _ROLE_LOSS.get(purpose, (purpose, "break everything that trusts it"))
    return MissingKeyError(
        f"{path} is missing. Restore it from your backup of keys/: a new {purpose} would "
        f"{consequence}. Only if it is really lost, make a new one on purpose with "
        f"`python -m shard_server keys create {role}`.")


def _role_key(keys_dir: str, name: str, *, mode: str, backend, wrap_ref: str, key_ref: str,
              purpose: str, generate, check, allow_plaintext: bool = False,
              create: bool = False):
    """Open a single-key role in ``mode``; returns ``(key, created)``.

    ``generate()`` makes a new local key, ``check(key)`` raises if a loaded
    key has the wrong type. In ``kms`` mode the result is a remote signer.
    ``allow_plaintext`` lets a ``wrapped`` role still read its not-yet-wrapped
    plaintext file (operator CLI mid-migration only). A missing key is made
    only with ``create`` (``init``, ``keys create``); otherwise it is a
    :class:`MissingKeyError`.
    """
    path = os.path.join(keys_dir, name)
    wrapped_path = path + ".wrapped"
    if mode == "kms":
        if backend is None:
            raise kms.KmsError(f"{purpose} in kms mode needs a KMS backend")
        signer = kms.remote_signer(backend, key_ref)
        check(signer)
        return signer, False
    if mode == "wrapped":
        if backend is None:
            raise kms.KmsError(f"{purpose} in wrapped mode needs a KMS backend")
        if os.path.exists(wrapped_path):
            key = serialization.load_der_private_key(
                kms.read_wrapped(wrapped_path, backend, purpose), password=None)
            check(key)
            return key, False
        if os.path.exists(path) and not allow_plaintext:
            raise ValueError(f"{path} is a plaintext key but [kms] wraps this role: "
                             "run `keys rewrap` to wrap it")
        if not os.path.exists(path):
            if not create:
                raise missing_key_error(wrapped_path, purpose)
            fsperm.make_private_dir(keys_dir)
            key = generate()
            kms.write_wrapped(wrapped_path,
                              kms.wrap(backend, wrap_ref, purpose, _pkcs8_der(key)))
            return key, True
    if os.path.exists(path):
        with open(path, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
        check(key)
        return key, False
    if not create:
        raise missing_key_error(path, purpose)
    fsperm.make_private_dir(keys_dir)
    key = generate()
    _write_private(path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return key, True


def rewrap_role(keys_dir: str, name: str, *, mode: str, backend, target_ref: str,
                purpose: str, remove_plaintext: bool, force: bool = False) -> list[str]:
    """``keys rewrap`` for a single-key role (release signer, device CA)."""
    path = os.path.join(keys_dir, name)
    wrapped_path = path + ".wrapped"
    done = []
    if mode == "wrapped":
        if os.path.exists(wrapped_path):
            with open(wrapped_path, "rb") as handle:
                blob = handle.read()
            if force or kms.wrapped_key_ref(blob) != target_ref:
                der = kms.unwrap(backend, blob, purpose)
                kms.write_wrapped(wrapped_path, kms.wrap(backend, target_ref, purpose, der))
                done.append(f"{purpose}: rewrapped under {target_ref}")
        elif os.path.exists(path):
            with open(path, "rb") as handle:
                key = serialization.load_pem_private_key(handle.read(), password=None)
            kms.write_wrapped(wrapped_path, kms.wrap(backend, target_ref, purpose,
                                                     _pkcs8_der(key)))
            done.append(f"{purpose}: plaintext -> wrapped")
        if remove_plaintext and os.path.exists(path) and os.path.exists(wrapped_path):
            # Delete only a plaintext key that is the same key as the wrapped
            # copy: otherwise this file may be the only copy of some other key.
            with open(path, "rb") as handle:
                plain = _pkcs8_der(serialization.load_pem_private_key(handle.read(), None))
            if kms.read_wrapped(wrapped_path, backend, purpose) != plain:
                raise kms.KmsError(f"{wrapped_path} does not hold the key in {path}; "
                                   "not removed")
            os.remove(path)
            done.append(f"removed {path}")
    elif mode == "kms" and os.path.exists(path):
        # Not deleted automatically: the KMS key is a *different* key, so this
        # file is the only copy of the old one.
        done.append(f"{purpose}: {path} is the old local key and is NOT used in kms mode; "
                    "move it to offline storage yourself")
    return done


def plaintext_role_leftover(keys_dir: str, name: str, mode: str) -> str | None:
    path = os.path.join(keys_dir, name)
    if mode != "local" and os.path.exists(path):
        return path
    return None


def _is_ed25519_or_p256(key, what: str) -> None:
    public = key.public_key()
    if isinstance(public, Ed25519PublicKey):
        return
    from cryptography.hazmat.primitives.asymmetric import ec
    if isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, ec.SECP256R1):
        return
    raise ValueError(f"{what} is neither Ed25519 nor P-256")


class DeviceCA:
    """Issues TLS client certificates for device keys (mutual TLS).

    Each envelope comes with an X.509 certificate for the device's own Ed25519
    key, signed by this CA. The server's TLS layer trusts only this CA for
    client certificates, so a client that is not a registered device is
    dropped during the handshake, and the application layer then checks that
    the certificate's key is the device key named in the request.

    The CA key is Ed25519 when the deployment makes it (``local`` and
    ``wrapped``); in ``kms`` mode it is whatever the KMS key is, Ed25519 or
    P-256 (ECDSA-SHA256), so providers without Ed25519 in their HSMs still work.
    """

    KEY_NAME = "device-ca.key"
    CERT_NAME = "device-ca.pem"
    P256_KEY_NAME = "device-ca-p256.key"
    CERT_DAYS = 365
    PURPOSE = "device-ca-key"
    P256_PURPOSE = "device-ca-p256-key"

    def __init__(self, key, cert, cert_path: str, p256_key=None, p256_cert=None) -> None:
        self._key = key
        self.cert = cert
        self.cert_path = cert_path
        # Issuer of the P-256 (TPM-key) certificates. Schannel will not present
        # a client certificate whose signature algorithm is Ed25519, so those
        # certificates are ECDSA-signed by this sibling CA, whose certificate
        # sits after the Ed25519 root in device-ca.pem (the TLS trust bundle).
        self._p256_key = p256_key
        self.p256_cert = p256_cert

    @classmethod
    def open_or_create(cls, keys_dir: str, tls_dir: str, *, mode: str = "local",
                       backend=None, wrap_ref: str = "", key_ref: str = "",
                       allow_plaintext: bool = False, create: bool = False) -> "DeviceCA":
        """Open the device CA; with ``create`` (``init``, ``keys create device-ca``)
        make whatever part of it is missing."""
        root = cls._open_or_create_root(keys_dir, tls_dir, mode=mode, backend=backend,
                                        wrap_ref=wrap_ref, key_ref=key_ref,
                                        allow_plaintext=allow_plaintext, create=create)
        root._open_or_create_p256(keys_dir, mode=mode, backend=backend, wrap_ref=wrap_ref,
                                  allow_plaintext=allow_plaintext, create=create)
        return root

    @staticmethod
    def p256_mode(mode: str, wrap_ref: str) -> str | None:
        """How the P-256 issuer key is kept for a device CA in ``mode``.

        It is a key this deployment makes, so under ``kms`` it is wrapped when
        there is a wrapping key and absent (None) when there is not. A KMS root
        that is itself P-256 issues both forms and needs no second key.
        """
        if mode == "kms":
            return "wrapped" if wrap_ref else None
        return mode

    def _open_or_create_p256(self, keys_dir: str, *, mode: str = "local", backend=None,
                             wrap_ref: str = "", allow_plaintext: bool = False,
                             create: bool = False) -> None:
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        if isinstance(self._key.public_key(), ec.EllipticCurvePublicKey):
            self._p256_key, self.p256_cert = self._key, self.cert     # a P-256 (KMS) root
            return
        mode = self.p256_mode(mode, wrap_ref)
        if mode is None:
            return

        def check(key) -> None:
            if not (isinstance(key, ec.EllipticCurvePrivateKey)
                    and isinstance(key.curve, ec.SECP256R1)):
                raise ValueError("device CA P-256 key is not P-256")

        with open(self.cert_path, "rb") as handle:
            bundle = x509.load_pem_x509_certificates(handle.read())
        # A bundle with only the root is a deployment from before the P-256
        # issuer: nothing trusts one yet, so it is added on start. Once the
        # bundle names an issuer, its key going missing is a lost key.
        key, _created = _role_key(
            keys_dir, self.P256_KEY_NAME, mode=mode, backend=backend, wrap_ref=wrap_ref,
            key_ref="", purpose=self.P256_PURPOSE,
            generate=lambda: ec.generate_private_key(ec.SECP256R1()), check=check,
            allow_plaintext=allow_plaintext, create=create or len(bundle) < 2)
        for cert in bundle[1:]:
            if kms.same_public_key(cert.public_key(), key.public_key()):
                self._p256_key, self.p256_cert = key, cert
                return
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                             "Lethe shard device CA (P-256)")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365 * 20))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256())
        )
        tmp = self.cert_path + ".tmp"
        with open(tmp, "wb") as handle:                # root first, then the P-256 issuer
            handle.write(self.cert.public_bytes(serialization.Encoding.PEM))
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
        os.replace(tmp, self.cert_path)
        self._p256_key, self.p256_cert = key, cert

    @classmethod
    def _open_or_create_root(cls, keys_dir: str, tls_dir: str, *, mode: str, backend,
                             wrap_ref: str, key_ref: str, allow_plaintext: bool,
                             create: bool = False) -> "DeviceCA":
        from cryptography import x509
        cert_path = os.path.join(tls_dir, cls.CERT_NAME)
        if not os.path.exists(cert_path) and mode != "kms":
            if not create:
                # Not "start over": that would throw away a CA every device trusts.
                raise MissingKeyError(
                    f"{cert_path} is missing. Restore tls/ and keys/ from your backup: a new "
                    "device CA would invalidate every device's client certificate. Only if "
                    "the CA is really lost, move keys/device-ca.key aside and make a new one "
                    "with `python -m shard_server keys create device-ca`.")
            # init: a key without its certificate is a half-made CA, start over.
            stale = {"local": cls.KEY_NAME, "wrapped": cls.KEY_NAME + ".wrapped"}.get(mode)
            if stale and os.path.exists(os.path.join(keys_dir, stale)):
                os.remove(os.path.join(keys_dir, stale))
        key, created = _role_key(
            keys_dir, cls.KEY_NAME, mode=mode, backend=backend, wrap_ref=wrap_ref,
            key_ref=key_ref, purpose=cls.PURPOSE, generate=Ed25519PrivateKey.generate,
            check=lambda k: _is_ed25519_or_p256(k, "device CA key"),
            allow_plaintext=allow_plaintext, create=create)
        if os.path.exists(cert_path) and not created:
            with open(cert_path, "rb") as handle:
                cert = x509.load_pem_x509_certificates(handle.read())[0]   # the root
            if not kms.same_public_key(cert.public_key(), key.public_key()):
                raise ValueError(
                    f"{cert_path} was not made by the configured device CA key. If you just "
                    "moved the device CA into the KMS/HSM, move the old certificate aside: a "
                    "new CA certificate is made, and devices get new client certificates at "
                    "their next issue/rechallenge/migrate")
            return cls(key, cert, cert_path)
        import datetime
        from cryptography.x509.oid import NameOID
        fsperm.make_private_dir(tls_dir)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lethe shard device CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365 * 20))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        )
        cert = kms.sign_certificate(builder, key)
        tmp = cert_path + ".tmp"
        with open(tmp, "wb") as handle:
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
        os.replace(tmp, cert_path)
        return cls(key, cert, cert_path)

    def issue(self, device_pubkey: bytes, license_id: str, now_ms: int,
              tls_pubkey: bytes | None = None) -> bytes:
        """Return a DER client certificate for ``device_pubkey``.

        With ``tls_pubkey`` (an uncompressed SEC1 P-256 point the device bound
        to its Ed25519 key) the certificate is issued on that P-256 key and
        carries ``device_pubkey`` in the DEVICE_KEY_EXTENSION_OID extension, so
        a broker whose TLS key lives in a TPM can present it. That form is
        signed (ECDSA-SHA256) by the P-256 issuer, the Ed25519 form by the root.
        """
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        from .protocol import DEVICE_KEY_EXTENSION_OID
        now = datetime.datetime.fromtimestamp(now_ms / 1000, datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, license_id)]))
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=self.CERT_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                           critical=False)
        )
        if tls_pubkey is None:
            builder = builder.issuer_name(self.cert.subject).public_key(
                load_ed25519_public(device_pubkey))
            return kms.sign_certificate(builder, self._key).public_bytes(
                serialization.Encoding.DER)
        if self._p256_key is None:
            raise ValueError("this device CA has no P-256 issuer")
        builder = builder.issuer_name(self.p256_cert.subject).public_key(
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), tls_pubkey))
        # Non-critical: TLS stacks that do not know it must still accept the cert.
        builder = builder.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier(DEVICE_KEY_EXTENSION_OID),
            b"\x04\x20" + device_pubkey), critical=False)
        return kms.sign_certificate(builder, self._p256_key).public_bytes(
            serialization.Encoding.DER)

    def device_key_of(self, cert_der: bytes, now_ms: int) -> bytes | None:
        """The device's raw Ed25519 key from a currently valid certificate this CA
        signed, else None (see :meth:`identity_of`)."""
        identity = self.identity_of(cert_der, now_ms)
        return identity[0] if identity is not None else None

    def identity_of(self, cert_der: bytes, now_ms: int) -> tuple[bytes, bytes | None] | None:
        """``(device_key, tls_pubkey)`` from a currently valid certificate this CA
        signed, else None.

        Two forms: a certificate on the Ed25519 key itself, signed by the
        Ed25519 root (``tls_pubkey`` is None), or a P-256 certificate carrying
        the Ed25519 key in DEVICE_KEY_EXTENSION_OID, signed by the P-256
        issuer (``tls_pubkey`` is its uncompressed SEC1 point). Each form is
        accepted only from its own issuer.
        """
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from .protocol import DEVICE_KEY_EXTENSION_OID
        try:
            cert = x509.load_der_x509_certificate(cert_der)
            key = cert.public_key()
            if isinstance(key, Ed25519PublicKey):
                if cert.issuer != self.cert.subject:
                    return None
                cert.verify_directly_issued_by(self.cert)
            elif (isinstance(key, ec.EllipticCurvePublicKey)
                  and isinstance(key.curve, ec.SECP256R1) and self.p256_cert is not None):
                if cert.issuer != self.p256_cert.subject:
                    return None
                cert.verify_directly_issued_by(self.p256_cert)
            else:
                return None
        except (ValueError, TypeError, InvalidSignature):
            return None
        if not (cert.not_valid_before_utc.timestamp() * 1000 <= now_ms
                < cert.not_valid_after_utc.timestamp() * 1000):
            return None
        if isinstance(key, Ed25519PublicKey):
            return key.public_bytes(serialization.Encoding.Raw,
                                    serialization.PublicFormat.Raw), None
        if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
            try:
                value = cert.extensions.get_extension_for_oid(
                    x509.ObjectIdentifier(DEVICE_KEY_EXTENSION_OID)).value
            except (x509.ExtensionNotFound, ValueError):
                return None
            raw = getattr(value, "value", b"")
            if len(raw) != 34 or raw[:2] != b"\x04\x20":
                return None
            try:
                load_ed25519_public(raw[2:])
            except ValueError:
                return None
            return raw[2:], key.public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
        return None


class ReleaseSigner:
    """The P-256 ECDSA key that signs launch-bound (KR2) releases.

    The packer bakes this key's public half into every launch-bound build
    (``--shard-release-pubkey``); the stub accepts a release only if this key
    signed it. Losing it means re-packing every launch-bound build, so it is
    backed up with the rest of ``keys/``. Its role is distinct from the
    Ed25519 envelope keys by construction (different curve and algorithm).

    In ``kms`` mode ``private_key`` is a :class:`kms.KmsP256PrivateKey`: the
    KR2 code signs through it without the scalar ever leaving the KMS/HSM.
    """
    KEY_NAME = "release-signing.key"
    PURPOSE = "release-signing-key"

    def __init__(self, key) -> None:
        self._key = key

    @classmethod
    def open_or_create(cls, keys_dir: str, *, mode: str = "local", backend=None,
                       wrap_ref: str = "", key_ref: str = "",
                       allow_plaintext: bool = False, create: bool = False) -> "ReleaseSigner":
        """Open the release key; only ``create`` (``init``, ``keys create release``)
        makes one when it is missing."""
        from cryptography.hazmat.primitives.asymmetric import ec
        path = os.path.join(keys_dir, cls.KEY_NAME)

        def check(key) -> None:
            if not isinstance(key, ec.EllipticCurvePrivateKey) or \
                    not isinstance(key.curve, ec.SECP256R1):
                raise ValueError(f"{key_ref or path} is not a P-256 private key")

        key, _created = _role_key(
            keys_dir, cls.KEY_NAME, mode=mode, backend=backend, wrap_ref=wrap_ref,
            key_ref=key_ref, purpose=cls.PURPOSE,
            generate=lambda: ec.generate_private_key(ec.SECP256R1()), check=check,
            allow_plaintext=allow_plaintext, create=create)
        return cls(key)

    @property
    def private_key(self):
        return self._key

    def public_sec1(self) -> bytes:
        return self._key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def public_pem(self) -> bytes:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def seal_grant(shard: bytes, recipient: X25519PublicKey, info: bytes) -> bytes:
    """HPKE base-mode seal; output is ``enc (32) || ciphertext``."""
    return _GRANT_SUITE.encrypt(shard, recipient, info)


def open_grant(sealed: bytes, recipient_private, info: bytes) -> bytes:
    return _GRANT_SUITE.decrypt(sealed, recipient_private, info)


_ED_P = 2 ** 255 - 19
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed25519_point(raw: bytes) -> tuple[int, int]:
    """Strict RFC 8032 point decoding: canonical encodings of curve points only."""
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= _ED_P:
        raise ValueError("non-canonical Ed25519 encoding")
    u, v = (y * y - 1) % _ED_P, (_ED_D * y * y + 1) % _ED_P
    x2 = u * pow(v, -1, _ED_P) % _ED_P
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P:
        x = x * _ED_SQRT_M1 % _ED_P
    if (x * x - x2) % _ED_P:
        raise ValueError("not a point on Ed25519")
    if x == 0 and sign:
        raise ValueError("non-canonical Ed25519 encoding")
    return (_ED_P - x if x & 1 != sign else x), y


def check_ed25519_public(raw: bytes) -> bytes:
    """``raw`` if it is a canonical Ed25519 point of large order, else ValueError.

    A small-order key (the identity, or any of the eight torsion points)
    has no secret: OpenSSL's cofactorless verification accepts a constant
    signature under it for every message. [8]A is the identity exactly for
    those points, so three doublings decide it.
    """
    x, y = _ed25519_point(raw)
    for _ in range(3):              # twisted Edwards doubling (a = -1), complete for Ed25519
        xy = x * y % _ED_P
        t = _ED_D * xy * xy % _ED_P
        x, y = (2 * xy * pow(1 + t, -1, _ED_P) % _ED_P,
                (y * y + x * x) * pow(1 - t, -1, _ED_P) % _ED_P)
    if (x, y) == (0, 1):
        raise ValueError("small-order Ed25519 public key")
    return raw


def load_ed25519_public(raw: bytes) -> Ed25519PublicKey:
    """An Ed25519 public key from outside: canonical, on the curve, not small-order."""
    return Ed25519PublicKey.from_public_bytes(check_ed25519_public(raw))


def load_x25519_public(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def _write_json(path: str, payload: dict) -> None:
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    # keyring.json decides which keys verify: owner-only, like the keys.
    with os.fdopen(fsperm.create_private_file(tmp), "wb") as handle:
        handle.write(json.dumps(payload, indent=2).encode("utf-8"))
    os.replace(tmp, path)


def _write_private(path: str, data: bytes) -> None:
    with os.fdopen(fsperm.create_private_file(path), "wb") as handle:
        handle.write(data)
