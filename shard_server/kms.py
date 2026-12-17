"""KMS / HSM backends for the shard server's keys (threat model T3).

The server holds four kinds of secret material:

==================  =====================  ========================================
role                algorithm              what it protects
==================  =====================  ========================================
envelope keyring    Ed25519                every envelope the server issues
release signer      ECDSA P-256 / SHA-256  every launch-bound (KR2) release
device CA           Ed25519 or P-256       device client certificates (mutual TLS)
secrets             32-byte random         ``data.key`` (shards at rest), ``ip_salt.key``
==================  =====================  ========================================

Each signing role runs in one of three modes, chosen in ``shard-server.toml``:

``local``
    The private key is a plaintext PEM file under ``keys/`` (the default, and
    the only mode with no KMS). A copy of the data volume is a copy of the key.
``wrapped``
    The private key is generated locally but stored only *wrapped* (encrypted)
    by a symmetric key that lives in the KMS/HSM, and unwrapped into memory at
    startup. A stolen disk, backup or volume snapshot is useless without the
    KMS, but a live compromise of the server process can read the key from
    memory. This is the fallback for providers that cannot do Ed25519.
``kms``
    The private key never leaves the KMS/HSM; the server sends bytes to sign
    and gets a signature back. A live compromise can *use* the key while it
    holds the server's credentials (every call is in the provider's audit
    log), but cannot take it away.

Secrets (``data.key`` and ``ip_salt.key``) are ``local`` or ``wrapped``
(envelope encryption): they must be in memory to decrypt shards, so ``kms`` is
not offered for them.

Backends: ``aws`` (AWS KMS, boto3), ``gcp`` (Google Cloud KMS,
google-cloud-kms) and ``pkcs11`` (any PKCS#11 v3.0 HSM, python-pkcs11). The
SDKs are optional extras, imported only when a backend is configured. Every
backend talks to an injected *client* with the provider SDK's own interface, so
the tests drive the real adapter code against in-memory fakes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from dataclasses import dataclass, fields

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)

ED25519 = "ed25519"
ECDSA_P256 = "ecdsa-p256-sha256"

BACKENDS = ("local", "aws", "gcp", "pkcs11")
KEY_MODES = ("local", "wrapped", "kms")
SECRET_MODES = ("local", "wrapped")

WRAP_FORMAT = "lethe-wrapped-key-v1"
_WRAP_AAD_PREFIX = b"lethe-wrap-v1\n"
_AWS_RAW_LIMIT = 4096
_P256_OID_DER = bytes.fromhex("06082a8648ce3d030107")


class KmsError(RuntimeError):
    """A KMS/HSM call failed, or returned something that does not check out."""


class KmsUnsupported(KmsError):
    """The configured provider or key cannot do what this role needs."""


# =============================================================================
# Settings ([kms] table of shard-server.toml)
# =============================================================================
@dataclass
class KmsSettings:
    backend: str = "local"            # local | aws | gcp | pkcs11
    wrap_key: str = ""                # symmetric KMS/HSM key that wraps local key material
    secrets: str = "local"            # data.key + ip_salt.key + activation key: local | wrapped
    envelope: str = "local"           # Ed25519 envelope keyring: local | wrapped | kms
    envelope_key: str = ""            # first KMS key of the keyring (envelope = "kms")
    release: str = "local"            # P-256 release signer: local | wrapped | kms
    release_key: str = ""
    device_ca: str = "local"          # device CA: local | wrapped | kms
    device_ca_key: str = ""
    aws_region: str = ""
    aws_profile: str = ""
    aws_endpoint_url: str = ""
    gcp_credentials_file: str = ""    # empty = Application Default Credentials
    pkcs11_module: str = ""           # path of the vendor's PKCS#11 library
    pkcs11_token_label: str = ""
    pkcs11_pin_env: str = "LETHE_PKCS11_PIN"

    @classmethod
    def from_dict(cls, raw: dict | None) -> "KmsSettings":
        raw = dict(raw or {})
        known = {f.name for f in fields(cls)}
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"unknown [kms] settings: {', '.join(sorted(unknown))}")
        for key, value in raw.items():
            if not isinstance(value, str):
                raise ValueError(f"[kms] {key} must be a string")
        settings = cls(**raw)
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.backend not in BACKENDS:
            raise ValueError(f"[kms] backend must be one of {', '.join(BACKENDS)}")
        if self.secrets not in SECRET_MODES:
            raise ValueError("[kms] secrets must be local or wrapped")
        for role in ("envelope", "release", "device_ca"):
            if getattr(self, role) not in KEY_MODES:
                raise ValueError(f"[kms] {role} must be local, wrapped or kms")
        modes = [self.secrets, self.envelope, self.release, self.device_ca]
        if self.backend == "local":
            if any(mode != "local" for mode in modes):
                raise ValueError('[kms] wrapped and kms modes need a backend '
                                 '(aws, gcp or pkcs11), not "local"')
            return
        if "wrapped" in modes and not self.wrap_key:
            raise ValueError("[kms] wrapped mode needs wrap_key (a symmetric KMS/HSM key)")
        for role in ("release", "device_ca"):
            if getattr(self, role) == "kms" and not getattr(self, role + "_key"):
                raise ValueError(f'[kms] {role} = "kms" needs {role}_key')
        if self.backend == "pkcs11" and not (self.pkcs11_module and self.pkcs11_token_label):
            raise ValueError("[kms] the pkcs11 backend needs pkcs11_module and "
                             "pkcs11_token_label")

    @property
    def uses_kms(self) -> bool:
        return self.backend != "local"


# =============================================================================
# Backends
# =============================================================================
class KmsBackend:
    """What the shard server needs from a KMS/HSM.

    ``sign`` returns a 64-byte Ed25519 signature for ``ED25519`` and a DER
    ECDSA signature for ``ECDSA_P256`` (SHA-256 of ``message``). ``encrypt``
    and ``decrypt`` are authenticated, bound to ``context``.
    """
    name = "abstract"

    def sign(self, ref: str, message: bytes, algorithm: str) -> bytes:
        raise NotImplementedError

    def public_key(self, ref: str):
        raise NotImplementedError

    def encrypt(self, ref: str, plaintext: bytes, context: str) -> bytes:
        raise NotImplementedError

    def decrypt(self, ref: str, ciphertext: bytes, context: str) -> bytes:
        raise NotImplementedError


def _context_aad(context: str) -> bytes:
    return _WRAP_AAD_PREFIX + context.encode("ascii")


def _call(provider: str, operation: str, fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except KmsError:
        raise
    except Exception as exc:                                    # noqa: BLE001
        raise KmsError(f"{provider} {operation} failed: {exc}") from exc


class AwsKmsBackend(KmsBackend):
    """AWS KMS through a boto3 ``kms`` client.

    Envelope / device CA keys: ``ECC_NIST_EDWARDS25519`` with
    ``ED25519_SHA_512`` (pure Ed25519; ``MessageType=RAW``, at most 4096
    bytes). Release key: ``ECC_NIST_P256`` with ``ECDSA_SHA_256``; the digest
    is computed here and sent with ``MessageType=DIGEST``. Wrapping key:
    ``SYMMETRIC_DEFAULT`` with the role bound as encryption context.
    """
    name = "aws"

    def __init__(self, client) -> None:
        self._client = client

    def sign(self, ref: str, message: bytes, algorithm: str) -> bytes:
        if algorithm == ED25519:
            if len(message) > _AWS_RAW_LIMIT:
                raise KmsUnsupported("AWS KMS signs at most 4096 bytes of raw Ed25519 input")
            kwargs = dict(Message=message, MessageType="RAW", SigningAlgorithm="ED25519_SHA_512")
        elif algorithm == ECDSA_P256:
            kwargs = dict(Message=hashlib.sha256(message).digest(), MessageType="DIGEST",
                          SigningAlgorithm="ECDSA_SHA_256")
        else:
            raise KmsUnsupported(f"unknown signing algorithm {algorithm}")
        response = _call("AWS KMS", "Sign", self._client.sign, KeyId=ref, **kwargs)
        return bytes(response["Signature"])

    def public_key(self, ref: str):
        response = _call("AWS KMS", "GetPublicKey", self._client.get_public_key, KeyId=ref)
        usage = response.get("KeyUsage")
        if usage is not None and usage != "SIGN_VERIFY":
            raise KmsUnsupported(f"{ref} has KeyUsage {usage}, not SIGN_VERIFY")
        return serialization.load_der_public_key(bytes(response["PublicKey"]))

    def encrypt(self, ref: str, plaintext: bytes, context: str) -> bytes:
        response = _call("AWS KMS", "Encrypt", self._client.encrypt, KeyId=ref,
                         Plaintext=plaintext, EncryptionContext={"lethe-purpose": context})
        return bytes(response["CiphertextBlob"])

    def decrypt(self, ref: str, ciphertext: bytes, context: str) -> bytes:
        response = _call("AWS KMS", "Decrypt", self._client.decrypt, KeyId=ref,
                         CiphertextBlob=ciphertext,
                         EncryptionContext={"lethe-purpose": context})
        return bytes(response["Plaintext"])


class GcpKmsBackend(KmsBackend):
    """Google Cloud KMS through ``google.cloud.kms.KeyManagementServiceClient``.

    Signing refs are *key version* names
    (``projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N``);
    the wrapping ref is a *key* name (Cloud KMS picks the primary version to
    encrypt and the right version to decrypt). Every request and response is
    CRC32C-checked as Google recommends.

    ``EC_SIGN_ED25519`` is offered at the SOFTWARE protection level only (not
    HSM or EXTERNAL), and takes raw data. ``EC_SIGN_P256_SHA256`` is offered at
    every protection level and takes a SHA-256 digest.
    """
    name = "gcp"

    def __init__(self, client) -> None:
        self._client = client

    def sign(self, ref: str, message: bytes, algorithm: str) -> bytes:
        if algorithm == ED25519:
            request = {"name": ref, "data": message, "data_crc32c": crc32c(message)}
            check = "verified_data_crc32c"
        elif algorithm == ECDSA_P256:
            digest = hashlib.sha256(message).digest()
            request = {"name": ref, "digest": {"sha256": digest},
                       "digest_crc32c": crc32c(digest)}
            check = "verified_digest_crc32c"
        else:
            raise KmsUnsupported(f"unknown signing algorithm {algorithm}")
        response = _call("Cloud KMS", "asymmetricSign", self._client.asymmetric_sign,
                         request=request)
        if not getattr(response, check) or response.name != ref:
            raise KmsError("Cloud KMS asymmetricSign: request corrupted in transit")
        signature = bytes(response.signature)
        if _int(response.signature_crc32c) != crc32c(signature):
            raise KmsError("Cloud KMS asymmetricSign: response corrupted in transit")
        return signature

    def public_key(self, ref: str):
        response = _call("Cloud KMS", "getPublicKey", self._client.get_public_key,
                         request={"name": ref})
        pem = response.pem.encode("ascii") if isinstance(response.pem, str) else bytes(response.pem)
        if _int(response.pem_crc32c) != crc32c(pem):
            raise KmsError("Cloud KMS getPublicKey: response corrupted in transit")
        return serialization.load_pem_public_key(pem)

    def encrypt(self, ref: str, plaintext: bytes, context: str) -> bytes:
        aad = _context_aad(context)
        response = _call("Cloud KMS", "encrypt", self._client.encrypt, request={
            "name": ref, "plaintext": plaintext, "plaintext_crc32c": crc32c(plaintext),
            "additional_authenticated_data": aad,
            "additional_authenticated_data_crc32c": crc32c(aad)})
        if not (response.verified_plaintext_crc32c
                and response.verified_additional_authenticated_data_crc32c):
            raise KmsError("Cloud KMS encrypt: request corrupted in transit")
        ciphertext = bytes(response.ciphertext)
        if _int(response.ciphertext_crc32c) != crc32c(ciphertext):
            raise KmsError("Cloud KMS encrypt: response corrupted in transit")
        return ciphertext

    def decrypt(self, ref: str, ciphertext: bytes, context: str) -> bytes:
        aad = _context_aad(context)
        response = _call("Cloud KMS", "decrypt", self._client.decrypt, request={
            "name": ref, "ciphertext": ciphertext, "ciphertext_crc32c": crc32c(ciphertext),
            "additional_authenticated_data": aad,
            "additional_authenticated_data_crc32c": crc32c(aad)})
        plaintext = bytes(response.plaintext)
        if _int(response.plaintext_crc32c) != crc32c(plaintext):
            raise KmsError("Cloud KMS decrypt: response corrupted in transit")
        return plaintext


class Pkcs11Backend(KmsBackend):
    """A PKCS#11 token through python-pkcs11.

    Refs are object labels. Envelope / device CA keys: ``CKK_EC_EDWARDS``
    (Ed25519) with ``CKM_EDDSA``, which is PKCS#11 v3.0; many HSMs and older
    tokens do not offer it, in which case use ``wrapped`` for that role.
    Release key: ``CKK_EC`` on P-256 with ``CKM_ECDSA`` over a SHA-256 digest
    computed here. Wrapping key: ``CKK_AES`` (256-bit) with ``CKM_AES_GCM``.

    ``p11`` is the module namespace (``lib``, ``ObjectClass``, ``KeyType``,
    ``Mechanism``, ``Attribute``, ``GCMParams``). The session is opened per
    process (gunicorn forks workers; PKCS#11 sessions do not survive a fork)
    and used under a lock (threaded workers).
    """
    name = "pkcs11"

    def __init__(self, p11, module_path: str, token_label: str, pin: str | None) -> None:
        self._p11 = p11
        self._module_path = module_path
        self._token_label = token_label
        self._pin = pin
        self._lock = threading.RLock()
        self._session = None
        self._pid = None

    def _open(self):
        if self._session is None or self._pid != os.getpid():
            lib = self._p11.lib(self._module_path)
            token = lib.get_token(token_label=self._token_label)
            self._session = token.open(user_pin=self._pin)
            self._pid = os.getpid()
        return self._session

    def _key(self, object_class, ref: str, **extra):
        session = self._open()
        return session.get_key(object_class=object_class, label=ref, **extra)

    def sign(self, ref: str, message: bytes, algorithm: str) -> bytes:
        p11 = self._p11
        with self._lock:
            key = _call("PKCS#11", f"find private key {ref!r}", self._key,
                        p11.ObjectClass.PRIVATE_KEY, ref)
            if algorithm == ED25519:
                mechanism = getattr(p11.Mechanism, "EDDSA", None)
                if mechanism is None:
                    raise KmsUnsupported("this python-pkcs11 has no CKM_EDDSA")
                signature = _call("PKCS#11", "C_Sign(CKM_EDDSA)", key.sign, message,
                                  mechanism=mechanism)
                return bytes(signature)
            if algorithm == ECDSA_P256:
                digest = hashlib.sha256(message).digest()
                raw = bytes(_call("PKCS#11", "C_Sign(CKM_ECDSA)", key.sign, digest,
                                  mechanism=p11.Mechanism.ECDSA))
                if len(raw) != 64:
                    raise KmsError("PKCS#11 CKM_ECDSA returned a non-P-256 signature")
                return encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                            int.from_bytes(raw[32:], "big"))
        raise KmsUnsupported(f"unknown signing algorithm {algorithm}")

    def public_key(self, ref: str):
        p11 = self._p11
        with self._lock:
            key = _call("PKCS#11", f"find public key {ref!r}", self._key,
                        p11.ObjectClass.PUBLIC_KEY, ref)
            key_type = key.key_type
            point = _der_octet_string(bytes(key[p11.Attribute.EC_POINT]))
            if key_type == getattr(p11.KeyType, "EC_EDWARDS", object()):
                return Ed25519PublicKey.from_public_bytes(point)
            if key_type == p11.KeyType.EC:
                if bytes(key[p11.Attribute.EC_PARAMS]) != _P256_OID_DER:
                    raise KmsUnsupported(f"{ref} is an EC key but not on P-256")
                return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        raise KmsUnsupported(f"{ref} is neither an Ed25519 nor a P-256 key")

    def encrypt(self, ref: str, plaintext: bytes, context: str) -> bytes:
        p11 = self._p11
        nonce = os.urandom(12)
        with self._lock:
            key = _call("PKCS#11", f"find AES key {ref!r}", self._key,
                        p11.ObjectClass.SECRET_KEY, ref, key_type=p11.KeyType.AES)
            body = _call("PKCS#11", "C_Encrypt(CKM_AES_GCM)", key.encrypt, plaintext,
                         mechanism=p11.Mechanism.AES_GCM,
                         mechanism_param=p11.GCMParams(nonce, _context_aad(context), 128))
        return nonce + bytes(body)

    def decrypt(self, ref: str, ciphertext: bytes, context: str) -> bytes:
        p11 = self._p11
        if len(ciphertext) < 12 + 16:
            raise KmsError("PKCS#11 wrapped blob is truncated")
        with self._lock:
            key = _call("PKCS#11", f"find AES key {ref!r}", self._key,
                        p11.ObjectClass.SECRET_KEY, ref, key_type=p11.KeyType.AES)
            plaintext = _call("PKCS#11", "C_Decrypt(CKM_AES_GCM)", key.decrypt, ciphertext[12:],
                              mechanism=p11.Mechanism.AES_GCM,
                              mechanism_param=p11.GCMParams(ciphertext[:12],
                                                            _context_aad(context), 128))
        return bytes(plaintext)


# -- client construction (lazy SDK imports; tests replace these) --------------
def _aws_client(settings: KmsSettings):
    try:
        import boto3
    except ImportError as exc:
        raise KmsError("the aws backend needs boto3 (pip install 'boto3>=1.41,<2')") from exc
    session = boto3.Session(profile_name=settings.aws_profile or None,
                            region_name=settings.aws_region or None)
    return session.client("kms", endpoint_url=settings.aws_endpoint_url or None)


def _gcp_client(settings: KmsSettings):
    try:
        from google.cloud import kms as gcp_kms
    except ImportError as exc:
        raise KmsError("the gcp backend needs google-cloud-kms "
                       "(pip install 'google-cloud-kms>=3,<4')") from exc
    if settings.gcp_credentials_file:
        return gcp_kms.KeyManagementServiceClient.from_service_account_file(
            settings.gcp_credentials_file)
    return gcp_kms.KeyManagementServiceClient()


def _pkcs11_module(settings: KmsSettings):
    try:
        import pkcs11
        from pkcs11.mechanisms import GCMParams
    except ImportError as exc:
        raise KmsError("the pkcs11 backend needs python-pkcs11 "
                       "(pip install 'python-pkcs11>=0.9,<1')") from exc
    import types
    return types.SimpleNamespace(lib=pkcs11.lib, ObjectClass=pkcs11.ObjectClass,
                                 KeyType=pkcs11.KeyType, Mechanism=pkcs11.Mechanism,
                                 Attribute=pkcs11.Attribute, GCMParams=GCMParams)


CLIENT_FACTORIES = {"aws": _aws_client, "gcp": _gcp_client, "pkcs11": _pkcs11_module}


def open_backend(settings: KmsSettings) -> KmsBackend | None:
    """The configured backend, or None for ``backend = "local"``."""
    if settings.backend == "local":
        return None
    client = CLIENT_FACTORIES[settings.backend](settings)
    if settings.backend == "aws":
        return AwsKmsBackend(client)
    if settings.backend == "gcp":
        return GcpKmsBackend(client)
    pin = os.environ.get(settings.pkcs11_pin_env) if settings.pkcs11_pin_env else None
    return Pkcs11Backend(client, settings.pkcs11_module, settings.pkcs11_token_label, pin)


# =============================================================================
# Wrapped (envelope-encrypted) key material
# =============================================================================
def wrap(backend: KmsBackend, ref: str, purpose: str, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` under KMS key ``ref``, bound to ``purpose``; JSON blob."""
    ciphertext = backend.encrypt(ref, plaintext, purpose)
    if backend.decrypt(ref, ciphertext, purpose) != plaintext:
        raise KmsError(f"{backend.name} wrap of {purpose} did not round-trip")
    return (json.dumps({"format": WRAP_FORMAT, "backend": backend.name, "key": ref,
                        "purpose": purpose,
                        "ciphertext": base64.b64encode(ciphertext).decode("ascii")},
                       indent=2) + "\n").encode("utf-8")


def wrapped_key_ref(blob: bytes) -> str:
    return _parse_blob(blob)["key"]


def unwrap(backend: KmsBackend, blob: bytes, purpose: str) -> bytes:
    record = _parse_blob(blob)
    if record["backend"] != backend.name:
        raise KmsError(f"{purpose} was wrapped by the {record['backend']} backend, "
                       f"but {backend.name} is configured")
    if record["purpose"] != purpose:
        raise KmsError(f"wrapped blob is for {record['purpose']}, not {purpose}")
    return backend.decrypt(record["key"], base64.b64decode(record["ciphertext"]), purpose)


def _parse_blob(blob: bytes) -> dict:
    try:
        record = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KmsError("wrapped key file is not a Lethe wrapped-key blob") from exc
    if not isinstance(record, dict) or record.get("format") != WRAP_FORMAT or not all(
            isinstance(record.get(k), str) for k in ("backend", "key", "purpose", "ciphertext")):
        raise KmsError("wrapped key file is not a Lethe wrapped-key blob")
    return record


def read_wrapped(path: str, backend: KmsBackend, purpose: str) -> bytes:
    with open(path, "rb") as handle:
        return unwrap(backend, handle.read(), purpose)


def write_wrapped(path: str, blob: bytes) -> None:
    """Create or atomically replace ``path`` with a wrapped blob, owner-only
    (mode 0600; on Windows a protected owner/SYSTEM/Administrators DACL)."""
    from .fsperm import create_private_file
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    with os.fdopen(create_private_file(tmp), "wb") as handle:
        handle.write(blob)
    os.replace(tmp, path)


# =============================================================================
# Remote keys usable where code expects a private key object
# =============================================================================
class KmsP256PrivateKey(ec.EllipticCurvePrivateKey):
    """A P-256 key held in a KMS/HSM, usable wherever ``cryptography`` expects one.

    Only ``sign(data, ECDSA(SHA256()))`` and ``public_key()`` work; the private
    scalar cannot be exported, exchanged with, or serialized. Every signature is
    checked against the public key before it is returned.
    """

    def __init__(self, backend: KmsBackend, ref: str, public) -> None:
        if not isinstance(public, ec.EllipticCurvePublicKey) or \
                not isinstance(public.curve, ec.SECP256R1):
            raise KmsUnsupported(f"{ref} is not a P-256 key")
        self._backend = backend
        self.ref = ref
        self._public = public

    def sign(self, data, signature_algorithm):
        if (not isinstance(signature_algorithm, ec.ECDSA)
                or isinstance(signature_algorithm.algorithm, Prehashed)
                or not isinstance(signature_algorithm.algorithm, hashes.SHA256)):
            raise KmsUnsupported("the KMS release key signs ECDSA with SHA-256 only")
        data = bytes(data)
        der = self._backend.sign(self.ref, data, ECDSA_P256)
        try:
            decode_dss_signature(der)
            self._public.verify(der, data, ec.ECDSA(hashes.SHA256()))
        except (ValueError, InvalidSignature) as exc:
            raise KmsError(f"{self._backend.name} returned a signature that does not verify "
                           f"under {self.ref}") from exc
        return der

    def public_key(self):
        return self._public

    @property
    def curve(self):
        return ec.SECP256R1()

    @property
    def key_size(self) -> int:
        return 256

    def exchange(self, algorithm, peer_public_key):
        raise KmsUnsupported("a KMS signing key cannot be used for key exchange")

    def private_numbers(self):
        raise KmsUnsupported("a KMS key cannot be exported")

    def private_bytes(self, encoding, format, encryption_algorithm):    # noqa: A002
        raise KmsUnsupported("a KMS key cannot be exported")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


class KmsEd25519Signer:
    """An Ed25519 key in a KMS/HSM: ``sign`` checks each signature locally."""

    def __init__(self, backend: KmsBackend, ref: str, public: Ed25519PublicKey) -> None:
        if not isinstance(public, Ed25519PublicKey):
            raise KmsUnsupported(f"{ref} is not an Ed25519 key")
        self._backend = backend
        self.ref = ref
        self._public = public

    def sign(self, message: bytes) -> bytes:
        signature = self._backend.sign(self.ref, message, ED25519)
        try:
            self._public.verify(signature, message)
        except InvalidSignature as exc:
            raise KmsError(f"{self._backend.name} returned an Ed25519 signature that does "
                           f"not verify under {self.ref}") from exc
        return signature

    def public_key(self) -> Ed25519PublicKey:
        return self._public


def remote_signer(backend: KmsBackend, ref: str):
    """A ``KmsEd25519Signer`` or ``KmsP256PrivateKey`` for ``ref``, by its key type."""
    public = backend.public_key(ref)
    if isinstance(public, Ed25519PublicKey):
        return KmsEd25519Signer(backend, ref, public)
    if isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, ec.SECP256R1):
        return KmsP256PrivateKey(backend, ref, public)
    raise KmsUnsupported(f"{ref} is neither an Ed25519 nor a P-256 signing key")


def sign_certificate(builder, signer):
    """Build an X.509 certificate whose signature comes from ``signer``.

    ``signer`` is a local Ed25519/P-256 private key or a remote signer from
    :func:`remote_signer`. For a remote signer the TBS certificate is produced
    by signing once with a throwaway key of the same algorithm (so the
    signature algorithm identifier is right), then the real signature over
    those TBS bytes is spliced in and checked.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if isinstance(signer, KmsEd25519Signer):
        throwaway, algorithm = Ed25519PrivateKey.generate(), None
    elif isinstance(signer, KmsP256PrivateKey):
        throwaway, algorithm = ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()
    elif isinstance(signer, ec.EllipticCurvePrivateKey):
        return builder.sign(signer, hashes.SHA256())
    else:
        return builder.sign(signer, None)
    draft = builder.sign(throwaway, algorithm)
    tbs = draft.tbs_certificate_bytes
    if isinstance(signer, KmsEd25519Signer):
        signature = signer.sign(tbs)
    else:
        signature = signer.sign(tbs, ec.ECDSA(hashes.SHA256()))
    _tbs, signature_algorithm, _old = _der_sequence_items(
        draft.public_bytes(serialization.Encoding.DER))
    der = _der(0x30, _tbs + signature_algorithm + _der(0x03, b"\x00" + signature))
    cert = x509.load_der_x509_certificate(der)
    public = signer.public_key()
    if isinstance(public, Ed25519PublicKey):
        public.verify(cert.signature, cert.tbs_certificate_bytes)
    else:
        public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    return cert


def same_public_key(a, b) -> bool:
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return a.public_bytes(*spki) == b.public_bytes(*spki)


# =============================================================================
# Small encoders
# =============================================================================
def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    length = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def _der_read(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, body_start, body_end) of the DER element at ``offset``."""
    tag = data[offset]
    first = data[offset + 1]
    if first < 0x80:
        return tag, offset + 2, offset + 2 + first
    count = first & 0x7F
    length = int.from_bytes(data[offset + 2:offset + 2 + count], "big")
    start = offset + 2 + count
    return tag, start, start + length


def _der_sequence_items(der: bytes) -> list[bytes]:
    tag, start, end = _der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a DER SEQUENCE")
    items, offset = [], start
    while offset < end:
        _tag, body_start, body_end = _der_read(der, offset)
        items.append(der[offset:body_end])
        offset = body_end
    return items


def _der_octet_string(value: bytes) -> bytes:
    """CKA_EC_POINT is a DER OCTET STRING; some tokens return the bare point."""
    if len(value) >= 2 and value[0] == 0x04:
        try:
            tag, start, end = _der_read(value, 0)
        except IndexError:
            return value
        if end == len(value) and (end - start) in (32, 65):
            return value[start:end]
    return value


def _int(value) -> int:
    """Cloud KMS CRC fields are Int64Value wrappers in some client versions."""
    return int(getattr(value, "value", value))


_CRC32C_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if _c & 1 else _c >> 1
    _CRC32C_TABLE.append(_c)
del _n, _c


def crc32c(data: bytes) -> int:
    """CRC-32C (Castagnoli), the checksum Cloud KMS uses for request integrity."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF
