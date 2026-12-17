"""In-memory fakes of the three KMS/HSM client interfaces the shard server uses.

Each fake exposes the *SDK's own* call shape (boto3 ``kms`` client, Cloud KMS
``KeyManagementServiceClient``, python-pkcs11 module/lib/token/session/key),
and enforces the rules of the real service that the adapters depend on
(algorithm/message-type pairing, CRC32C checks, encryption context, PINs,
mechanism support), so ``shard_server.kms`` runs unmodified against them.
"""
from __future__ import annotations

import enum
import hashlib
import json
import os
import types

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from shard_server.kms import crc32c


class KeyStore:
    """The provider's key material. ``calls`` is the provider's audit log."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[str, object]] = {}
        self.disabled: set[str] = set()
        self.calls: list[tuple[str, str]] = []
        self.fail_sign = False
        self.lie = False                      # return a signature from another key

    def add_ed25519(self, ref: str) -> None:
        self.keys[ref] = ("ed25519", Ed25519PrivateKey.generate())

    def add_p256(self, ref: str) -> None:
        self.keys[ref] = ("p256", ec.generate_private_key(ec.SECP256R1()))

    def add_aes(self, ref: str) -> None:
        self.keys[ref] = ("aes", AESGCM.generate_key(256))

    def get(self, ref: str, operation: str):
        self.calls.append((operation, ref))
        if ref not in self.keys:
            raise LookupError(f"NotFoundException: {ref}")
        if ref in self.disabled:
            raise PermissionError(f"DisabledException: {ref}")
        return self.keys[ref]

    def public(self, ref: str):
        return self.keys[ref][1].public_key()

    def sign_raw(self, ref, kind, data: bytes) -> bytes:
        if self.fail_sign:
            raise TimeoutError("DependencyTimeoutException")
        _kind, key = self.keys[ref]
        if self.lie:
            key = Ed25519PrivateKey.generate() if kind == "ed25519" else \
                ec.generate_private_key(ec.SECP256R1())
        if kind == "ed25519":
            return key.sign(data)
        return key.sign(data, ec.ECDSA(Prehashed(hashes.SHA256())))    # data is a digest

    def seal(self, ref: str, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        body = AESGCM(self.keys[ref][1]).encrypt(nonce, plaintext, aad)
        return ref.encode() + b"\0" + nonce + body

    def unseal(self, blob: bytes, aad: bytes) -> tuple[str, bytes]:
        ref, _, rest = blob.partition(b"\0")
        ref = ref.decode()
        return ref, AESGCM(self.keys[ref][1]).decrypt(rest[:12], rest[12:], aad)


# =============================================================================
# AWS KMS (boto3 client shape)
# =============================================================================
class FakeAwsKms:
    def __init__(self, store: KeyStore) -> None:
        self.store = store

    def sign(self, *, KeyId, Message, MessageType, SigningAlgorithm):
        kind, _key = self.store.get(KeyId, "kms:Sign")
        if not 1 <= len(Message) <= 4096:
            raise ValueError("ValidationException: Message length")
        if kind == "ed25519":
            if SigningAlgorithm != "ED25519_SHA_512" or MessageType != "RAW":
                raise ValueError("InvalidKeyUsageException: ED25519_SHA_512 needs RAW")
            return {"KeyId": KeyId, "Signature": self.store.sign_raw(KeyId, kind, Message),
                    "SigningAlgorithm": SigningAlgorithm}
        if kind == "p256":
            if SigningAlgorithm != "ECDSA_SHA_256":
                raise ValueError("InvalidKeyUsageException")
            digest = Message if MessageType == "DIGEST" else hashlib.sha256(Message).digest()
            if len(digest) != 32:
                raise ValueError("ValidationException: digest length")
            return {"KeyId": KeyId, "Signature": self.store.sign_raw(KeyId, kind, digest),
                    "SigningAlgorithm": SigningAlgorithm}
        raise ValueError("InvalidKeyUsageException: not a signing key")

    def get_public_key(self, *, KeyId):
        kind, key = self.store.get(KeyId, "kms:GetPublicKey")
        if kind == "aes":
            raise ValueError("UnsupportedOperationException")
        spec = {"ed25519": "ECC_NIST_EDWARDS25519", "p256": "ECC_NIST_P256"}[kind]
        return {"KeyId": KeyId, "KeySpec": spec, "KeyUsage": "SIGN_VERIFY",
                "PublicKey": key.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)}

    def encrypt(self, *, KeyId, Plaintext, EncryptionContext):
        kind, _key = self.store.get(KeyId, "kms:Encrypt")
        if kind != "aes":
            raise ValueError("InvalidKeyUsageException")
        return {"KeyId": KeyId, "CiphertextBlob": self.store.seal(
            KeyId, Plaintext, json.dumps(EncryptionContext, sort_keys=True).encode())}

    def decrypt(self, *, CiphertextBlob, KeyId, EncryptionContext):
        ref = CiphertextBlob.partition(b"\0")[0].decode()
        if ref != KeyId:
            raise ValueError("IncorrectKeyException")
        self.store.get(ref, "kms:Decrypt")
        _ref, plaintext = self.store.unseal(
            CiphertextBlob, json.dumps(EncryptionContext, sort_keys=True).encode())
        return {"KeyId": ref, "Plaintext": plaintext}


# =============================================================================
# Google Cloud KMS (KeyManagementServiceClient shape)
# =============================================================================
class FakeGcpKms:
    def __init__(self, store: KeyStore) -> None:
        self.store = store

    def asymmetric_sign(self, *, request):
        name = request["name"]
        kind, _key = self.store.get(name, "cloudkms.cryptoKeyVersions.useToSign")
        response = types.SimpleNamespace(name=name, verified_data_crc32c=False,
                                         verified_digest_crc32c=False)
        if kind == "ed25519":
            if "digest" in request:
                raise ValueError("INVALID_ARGUMENT: EC_SIGN_ED25519 takes data, not a digest")
            data = request["data"]
            if request.get("data_crc32c") is not None:
                if request["data_crc32c"] != crc32c(data):
                    raise ValueError("INVALID_ARGUMENT: data_crc32c mismatch")
                response.verified_data_crc32c = True
            signature = self.store.sign_raw(name, kind, data)
        elif kind == "p256":
            digest = request["digest"]["sha256"]
            if request.get("digest_crc32c") is not None:
                if request["digest_crc32c"] != crc32c(digest):
                    raise ValueError("INVALID_ARGUMENT: digest_crc32c mismatch")
                response.verified_digest_crc32c = True
            signature = self.store.sign_raw(name, kind, digest)
        else:
            raise ValueError("FAILED_PRECONDITION: not an ASYMMETRIC_SIGN key")
        response.signature = signature
        response.signature_crc32c = crc32c(signature)
        return response

    def get_public_key(self, *, request):
        kind, key = self.store.get(request["name"], "cloudkms.cryptoKeyVersions.viewPublicKey")
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        algorithm = {"ed25519": "EC_SIGN_ED25519", "p256": "EC_SIGN_P256_SHA256"}[kind]
        return types.SimpleNamespace(pem=pem, pem_crc32c=crc32c(pem.encode()),
                                     algorithm=algorithm, name=request["name"])

    def _check(self, request, field):
        value = request[field]
        if request.get(field + "_crc32c") not in (None, crc32c(value)):
            raise ValueError(f"INVALID_ARGUMENT: {field}_crc32c mismatch")
        return request.get(field + "_crc32c") is not None

    def encrypt(self, *, request):
        name = request["name"]
        kind, _key = self.store.get(name, "cloudkms.cryptoKeyVersions.useToEncrypt")
        if kind != "aes":
            raise ValueError("FAILED_PRECONDITION: not an ENCRYPT_DECRYPT key")
        ok_pt = self._check(request, "plaintext")
        ok_aad = self._check(request, "additional_authenticated_data")
        ciphertext = self.store.seal(name, request["plaintext"],
                                     request["additional_authenticated_data"])
        return types.SimpleNamespace(ciphertext=ciphertext, ciphertext_crc32c=crc32c(ciphertext),
                                     verified_plaintext_crc32c=ok_pt,
                                     verified_additional_authenticated_data_crc32c=ok_aad,
                                     name=name + "/cryptoKeyVersions/1")

    def decrypt(self, *, request):
        name = request["name"]
        self.store.get(name, "cloudkms.cryptoKeyVersions.useToDecrypt")
        self._check(request, "ciphertext")
        self._check(request, "additional_authenticated_data")
        ref, plaintext = self.store.unseal(request["ciphertext"],
                                           request["additional_authenticated_data"])
        if ref != name:
            raise ValueError("INVALID_ARGUMENT: ciphertext is for another key")
        return types.SimpleNamespace(plaintext=plaintext, plaintext_crc32c=crc32c(plaintext))


# =============================================================================
# PKCS#11 (python-pkcs11 shape)
# =============================================================================
class ObjectClass(enum.IntEnum):
    PUBLIC_KEY = 2
    PRIVATE_KEY = 3
    SECRET_KEY = 4


class KeyType(enum.IntEnum):
    EC = 3
    AES = 0x1F
    EC_EDWARDS = 0x40


class Mechanism(enum.IntEnum):
    ECDSA = 0x1041
    ECDSA_SHA256 = 0x1044
    EDDSA = 0x1057
    AES_GCM = 0x1087


class Attribute(enum.IntEnum):
    EC_PARAMS = 0x180
    EC_POINT = 0x181


class GCMParams:
    def __init__(self, nonce: bytes, aad: bytes | None = None, tag_bits: int = 128) -> None:
        self.nonce, self.aad, self.tag_bits = nonce, aad, tag_bits


class Pkcs11Error(Exception):
    pass


class _P11Key:
    def __init__(self, token, ref, object_class) -> None:
        self.token, self.ref, self.object_class = token, ref, object_class
        kind = token.store.keys[ref][0]
        self.key_type = {"ed25519": KeyType.EC_EDWARDS, "p256": KeyType.EC,
                         "aes": KeyType.AES}[kind]
        self.kind = kind

    def __getitem__(self, attribute):
        public = self.token.store.public(self.ref)
        if attribute == Attribute.EC_POINT:
            if self.kind == "ed25519":
                point = public.public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
            else:
                point = public.public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint)
            if self.token.bare_ec_point:
                return point
            return bytes([0x04, len(point)]) + point            # DER OCTET STRING
        if attribute == Attribute.EC_PARAMS:
            return bytes.fromhex("06032b6570" if self.kind == "ed25519"
                                 else "06082a8648ce3d030107")
        raise KeyError(attribute)

    def sign(self, data, *, mechanism):
        self.token.store.get(self.ref, f"C_Sign({mechanism.name})")
        if mechanism == Mechanism.EDDSA and self.kind == "ed25519":
            if not self.token.eddsa:
                raise Pkcs11Error("CKR_MECHANISM_INVALID")
            return self.token.store.sign_raw(self.ref, "ed25519", data)
        if mechanism == Mechanism.ECDSA and self.kind == "p256":
            if len(data) != 32:
                raise Pkcs11Error("CKR_DATA_LEN_RANGE")
            r, s = decode_dss_signature(self.token.store.sign_raw(self.ref, "p256", data))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        raise Pkcs11Error("CKR_KEY_TYPE_INCONSISTENT")

    def _gcm(self, mechanism, param):
        if mechanism != Mechanism.AES_GCM or not isinstance(param, GCMParams):
            raise Pkcs11Error("CKR_MECHANISM_PARAM_INVALID")
        return AESGCM(self.token.store.keys[self.ref][1])

    def encrypt(self, data, *, mechanism, mechanism_param):
        self.token.store.get(self.ref, "C_Encrypt")
        return self._gcm(mechanism, mechanism_param).encrypt(
            mechanism_param.nonce, data, mechanism_param.aad)

    def decrypt(self, data, *, mechanism, mechanism_param):
        self.token.store.get(self.ref, "C_Decrypt")
        try:
            return self._gcm(mechanism, mechanism_param).decrypt(
                mechanism_param.nonce, data, mechanism_param.aad)
        except Exception as exc:                                   # noqa: BLE001
            raise Pkcs11Error("CKR_ENCRYPTED_DATA_INVALID") from exc


class _P11Session:
    def __init__(self, token) -> None:
        self.token = token

    def get_key(self, *, object_class, label, key_type=None):
        if label not in self.token.store.keys:
            raise Pkcs11Error("NoSuchKey")
        key = _P11Key(self.token, label, object_class)
        if key_type is not None and key.key_type != key_type:
            raise Pkcs11Error("NoSuchKey")
        if (object_class == ObjectClass.SECRET_KEY) != (key.kind == "aes"):
            raise Pkcs11Error("NoSuchKey")
        return key


class FakePkcs11Token:
    def __init__(self, store: KeyStore, *, label="lethe", pin="1234", eddsa=True,
                 bare_ec_point=False) -> None:
        self.store, self.label, self.pin = store, label, pin
        self.eddsa, self.bare_ec_point = eddsa, bare_ec_point
        self.opens = 0

    def open(self, *, user_pin=None):
        if user_pin != self.pin:
            raise Pkcs11Error("CKR_PIN_INCORRECT")
        self.opens += 1
        return _P11Session(self)


def fake_pkcs11_module(token: FakePkcs11Token, module_path: str = "/fake/libsofthsm2.so"):
    class _Lib:
        def __init__(self, path) -> None:
            if path != module_path:
                raise Pkcs11Error(f"cannot load {path}")

        def get_token(self, *, token_label):
            if token_label != token.label:
                raise Pkcs11Error("NoSuchToken")
            return token

    return types.SimpleNamespace(lib=_Lib, ObjectClass=ObjectClass, KeyType=KeyType,
                                 Mechanism=Mechanism, Attribute=Attribute, GCMParams=GCMParams)
