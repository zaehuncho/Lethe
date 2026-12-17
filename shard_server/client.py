"""Reference client for the shard server.

This is the executable specification a native broker (the release's signed broker
or a customer's own launcher) implements: issue a device envelope, keep it
fresh with rechallenge, and request a build's shard with a device-signed,
HPKE-sealed grant. ``tools/shard_broker.py`` wraps it into a launcher.

What a real client must add that this module leaves to its caller: reading the
HWID components (``hwid_vector`` below expects them already hashed per design
§2.2), and sealing the device private key and rechallenge token with DPAPI.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import ssl
import struct
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from packer import key_release_protocol as kr2_protocol
from packer import launch_config

from . import PROTOCOL_VERSION
from .activation import looks_like_code as looks_like_activation_code
from .activation import parse as parse_activation_code
from .envelope import parse as parse_envelope
from .errors import ApiError
from .hwid import HwidVector
from .keys import open_grant
from .protocol import (
    UNKNOWN_LICENSE,
    b64d,
    b64e,
    crl_message,
    deregister_transcript,
    grant_seal_info,
    grant_transcript,
    issue_transcript,
    kr2_device_id,
    release_transcript,
    telemetry_transcript,
    tls_binding_transcript,
    validate_metrics,
)

MAX_RESPONSE = 64 * 1024
# (der_certificate, key) presented as the TLS client identity, or None. The key
# is the Ed25519 device key, or the P-256 TLS key when one was bound.
ClientIdentity = tuple[bytes, object] | None
# transport(method, path, headers, body, identity) -> (status, headers, body)
Transport = Callable[[str, str, dict, bytes | None, ClientIdentity], tuple[int, dict, bytes]]


class ShardClientError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, retry_after: int | None) -> None:
        super().__init__(f"HTTP {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


@dataclass
class Credential:
    """What a device keeps between runs (DPAPI-seal the key and token on Windows)."""
    license_id: str
    envelope: bytes
    rechallenge_token: bytes
    issued_at: int
    client_certificate: bytes = b""     # DER; the device's mutual-TLS certificate


@dataclass
class Grant:
    shard: bytes
    expires_at: int | None
    score: int
    rechallenge_advised: bool


def raw_public(key: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _tls_context(pin_pem: str | None, identity: ClientIdentity) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if pin_pem and "-----BEGIN" in pin_pem:
        context.load_verify_locations(cadata=pin_pem)       # the pinned CA's own PEM text
    elif pin_pem:
        context.load_verify_locations(cafile=pin_pem)       # trust only the pinned CA/leaf
    else:
        import certifi
        context.load_verify_locations(certifi.where())
    if identity is not None:
        _load_identity(context, *identity)
    return context


def _load_identity(context: ssl.SSLContext, cert_der: bytes, key) -> None:
    """Give ``context`` a client certificate without leaving a usable key on disk.

    Python's ssl module only loads keys from files. The key is written
    encrypted under a random one-time password that never leaves this process,
    and both files are deleted as soon as OpenSSL has read them. A native broker
    keeps the key in memory (CNG/TPM) instead.
    """
    import os
    import tempfile
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    password = secrets.token_bytes(32)
    cert_pem = x509.load_der_x509_certificate(cert_der).public_bytes(Encoding.PEM)
    key_pem = key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(password))
    directory = tempfile.mkdtemp(prefix="lethe-shard-")
    cert_path = os.path.join(directory, "c.pem")
    key_path = os.path.join(directory, "k.pem")
    try:
        for path, data in ((cert_path, cert_pem), (key_path, key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        context.load_cert_chain(cert_path, key_path, password=password)
    finally:
        for path in (cert_path, key_path):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
        os.rmdir(directory)


def urllib_transport(base_url: str, pin_pem: str | None, timeout: float = 15) -> Transport:
    if not base_url.startswith("https://"):
        raise ValueError("the shard server URL must be https")
    base = base_url.rstrip("/")
    openers: dict[bytes, urllib.request.OpenerDirector] = {}

    def opener_for(identity: ClientIdentity) -> urllib.request.OpenerDirector:
        cache_key = identity[0] if identity is not None else b""
        if cache_key not in openers:
            openers[cache_key] = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=_tls_context(pin_pem, identity)))
        return openers[cache_key]

    def send(method: str, path: str, headers: dict, body: bytes | None,
             identity: ClientIdentity = None):
        request = urllib.request.Request(base + path, data=body, headers=headers, method=method)
        try:
            with opener_for(identity).open(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read(MAX_RESPONSE + 1)

    return send


def load_key_history(source: str | dict) -> dict[int, Ed25519PublicKey]:
    """Envelope signing keys from ``shard_server keys export-public`` (path, JSON text or dict).

    Ship this file with the client next to the pinned CA: the client uses it
    to verify signed CRL responses, which may come from a CDN.
    """
    if isinstance(source, str):
        text = source
        if not source.lstrip().startswith("{"):
            with open(source, encoding="utf-8") as handle:
                text = handle.read()
        source = json.loads(text)
    return {int(key_id): Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw))
            for key_id, raw in source["keys"].items()}


class ShardClient:
    def __init__(self, transport: Transport, *, clock_ms=lambda: int(time.time() * 1000),
                 envelope_keys: dict[int, Ed25519PublicKey] | None = None,
                 clock_skew_seconds: int = 300, tls_key=None) -> None:
        """``tls_key``: an optional P-256 private key for mutual TLS.

        Without it the device certificate is issued on the Ed25519 device key.
        With it, ``issue``/``rechallenge``/``migrate`` send its public half
        signed by the device key, the
        certificate is issued on it, and it is the TLS client key. This is the
        form a broker whose keys live in a TPM uses (Ed25519 is not a TPM or
        Schannel algorithm).
        """
        self._send = transport
        self._now = clock_ms
        self.envelope_keys = envelope_keys
        self._skew = clock_skew_seconds
        self.tls_key = tls_key

    @classmethod
    def connect(cls, base_url: str, pin_pem: str | None = None, *,
                envelope_keys: dict[int, Ed25519PublicKey] | None = None,
                tls_key=None) -> "ShardClient":
        """``pin_pem``: the pinned CA, as a file path or as its PEM text."""
        return cls(urllib_transport(base_url, pin_pem), envelope_keys=envelope_keys,
                   tls_key=tls_key)

    # -------------------------------------------------------------------------
    def _tls_fields(self, operation: str, device_key: Ed25519PrivateKey,
                    nonce: bytes) -> dict:
        if self.tls_key is None:
            return {}
        tls_raw = tls_public_sec1(self.tls_key)
        return {"tls_pubkey": b64e(tls_raw),
                "tls_signature": b64e(device_key.sign(tls_binding_transcript(
                    operation=operation, client_pubkey=raw_public(device_key),
                    tls_pubkey=tls_raw, nonce=nonce)))}

    def issue(self, license_id: str, vector: HwidVector, device_key: Ed25519PrivateKey,
              client_build_id: bytes = bytes(32)) -> Credential:
        """Register this device. ``license_id`` may be a license UUID or an activation code."""
        if looks_like_activation_code(license_id):
            credential_field = {"activation_code": license_id.strip()}
        else:
            credential_field = {"license_id": license_id}
        try:                    # the server refuses what does not parse, before the signature
            canonical_license = (parse_activation_code(license_id)[0].license_id
                                 if "activation_code" in credential_field
                                 else str(uuid.UUID(license_id)))
        except ValueError:
            canonical_license = license_id
        nonce = secrets.token_bytes(32)
        tls_fields = self._tls_fields("issue", device_key, nonce)
        # Proof of the device key: re-issuing a bound device requires it.
        signature = device_key.sign(issue_transcript(
            license_id=canonical_license, client_pubkey=raw_public(device_key),
            hwid_vector_sha256=vector.hash(), client_build_id=client_build_id, nonce=nonce,
            tls_pubkey=tls_public_sec1(self.tls_key) if self.tls_key is not None else None))
        payload = self._post("/api/shard/v3/issue", {
            **credential_field,
            "hwid_vector": vector.to_json(),
            "client_pubkey": b64e(raw_public(device_key)),
            "client_build_id": b64e(client_build_id),
            "nonce": b64e(nonce),
            **tls_fields,
            "signature": b64e(signature),
        })
        envelope = parse_envelope(b64d(payload["envelope"], None, "envelope"))
        return self._credential(str(envelope.body.license_id), payload)

    def rechallenge(self, credential: Credential, vector: HwidVector,
                    device_key: Ed25519PrivateKey | None = None) -> Credential:
        if self.tls_key is not None and device_key is None:
            raise ValueError("rechallenge with a tls_key needs the device key to sign it")
        nonce = secrets.token_bytes(32)
        payload = self._post("/api/shard/v3/rechallenge", {
            "rechallenge_token": b64e(credential.rechallenge_token),
            "hwid_vector": vector.to_json(),
            "nonce": b64e(nonce),
            **self._tls_fields("rechallenge", device_key, nonce),
        }, identity=self._identity(credential, device_key))
        return self._credential(credential.license_id, payload)

    def migrate(self, migration_token: str, vector: HwidVector,
                device_key: Ed25519PrivateKey) -> Credential:
        nonce = secrets.token_bytes(32)
        payload = self._post("/api/shard/v3/migrate", {
            "migration_token": migration_token,
            "new_hwid_vector": vector.to_json(),
            "client_pubkey": b64e(raw_public(device_key)),
            "nonce": b64e(nonce),
            **self._tls_fields("migrate", device_key, nonce),
        })
        envelope = b64d(payload["envelope"], None, "envelope")
        return self._credential(str(parse_envelope(envelope).body.license_id), payload)

    def deregister(self, credential: Credential, device_key: Ed25519PrivateKey) -> None:
        """Give up this device's binding and its device slot.

        Call it before deleting the device key (a broker's ``forget``, or a
        ``register`` that replaces an existing registration); otherwise the
        binding keeps its slot until the vendor releases it.
        """
        timestamp = self._now()
        nonce = secrets.token_bytes(32)
        transcript = deregister_transcript(
            envelope_sha256=parse_envelope(credential.envelope).sha256,
            timestamp_ms=timestamp, nonce=nonce)
        self._post("/api/shard/v3/deregister", {
            "envelope": b64e(credential.envelope),
            "timestamp_ms": timestamp,
            "nonce": b64e(nonce),
            "signature": b64e(device_key.sign(transcript)),
        }, identity=self._identity(credential, device_key))

    def verify(self, credential: Credential, vector: HwidVector,
               device_key: Ed25519PrivateKey | None = None) -> dict:
        return self._post("/api/shard/v3/verify", {
            "envelope": b64e(credential.envelope),
            "hwid_vector_hash": b64e(vector.hash()),
            "client_time": self._now(),
        }, identity=self._identity(credential, device_key))

    def grant(self, build_id: str, credential: Credential, vector: HwidVector,
              device_key: Ed25519PrivateKey) -> Grant:
        recipient = X25519PrivateKey.generate()          # one key per request
        recipient_raw = raw_public(recipient)
        timestamp = self._now()
        nonce = secrets.token_bytes(32)
        envelope = parse_envelope(credential.envelope)
        transcript = grant_transcript(
            build_id=build_id, envelope_sha256=envelope.sha256,
            hwid_vector_sha256=vector.hash(), recipient_pubkey=recipient_raw,
            timestamp_ms=timestamp, nonce=nonce)
        payload = self._post("/api/shard/v3/grant", {
            "build_id": build_id,
            "envelope": b64e(credential.envelope),
            "hwid_vector": vector.to_json(),
            "recipient_pubkey": b64e(recipient_raw),
            "timestamp_ms": timestamp,
            "nonce": b64e(nonce),
            "signature": b64e(device_key.sign(transcript)),
        }, identity=self._identity(credential, device_key))
        sealed = b64d(payload["sealed_shard"], None, "sealed_shard")
        shard = open_grant(sealed, recipient, grant_seal_info(transcript))
        if len(shard) != 32:
            raise ShardClientError(200, "malformed_response", "shard is not 32 bytes", None)
        return Grant(shard, payload.get("expires_at"), int(payload["score"]),
                     bool(payload["rechallenge_advised"]))

    def release(self, build_id: str, credential: Credential, vector: HwidVector,
                device_key: Ed25519PrivateKey, hello: bytes,
                launch: "launch_config.LaunchConfig | None" = None) -> bytes:
        """Launch-bound release: turn the stub's hello into its grant frame.

        The broker never sees the shard: the server seals it to the stub's
        per-launch P-256 key and signs it with the key the stub was packed with.
        ``launch`` is the build's ``<exe>.vsg.json`` (``launch_config.load``):
        its frame magics, and the KR2 HKDF domains the server must seal with.
        Without it the pre-variance literals apply.
        """
        client_key, challenge = parse_hello(
            hello, launch.hello_magic if launch else HELLO_MAGIC)
        request = kr2_protocol.KeyReleaseRequest(
            build_id=bytes.fromhex(build_id), license_id=credential.license_id,
            device_id=kr2_device_id(raw_public(device_key)), challenge=challenge,
            client_ephemeral_key=client_key, requested_at=self._now() // 1000)
        request_raw = kr2_protocol.encode_request(request)
        timestamp = self._now()
        nonce = secrets.token_bytes(32)
        transcript = release_transcript(
            build_id=build_id, envelope_sha256=parse_envelope(credential.envelope).sha256,
            hwid_vector_sha256=vector.hash(),
            kr2_request_sha256=hashlib.sha256(request_raw).digest(),
            timestamp_ms=timestamp, nonce=nonce)
        payload = self._post("/api/shard/v3/release", {
            "build_id": build_id,
            "envelope": b64e(credential.envelope),
            "hwid_vector": vector.to_json(),
            "kr2_request": b64e(request_raw),
            "timestamp_ms": timestamp,
            "nonce": b64e(nonce),
            "signature": b64e(device_key.sign(transcript)),
            **({"kr2_salt_domain": b64e(launch.kr2_salt_domain),
                "kr2_info_domain": b64e(launch.kr2_info_domain)} if launch else {}),
        }, identity=self._identity(credential, device_key))
        response = b64d(payload["kr2_response"], None, "kr2_response")
        return grant_frame(request_raw, response,
                           launch.grant_magic if launch else GRANT_MAGIC)

    def telemetry(self, credential: Credential, device_key: Ed25519PrivateKey,
                  metrics: dict) -> None:
        """Send opt-in metrics (see protocol.TELEMETRY_METRICS), signed by the device."""
        validate_metrics(metrics)
        timestamp = self._now()
        nonce = secrets.token_bytes(32)
        transcript = telemetry_transcript(
            envelope_sha256=parse_envelope(credential.envelope).sha256,
            timestamp_ms=timestamp, nonce=nonce, metrics=metrics)
        self._post("/api/shard/v3/telemetry", {
            "envelope": b64e(credential.envelope),
            "timestamp_ms": timestamp,
            "nonce": b64e(nonce),
            "metrics": metrics,
            "signature": b64e(device_key.sign(transcript)),
        }, identity=self._identity(credential, device_key))

    def crl(self, license_id: str) -> dict | None:
        """The license's verified revocation entry, or None if nothing is revoked.

        The response is signed with the server's envelope signing key, so it
        may come from a CDN or cache; it is accepted only if a key in
        ``envelope_keys`` signed it, it names this license, and it is not past
        its ``next_update``.
        """
        if not self.envelope_keys:
            raise ValueError("verifying the CRL needs the server's envelope keys "
                             "(envelope_keys, from `keys export-public`)")
        license_id = str(uuid.UUID(license_id))
        status, headers, body = self._send(
            "GET", f"/api/shard/v3/crl/{license_id}",
            {"X-Shard-Protocol": PROTOCOL_VERSION}, None, None)
        entry = self._decode(status, headers, body)

        def bad(message: str) -> ShardClientError:
            return ShardClientError(status, "crl_invalid", message, None)
        try:
            key = self.envelope_keys.get(int(entry["kms_key_id"]))
            signature = b64d(entry["signature"], 64, "signature")
            message = crl_message(entry)
        except (KeyError, TypeError, ValueError, ApiError):
            raise bad("CRL response is malformed") from None
        if key is None:
            raise bad("CRL is signed by an unknown key")
        try:
            key.verify(signature, message)
        except InvalidSignature:
            raise bad("CRL signature does not verify") from None
        if entry["license_id"] != license_id:
            if entry["license_id"] == UNKNOWN_LICENSE:
                raise bad("the server does not know this license")
            raise bad("CRL is for a different license")
        now_s = self._now() // 1000
        if now_s > int(entry["next_update"]) + self._skew \
                or int(entry["issued_at"]) > now_s + self._skew:
            raise bad("CRL is stale or from the future")
        if entry["cutoff_tier"] == "none" and not entry["revoked_device_keys"]:
            return None
        return entry

    def health(self) -> dict:
        status, headers, body = self._send("GET", "/api/shard/v3/health", {}, None, None)
        return json.loads(body) if status in (200, 503) else self._decode(status, headers, body)

    # -------------------------------------------------------------------------
    def _identity(self, credential: Credential,
                  device_key: Ed25519PrivateKey | None) -> ClientIdentity:
        """The TLS client identity: the certificate plus the key it was issued on."""
        return _identity(credential, self.tls_key if self.tls_key is not None else device_key)

    def _post(self, path: str, payload: dict, *, identity: ClientIdentity = None) -> dict:
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        status, headers, raw = self._send("POST", path, {
            "Content-Type": "application/json",
            "X-Shard-Protocol": PROTOCOL_VERSION,
            "X-Request-Id": str(uuid.uuid4()),
        }, body, identity)
        return self._decode(status, headers, raw)

    @staticmethod
    def _decode(status: int, headers: dict, raw: bytes) -> dict:
        if len(raw) > MAX_RESPONSE:
            raise ShardClientError(status, "malformed_response", "response too large", None)
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}
        if status != 200:
            retry = {k.lower(): v for k, v in headers.items()}.get("retry-after")
            raise ShardClientError(status, str(payload.get("code", "http_error")),
                                   str(payload.get("message", payload.get("error", ""))),
                                   int(retry) if retry and str(retry).isdigit() else None)
        return payload

    @staticmethod
    def _credential(license_id: str, payload: dict) -> Credential:
        cert = payload.get("client_certificate")
        return Credential(license_id=license_id,
                          envelope=b64d(payload["envelope"], None, "envelope"),
                          rechallenge_token=b64d(payload["rechallenge_token"], 32,
                                                 "rechallenge_token"),
                          issued_at=int(payload.get("issued_at", 0)),
                          client_certificate=b64d(cert, None, "client_certificate")
                          if cert else b"")


# ---------------------------------------------------------------------------
# Launch-bound stdio frames (stub <-> broker). Mirrors stub/src/pe_loader.c.
# ---------------------------------------------------------------------------
# Pre-variance magics; a varied build's own come from its <exe>.vsg.json.
HELLO_MAGIC = launch_config.LEGACY_HELLO_MAGIC
GRANT_MAGIC = launch_config.LEGACY_GRANT_MAGIC
LAUNCH_FRAME_VERSION = 4
HELLO_SIZE = 8 + kr2_protocol.EPHEMERAL_KEY_SIZE + kr2_protocol.CHALLENGE_SIZE   # 105


def parse_hello(hello: bytes, magic: bytes = HELLO_MAGIC) -> tuple[bytes, bytes]:
    """``magic | u16 4 | u16 97 | client_ephemeral_key[65] | challenge[32]``."""
    body = kr2_protocol.EPHEMERAL_KEY_SIZE + kr2_protocol.CHALLENGE_SIZE
    if (len(hello) != HELLO_SIZE or hello[:4] != magic
            or struct.unpack_from("<HH", hello, 4) != (LAUNCH_FRAME_VERSION, body)):
        raise ValueError("not this build's launch hello")
    key = hello[8:8 + kr2_protocol.EPHEMERAL_KEY_SIZE]
    return key, hello[8 + kr2_protocol.EPHEMERAL_KEY_SIZE:]


def grant_frame(request: bytes, response: bytes, magic: bytes = GRANT_MAGIC) -> bytes:
    """``magic | u16 4 | u16 len(request) | u16 len(response) | request | response``."""
    return (magic + struct.pack("<HHH", LAUNCH_FRAME_VERSION, len(request),
                                      len(response)) + request + response)


def run_launch_bound(argv: list[str], fetch_frame: Callable[[bytes], bytes], *,
                     cwd: str | None = None, timeout: float | None = None,
                     output=None) -> tuple[int, bytes]:
    """Start a launch-bound packed EXE and answer its hello.

    ``fetch_frame(hello) -> VSG4 frame`` is normally ``ShardClient.release``.
    After the exchange the child's stdout is the application's own: it is
    copied to ``output`` (a binary stream) as it arrives, or collected and
    returned when ``output`` is None.
    """
    import subprocess
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             cwd=cwd)
    try:
        hello = b""
        while len(hello) < HELLO_SIZE:
            chunk = child.stdout.read(HELLO_SIZE - len(hello))
            if not chunk:
                break
            hello += chunk
        if len(hello) != HELLO_SIZE:
            child.stdin.close()
            rest = child.stdout.read()
            return child.wait(timeout), hello + rest      # not a launch-bound build
        try:
            frame = fetch_frame(hello)
        except BaseException:
            child.kill()
            raise
        child.stdin.write(frame)
        child.stdin.close()                                # the stub requires EOF
        collected = bytearray()
        for chunk in iter(lambda: child.stdout.read1(65536), b""):
            if output is None:
                collected += chunk
            else:
                output.write(chunk)
                output.flush()
        return child.wait(timeout), bytes(collected)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def tls_public_sec1(tls_key) -> bytes:
    """Uncompressed SEC1 point of a P-256 key, private or public (the wire form
    of ``tls_pubkey``)."""
    public = tls_key.public_key() if hasattr(tls_key, "public_key") else tls_key
    return public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _identity(credential: Credential, key) -> ClientIdentity:
    if key is None or not credential.client_certificate:
        return None
    return credential.client_certificate, key

