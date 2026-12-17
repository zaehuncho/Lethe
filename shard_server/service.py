"""Shard backend business rules, independent of HTTP.

Every public method takes already-decoded JSON and a ``RequestContext`` and
either returns a JSON-able dict or raises ``ApiError``. All state changes for
one request happen in one serialized SQLite transaction; successful operations
write their audit row inside that same transaction, failures write theirs
afterwards.

Revocation model (design §3.4, adapted for more than one device per license):

* ``licenses.status`` gates *new* credentials: only an ``active`` license can
  issue, rechallenge or migrate. ``suspended`` is a reversible hard stop.
* The CRL row is a per-license rotation-counter cutoff. ``hard`` kills every
  envelope at or below it immediately; ``soft`` lets those envelopes keep
  working for ``crl_soft_grace_days`` after publication.
* A single device is revoked through its binding (``revoked`` / ``migrated``),
  published in the CRL response as ``revoked_device_keys``. A revoked binding
  keeps its device slot until the operator releases it, and the license then
  needs an activation code (one per device) for any new device.
* A cutoff is never weakened: a later soft publication at the same counter
  neither replaces a hard cutoff nor restarts a soft one's grace period.
* Every envelope must be its binding's *current* envelope: an older envelope
  of the same device (superseded by a rechallenge or re-issue) is refused.
  While the binding is active the refusal is ``401 envelope_expired``, so the
  device refreshes with its own key instead of being locked out.
"""
from __future__ import annotations

import base64
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from packer import key_release_crypto as kr2_crypto
from packer import key_release_protocol as kr2_protocol

from . import PROTOCOL_VERSION
from . import activation as activation_mod
from . import envelope as env_mod
from . import hwid as hwid_mod
from .anomaly import AnomalyDetector
from .audit_chain import AuditChain, AuditChainError, TIERS
from .audit_keys import epoch0_key
from .config import Settings
from .db import Database
from .errors import ApiError, bad_request
from .keys import (
    DeviceCA,
    ReleaseSigner,
    ShardVault,
    Signer,
    load_ed25519_public,
    load_x25519_public,
    seal_grant,
)
from .protocol import (
    BUILD_MODES,
    b64d,
    b64e,
    crl_message,
    deregister_transcript,
    grant_seal_info,
    RELEASE_LIFETIME_SECONDS,
    TLS_PUBKEY_SIZE,
    UNKNOWN_LICENSE,
    grant_transcript,
    is_build_id,
    issue_transcript,
    kr2_device_id,
    publish_message,
    release_transcript,
    telemetry_transcript,
    tls_binding_transcript,
    validate_metrics,
)

HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS
YEAR_MS = 365 * DAY_MS
NONCE_RETENTION_MS = 2 * DAY_MS
STORE_FIELDS = frozenset({"build_id", "shard", "mode", "ttl_hours", "reason",
                          "publish_timestamp", "publish_nonce", "signature"})
# A launch-bound (kr2) publication also names the build's KR2 HKDF domains.
STORE_KR2_FIELDS = frozenset({"kr2_salt_domain", "kr2_info_domain"})
KR2_SALT_DOMAIN_SIZE = len(kr2_crypto.HKDF_SALT_DOMAIN)       # 20
KR2_INFO_DOMAIN_SIZE = len(kr2_crypto.HKDF_INFO_DOMAIN)       # 34


def _lower_hex(value: object, size: int) -> bool:
    return (isinstance(value, str) and len(value) == 2 * size
            and all(c in "0123456789abcdef" for c in value))


def _blob(value: object) -> bytes | None:
    return bytes(value) if value is not None else None


# Signed CRL entries a worker keeps in memory (LRU), so CRL GETs do not each
# cost a (possibly KMS) signature.
CRL_SIGNATURE_CACHE = 65_536


@dataclass
class RequestContext:
    request_id: str
    client_request_id: str | None = None
    ip: str = ""
    user_agent: str = ""
    client_cert: bytes | None = None      # DER of a TLS client certificate, if one was presented


@dataclass
class Assessment:
    outcome: str                  # pass | rechallenge | revoked | malformed
    reason: str
    code: str
    envelope: env_mod.Envelope | None = None
    license: sqlite3.Row | None = None
    binding: sqlite3.Row | None = None
    advise_rechallenge: bool = False
    superseded: bool = False      # not the binding's current envelope (a "rechallenge")


def _fields(body: object, required: set[str], optional: frozenset[str] = frozenset()) -> dict:
    if not isinstance(body, dict):
        raise bad_request("request body must be a JSON object")
    if not required <= set(body) <= required | optional:
        missing = sorted(required - set(body))
        extra = sorted(set(body) - required - optional)
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unexpected " + ", ".join(extra))
        raise bad_request("request fields do not match the contract: " + "; ".join(detail))
    return body


def _uuid(value: object, name: str) -> str:
    try:
        return str(uuid.UUID(str(value))) if isinstance(value, str) else _fail(name)
    except ValueError:
        return _fail(name)


def _fail(name: str):
    raise bad_request(f"{name} must be a UUID")


_SIGNED_TLS_FIELDS = frozenset({"tls_pubkey", "tls_signature"})


def _tls_pubkey(value: object) -> bytes:
    """An optional device TLS key: an uncompressed SEC1 P-256 point on the curve."""
    from cryptography.hazmat.primitives.asymmetric import ec
    raw = b64d(value, TLS_PUBKEY_SIZE, "tls_pubkey")
    try:
        if raw[0] != 0x04:
            raise ValueError("not uncompressed")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise bad_request("tls_pubkey is not an uncompressed P-256 public key") from None
    return raw


def _tls_binding_fields(body: dict) -> tuple[bytes, bytes] | None:
    """The optional (tls_pubkey, tls_signature) pair, format-checked only."""
    if not _SIGNED_TLS_FIELDS & set(body):
        return None
    if not _SIGNED_TLS_FIELDS <= set(body):
        raise bad_request("tls_pubkey and tls_signature must be sent together")
    tls_pubkey = _tls_pubkey(body["tls_pubkey"])
    signature = b64d(body["tls_signature"], 64, "tls_signature", code="signature_invalid")
    return tls_pubkey, signature


def _verify_tls_binding(fields: tuple[bytes, bytes] | None, operation: str,
                        device_pubkey: bytes, nonce: bytes) -> bytes | None:
    """The bound TLS key, once the device key's signature over it checks out."""
    if fields is None:
        return None
    tls_pubkey, signature = fields
    transcript = tls_binding_transcript(operation=operation, client_pubkey=device_pubkey,
                                        tls_pubkey=tls_pubkey, nonce=nonce)
    try:
        Ed25519PublicKey.from_public_bytes(device_pubkey).verify(signature, transcript)
    except (InvalidSignature, ValueError):
        raise ApiError(401, "device_signature_invalid",
                       "tls_pubkey is not signed by the device key") from None
    return tls_pubkey


def _signed_tls_pubkey(body: dict, operation: str, device_pubkey: bytes,
                       nonce: bytes) -> bytes | None:
    """``tls_pubkey`` on issue/migrate, which must come with the device's signature."""
    return _verify_tls_binding(_tls_binding_fields(body), operation, device_pubkey, nonce)


_ISSUE_OPTIONAL = _SIGNED_TLS_FIELDS | {"signature"}


def _signed_issue(body: dict, license_id: str, device_pubkey: bytes,
                  vector: hwid_mod.HwidVector, client_build: bytes, nonce: bytes,
                  tls_pubkey: bytes | None) -> bool:
    """True when ``signature`` (the device key over the issue transcript) is present
    and valid; False when absent. A signature that does not verify is refused."""
    if "signature" not in body:
        return False
    signature = b64d(body["signature"], 64, "signature", code="signature_invalid")
    transcript = issue_transcript(license_id=license_id, client_pubkey=device_pubkey,
                                  hwid_vector_sha256=vector.hash(),
                                  client_build_id=client_build, nonce=nonce,
                                  tls_pubkey=tls_pubkey)
    try:
        Ed25519PublicKey.from_public_bytes(device_pubkey).verify(signature, transcript)
    except (InvalidSignature, ValueError):
        raise ApiError(401, "device_signature_invalid",
                       "the issue request is not signed by client_pubkey") from None
    return True


def _is_utf8_text(value: str) -> bool:
    """False for strings SQLite cannot store: JSON "\\ud800" escapes decode to
    lone surrogates, which the TEXT binding refuses with UnicodeEncodeError."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _token_hash(token: bytes) -> bytes:
    return hashlib.sha256(b"lethe-shard-token\n" + token).digest()


def _detail(**fields) -> str:
    """An operator audit row's detail: canonical JSON."""
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _rate_limit_client(ip: str) -> str:
    """Who an IP rate limit counts: the address, but an IPv6 client by its /64.

    One subscriber, VM or container usually holds a whole /64, so counting
    single IPv6 addresses would give one client 2^64 separate limits. An
    IPv4-mapped address counts as its IPv4 address.
    """
    try:
        address = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if address.version == 6:
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


class ShardService:
    def __init__(self, settings: Settings, db: Database, signer: Signer, vault: ShardVault,
                 *, ip_salt: bytes, device_ca: DeviceCA | None = None,
                 release_signer: ReleaseSigner | None = None,
                 activation_key: activation_mod.ActivationKey | None = None,
                 metrics_token: bytes | None = None, audit_keys=None,
                 clock_ms=lambda: int(time.time() * 1000)) -> None:
        self.settings = settings
        self.db = db
        self.signer = signer
        self.vault = vault
        self.device_ca = device_ca
        self.release_signer = release_signer
        self.activation_key = activation_key
        self.metrics_token = metrics_token
        self._crl_signatures: collections.OrderedDict = collections.OrderedDict()
        self._crl_lock = threading.Lock()
        if settings.client_cert_mode != "off" and device_ca is None:
            raise ValueError("client_cert_mode needs a device CA")
        self._ip_salt = ip_salt
        self._now = clock_ms
        self.policy_bundle_hash = hashlib.sha256(json.dumps(
            settings.policy(), sort_keys=True, separators=(",", ":")).encode()).digest()
        # The audit chain is keyed from secrets (epoch 0 from the IP salt, later
        # epochs from `audit rotate-key`), so editing the database without the
        # secrets directory cannot produce a valid chain. Nothing is chained at
        # start: pre-v3 rows only by the explicit `audit backfill`.
        self.audit_chain = AuditChain(audit_keys if audit_keys is not None
                                      else epoch0_key(ip_salt))
        self.anomalies = AnomalyDetector(self)

    # =========================================================================
    # Publication (packer -> server)
    # =========================================================================
    def store(self, body: object, ctx: RequestContext) -> dict:
        """``POST /api/shard/v3/store``: same contract as tools/dev_shard_gate.py.

        The publisher signs the build's mode: ``static`` builds are served only
        by ``/grant``, launch-bound ``kr2`` builds only by ``/release``, sealed
        with the KR2 HKDF domains recorded here. A publication without a mode
        is refused, so the server never has to guess.
        """
        self._rate_limit_ip("store", ctx)
        if isinstance(body, dict) and "mode" not in body:
            raise ApiError(400, "build_mode_required",
                           "publication must name the build's mode (static or kr2); "
                           "update the packer")
        mode = body.get("mode") if isinstance(body, dict) else None
        if not isinstance(body, dict) or set(body) != (
                STORE_FIELDS | STORE_KR2_FIELDS if mode == "kr2" else STORE_FIELDS):
            raise ApiError(400, "malformed_request",
                           "request fields do not match the V3 store contract")
        if mode not in BUILD_MODES:
            raise bad_request("mode must be static or kr2")
        salt_hex = info_hex = None
        if mode == "kr2":
            salt_hex, info_hex = body["kr2_salt_domain"], body["kr2_info_domain"]
            if not _lower_hex(salt_hex, KR2_SALT_DOMAIN_SIZE):
                raise bad_request("kr2_salt_domain must be 20 bytes of lowercase hex")
            if not _lower_hex(info_hex, KR2_INFO_DOMAIN_SIZE):
                raise bad_request("kr2_info_domain must be 34 bytes of lowercase hex")
        build_id, shard_hex = body["build_id"], body["shard"]
        ttl_hours, reason = body["ttl_hours"], body["reason"]
        timestamp, nonce = body["publish_timestamp"], body["publish_nonce"]
        if not is_build_id(build_id):
            raise bad_request("build_id must be 64 lowercase hex characters")
        if not is_build_id(shard_hex):
            raise bad_request("shard must be 32 bytes of lowercase hex")
        if type(ttl_hours) is not int or not 0 <= ttl_hours <= 24 * 3650:
            raise bad_request("ttl_hours is out of range")
        if (not isinstance(reason, str) or not reason or len(reason) > 200
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in reason)
                or not _is_utf8_text(reason)):
            raise bad_request("reason is missing or malformed")
        if type(timestamp) is not int:
            raise bad_request("publish_timestamp must be an integer")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128 or not _is_utf8_text(nonce):
            raise bad_request("publish_nonce is missing or malformed")
        signature_text = body["signature"]
        if not isinstance(signature_text, str) or len(signature_text) > 200:
            raise bad_request("signature is not base64url")
        try:
            signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
        except (ValueError, TypeError):
            raise bad_request("signature is not base64url") from None

        message = publish_message(
            build_id=build_id, shard_hex=shard_hex, mode=mode, ttl_hours=ttl_hours,
            reason=reason, publish_timestamp=timestamp, publish_nonce=nonce,
            kr2_salt_domain_hex=salt_hex, kr2_info_domain_hex=info_hex)
        salt_domain = bytes.fromhex(salt_hex) if salt_hex is not None else None
        info_domain = bytes.fromhex(info_hex) if info_hex is not None else None
        now = self._now()
        with self.db.write() as conn:
            publisher = None
            for row in conn.execute("SELECT publisher_id, product_id, public_key FROM publishers "
                                    "WHERE revoked = 0"):
                try:
                    load_ed25519_public(row["public_key"]).verify(signature, message)
                except (InvalidSignature, ValueError):
                    continue
                publisher = row
                break
            if publisher is None:
                raise ApiError(403, "signature_invalid", "publication signature is invalid")
            if abs(now // 1000 - timestamp) > self.settings.clock_skew_seconds:
                raise ApiError(403, "clock_skew",
                               "publication timestamp is outside the accepted window")
            conn.execute("DELETE FROM publish_nonces WHERE seen_ms < ?",
                         (now - NONCE_RETENTION_MS,))
            if conn.execute("SELECT 1 FROM publish_nonces WHERE nonce = ?", (nonce,)).fetchone():
                raise ApiError(409, "nonce_reused", "publication nonce was already used")
            shard = bytes.fromhex(shard_hex)
            existing = conn.execute("SELECT * FROM builds WHERE build_id = ?",
                                    (build_id,)).fetchone()
            expires = now + ttl_hours * HOUR_MS if ttl_hours else None
            if existing is not None:
                same = hmac.compare_digest(
                    self.vault.open(build_id, existing["shard_sealed"]), shard)
                if not same:
                    raise ApiError(409, "build_conflict", "build_id already has a different shard")
                if existing["product_id"] != publisher["product_id"]:
                    raise ApiError(409, "build_conflict",
                                   "build_id is already published for another product")
                # A row from before modes were recorded (mode NULL) takes the
                # signed mode now; a recorded mode never changes.
                if existing["mode"] is not None and (
                        existing["mode"] != mode
                        or _blob(existing["kr2_salt_domain"]) != salt_domain
                        or _blob(existing["kr2_info_domain"]) != info_domain):
                    raise ApiError(409, "build_conflict",
                                   "build_id is already published with a different mode "
                                   "or KR2 domains")
                conn.execute("UPDATE builds SET expires_ms = ?, reason = ?, mode = ?, "
                             "kr2_salt_domain = ?, kr2_info_domain = ? WHERE build_id = ?",
                             (expires, reason, mode, salt_domain, info_domain, build_id))
            else:
                conn.execute(
                    "INSERT INTO builds(build_id, product_id, publisher_id, shard_sealed, reason, "
                    "published_ms, expires_ms, mode, kr2_salt_domain, kr2_info_domain) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (build_id, publisher["product_id"], publisher["publisher_id"],
                     self.vault.seal(build_id, shard), reason, now, expires,
                     mode, salt_domain, info_domain))
            conn.execute("INSERT INTO publish_nonces(nonce, seen_ms) VALUES (?, ?)", (nonce, now))
            self._audit(conn, ctx, "store", "pass", build_id=build_id,
                        detail=f"publisher={publisher['publisher_id']} mode={mode}")
        return {"ok": True, "build_id": build_id,
                "expires_at": (expires // 1000) if expires else None}

    # =========================================================================
    # Device lifecycle (client -> server)
    # =========================================================================
    def issue(self, body: object, ctx: RequestContext) -> dict:
        with_code = isinstance(body, dict) and "activation_code" in body
        body = _fields(body, {"activation_code" if with_code else "license_id", "hwid_vector",
                              "client_pubkey", "client_build_id", "nonce"}, _ISSUE_OPTIONAL)
        code = code_row = None
        if with_code:
            try:
                parsed, _message, _signature = activation_mod.parse(body["activation_code"])
            except activation_mod.ActivationError as exc:
                raise ApiError(400, "activation_code_invalid", str(exc)) from None
            license_id = parsed.license_id
        else:
            license_id = _uuid(body["license_id"], "license_id")
        vector = hwid_mod.HwidVector.from_json(body["hwid_vector"])
        pubkey = self._device_key(b64d(body["client_pubkey"], 32, "client_pubkey"))
        client_build = b64d(body["client_build_id"], 32, "client_build_id")
        nonce = b64d(body["nonce"], 32, "nonce")
        tls_pubkey = _signed_tls_pubkey(body, "issue", pubkey, nonce)
        # Proof that the caller holds the device key: tls_signature above, or
        # a signature over the whole request. Re-issuing a bound device needs it.
        key_proven = _signed_issue(body, license_id, pubkey, vector, client_build, nonce,
                                   tls_pubkey) or tls_pubkey is not None
        self._rate_limit_ip("issue", ctx)
        # issue:license (new devices) and issue:binding (re-issues) are charged
        # in the transaction below, once the caller's credential has checked
        # out, so requests that only name a license cannot drain them.

        now = self._now()
        # Until the caller proves the license (a verified activation code, or
        # the key of a device bound to it), a refusal is audited without it:
        # anyone could otherwise write rows under any license (red-team R3-S-7).
        license_proven = False
        try:
            if with_code:
                code = self._verify_activation(body["activation_code"])
                license_proven = True
            with self.db.write() as conn:
                self._consume_nonce(conn, b"issue", nonce, now)
                lic = self._active_license(conn, license_id, now)
                if code is not None:
                    code_row = self._redeem_activation(conn, code, now)
                binding = conn.execute(
                    "SELECT * FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                    (license_id, pubkey)).fetchone()
                score = 100
                if binding is not None:
                    if not key_proven:
                        raise ApiError(401, "device_signature_invalid",
                                       "re-issuing a bound device needs a signature by its "
                                       "device key")
                    license_proven = True
                    if binding["status"] != "active":
                        raise ApiError(403, "license_revoked",
                                       f"this device key is {binding['status']} on this "
                                       "license and cannot be re-issued")
                    if code_row is not None and code_row["binding_id"] not in (
                            None, binding["binding_id"]):
                        raise ApiError(403, "activation_code_used",
                                       "the activation code already enrolled another device")
                    tls_pubkey = self._bound_tls_key(ctx, binding, tls_pubkey, now)
                    result = self._score(binding, vector, now)
                    score = result.score
                    if result.band == "fail":
                        raise ApiError(403, "hwid_mismatch",
                                       "hardware does not match this device binding; "
                                       "request a migration")
                    self.anomalies.check_drift(binding, vector, now)
                    self._rate_limit("issue", "binding", str(binding["binding_id"]), conn)
                else:
                    # A bare license UUID only re-issues an existing binding when
                    # activation codes are required; a new device needs the code.
                    if code is None and (self.settings.activation_code_required
                                         or lic["activation_required"]):
                        raise ApiError(403, "activation_code_required",
                                       "this license is activated with an activation code")
                    if code_row is not None and code_row["binding_id"] is not None:
                        raise ApiError(403, "activation_code_used",
                                       "the activation code already enrolled a device; "
                                       "each new device needs its own code")
                    if self._slots_used(conn, license_id) >= lic["max_devices"]:
                        raise ApiError(403, "device_limit_reached",
                                       "the license has no free device slot")
                    self._claim_deregistered_slot(conn, license_id, vector, now)
                    self._rate_limit("issue", "license", license_id, conn)
                response = self._mint(conn, lic, binding, pubkey, vector, now, score,
                                      tls_pubkey=tls_pubkey)
                if code_row is not None and binding is None:
                    conn.execute(
                        "UPDATE activation_codes SET binding_id = (SELECT binding_id FROM "
                        "bindings WHERE license_id = ? AND device_pubkey = ?) WHERE code_id = ?",
                        (license_id, pubkey, code.code_id))
                detail = "client_build=" + client_build.hex()
                if code is not None:
                    detail += f" activation_code={code.code_id}"
                self._audit(conn, ctx, "issue", "pass", license_id=license_id,
                            hwid=vector.hash(), score=score, key_id=response.pop("_key_id"),
                            detail=detail)
                self.anomalies.check_sharing(conn, ctx, license_id, now)
                response["license_id"] = license_id
                return response
        except ApiError as exc:
            if license_proven:
                self._audit_failure(ctx, "issue", exc, license_id=license_id, hwid=vector.hash())
            else:
                self._audit_failure(ctx, "issue", exc, claimed_license=license_id)
            raise

    def rechallenge(self, body: object, ctx: RequestContext) -> dict:
        body = _fields(body, {"rechallenge_token", "hwid_vector", "nonce"},
                       _SIGNED_TLS_FIELDS)
        token = b64d(body["rechallenge_token"], 32, "rechallenge_token",
                     code="rechallenge_token_invalid")
        vector = hwid_mod.HwidVector.from_json(body["hwid_vector"])
        nonce = b64d(body["nonce"], 32, "nonce")
        # The token alone must not mint a certificate on a key of the caller's
        # choosing: the bound device key signs the TLS key (checked below, once
        # the binding is known).
        tls_fields = _tls_binding_fields(body)
        self._rate_limit_ip("rechallenge", ctx)
        now = self._now()
        token_hash = _token_hash(token)
        with self.db.read() as conn:
            row = conn.execute("SELECT binding_id FROM rechallenge_tokens WHERE token_hash = ?",
                               (token_hash,)).fetchone()
        if row is None:
            self._audit_failure(ctx, "rechallenge", ApiError(
                401, "rechallenge_token_invalid", "unknown token"))
            raise ApiError(401, "rechallenge_token_invalid", "rechallenge token is not valid")
        self._rate_limit("rechallenge", "binding", str(row["binding_id"]))
        license_id = None
        try:
            with self.db.write() as conn:
                tok = conn.execute("SELECT * FROM rechallenge_tokens WHERE token_hash = ?",
                                   (token_hash,)).fetchone()
                if tok is None or tok["used_ms"] is not None:
                    raise ApiError(401, "rechallenge_token_invalid",
                                   "rechallenge token is not valid")
                if now >= tok["expires_ms"]:
                    raise ApiError(401, "rechallenge_token_expired",
                                   "rechallenge token has expired; call issue again")
                binding = conn.execute("SELECT * FROM bindings WHERE binding_id = ?",
                                       (tok["binding_id"],)).fetchone()
                license_id = binding["license_id"]
                # The token is the credential here; a certificate, if presented,
                # must still belong to the same device and its TLS key.
                self._check_client_cert(ctx, binding["device_pubkey"], now,
                                        endpoint_requires=False, binding=binding)
                tls_pubkey = _verify_tls_binding(tls_fields, "rechallenge",
                                                 bytes(binding["device_pubkey"]), nonce)
                self._consume_nonce(conn, b"rechallenge", nonce, now)
                lic = self._active_license(conn, license_id, now)
                if binding["status"] != "active":
                    raise ApiError(403, "license_revoked", "this device binding was revoked")
                tls_pubkey = self._bound_tls_key(ctx, binding, tls_pubkey, now)
                result = self._score(binding, vector, now)
                if result.band == "fail":
                    raise ApiError(403, "hwid_mismatch",
                                   "hardware does not match this device binding; "
                                   "request a migration")
                self.anomalies.check_drift(binding, vector, now)
                response = self._mint(conn, lic, binding, binding["device_pubkey"], vector,
                                      now, result.score, tls_pubkey=tls_pubkey)
                self._audit(conn, ctx, "rechallenge", "pass", license_id=license_id,
                            hwid=vector.hash(), score=result.score,
                            key_id=response.pop("_key_id"),
                            detail="drifted=" + ",".join(result.drifted))
                self.anomalies.check_sharing(conn, ctx, license_id, now)
                return response
        except ApiError as exc:
            self._audit_failure(ctx, "rechallenge", exc, license_id=license_id,
                                hwid=vector.hash())
            raise

    def migrate(self, body: object, ctx: RequestContext) -> dict:
        body = _fields(body, {"migration_token", "new_hwid_vector", "client_pubkey", "nonce"},
                       _SIGNED_TLS_FIELDS)
        token = b64d(body["migration_token"], 32, "migration_token",
                     code="migration_token_invalid")
        vector = hwid_mod.HwidVector.from_json(body["new_hwid_vector"])
        pubkey = self._device_key(b64d(body["client_pubkey"], 32, "client_pubkey"))
        nonce = b64d(body["nonce"], 32, "nonce")
        tls_pubkey = _signed_tls_pubkey(body, "migrate", pubkey, nonce)
        self._rate_limit_ip("migrate", ctx)
        now = self._now()
        license_id = None
        try:
            with self.db.write() as conn:
                tok = conn.execute("SELECT * FROM migration_tokens WHERE token_hash = ?",
                                   (_token_hash(token),)).fetchone()
                if tok is None:
                    raise ApiError(401, "migration_token_invalid", "migration token is not valid")
                license_id = tok["license_id"]
                if tok["used_ms"] is not None:
                    raise ApiError(401, "migration_token_used",
                                   "migration token was already used")
                if now >= tok["expires_ms"]:
                    raise ApiError(401, "migration_token_invalid", "migration token has expired")
                self._consume_nonce(conn, b"migrate", nonce, now)
                lic = self._active_license(conn, license_id, now)
                recent = self._migrations_used(conn, license_id, now)
                if recent >= self.settings.migrations_per_year:
                    raise ApiError(403, "migration_rate_exceeded",
                                   "this license has used its migrations for the year")
                if conn.execute("SELECT 1 FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                                (license_id, pubkey)).fetchone():
                    raise bad_request("client_pubkey is already bound; generate a new device key")
                conn.execute("UPDATE migration_tokens SET used_ms = ? WHERE token_hash = ?",
                             (now, tok["token_hash"]))
                if tok["binding_id"] is not None:
                    moved = conn.execute(
                        "UPDATE bindings SET status = 'migrated', updated_ms = ? "
                        "WHERE binding_id = ? AND status = 'active'",
                        (now, tok["binding_id"])).rowcount
                else:
                    moved = conn.execute(
                        "UPDATE bindings SET status = 'migrated', updated_ms = ? "
                        "WHERE license_id = ? AND status = 'active'",
                        (now, license_id)).rowcount
                still_active = conn.execute(
                    "SELECT COUNT(*) FROM bindings WHERE license_id = ? AND status = 'active'",
                    (license_id,)).fetchone()[0]
                if still_active == 0:
                    self._publish_cutoff(conn, license_id, lic["rotation_counter"], "hard",
                                         "migration", now)
                if self._slots_used(conn, license_id) >= lic["max_devices"]:
                    raise ApiError(403, "device_limit_reached",
                                   "the license has no free device slot after migration")
                response = self._mint(conn, lic, None, pubkey, vector, now, 100,
                                      tls_pubkey=tls_pubkey)
                self._audit(conn, ctx, "migrate", "pass", license_id=license_id,
                            hwid=vector.hash(), score=100, key_id=response.pop("_key_id"),
                            detail=f"retired_bindings={moved}")
                self.anomalies.check_sharing(conn, ctx, license_id, now)
                return response
        except ApiError as exc:
            self._audit_failure(ctx, "migrate", exc, license_id=license_id, hwid=vector.hash())
            raise

    def deregister(self, body: object, ctx: RequestContext) -> dict:
        """``POST /api/shard/v3/deregister``: a device gives up its own binding.

        For a broker's ``forget``, or a ``register`` over an existing
        registration: without it the binding stays active after the device
        key is deleted, and keeps its device slot until support acts. It is
        authenticated like a grant (the binding's current envelope, a signature
        by its device key, a fresh nonce and timestamp, and the device's
        certificate on its registered TLS key under mutual TLS); an expired
        time shard may still deregister. The binding is retired (its key is
        listed in the CRL) and its slot is free at once.
        """
        body = _fields(body, {"envelope", "timestamp_ms", "nonce", "signature"})
        raw = b64d(body["envelope"], None, "envelope")
        timestamp = body["timestamp_ms"]
        if type(timestamp) is not int:
            raise bad_request("timestamp_ms must be an integer")
        nonce = b64d(body["nonce"], 32, "nonce")
        signature = b64d(body["signature"], 64, "signature", code="signature_invalid")
        self._rate_limit_ip("deregister", ctx)
        try:
            envelope = env_mod.parse(raw)
        except env_mod.EnvelopeError as exc:
            raise ApiError(400, "signature_invalid", f"envelope is malformed: {exc}") from None
        if not self.signer.verify(envelope.kms_key_id, envelope.signature, envelope.signed_bytes):
            raise ApiError(401, "signature_invalid", "envelope signature is not valid")
        try:
            Ed25519PublicKey.from_public_bytes(envelope.body.device_pubkey).verify(
                signature, deregister_transcript(envelope_sha256=envelope.sha256,
                                                 timestamp_ms=timestamp, nonce=nonce))
        except (InvalidSignature, ValueError):
            raise ApiError(401, "device_signature_invalid",
                           "deregister is not signed by the envelope's device key") from None
        license_id = str(envelope.body.license_id)
        now = self._now()
        try:
            self._check_client_cert(ctx, envelope.body.device_pubkey, now,
                                    endpoint_requires=True, license_id=license_id)
            if abs(now - timestamp) > self.settings.clock_skew_seconds * 1000:
                raise ApiError(403, "clock_skew", "request timestamp is outside the accepted window")
            with self.db.write() as conn:
                binding = conn.execute(
                    "SELECT * FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                    (license_id, envelope.body.device_pubkey)).fetchone()
                if binding is None or binding["status"] != "active":
                    raise ApiError(403, "license_revoked", "this device is not bound")
                if (envelope.body.rotation_counter != binding["current_counter"]
                        or not hmac.compare_digest(envelope.sha256, binding["envelope_hash"])):
                    raise ApiError(403, "license_revoked",
                                   "envelope was superseded by a newer one (replay)")
                self._consume_nonce(conn, b"deregister", nonce, now)
                conn.execute("UPDATE bindings SET status = 'revoked', slot_held = 0, "
                             "updated_ms = ?, deregistered_ms = ? WHERE binding_id = ?",
                             (now, now, binding["binding_id"]))
                conn.execute("UPDATE rechallenge_tokens SET used_ms = ? "
                             "WHERE binding_id = ? AND used_ms IS NULL",
                             (now, binding["binding_id"]))
                # The code that enrolled this device may enrol its replacement
                # (an operator's `device revoke` keeps it bound instead).
                conn.execute("UPDATE activation_codes SET binding_id = NULL WHERE binding_id = ?",
                             (binding["binding_id"],))
                self._audit(conn, ctx, "deregister", "pass", license_id=license_id)
            return {"ok": True}
        except ApiError as exc:
            self._audit_failure(ctx, "deregister", exc, license_id=license_id)
            raise

    def verify(self, body: object, ctx: RequestContext) -> dict:
        body = _fields(body, {"envelope", "hwid_vector_hash", "client_time"})
        raw = b64d(body["envelope"], None, "envelope")
        hwid_hash = b64d(body["hwid_vector_hash"], 32, "hwid_vector_hash")
        client_time = body["client_time"]
        if type(client_time) is not int:
            raise bad_request("client_time must be an integer (unix ms)")
        self._rate_limit_ip("verify", ctx)
        now = self._now()
        policy = b64e(self.policy_bundle_hash)
        if abs(now - client_time) > self.settings.clock_skew_seconds * 1000:
            self._audit_failure(ctx, "verify", ApiError(200, "clock_skew", "clock skew"))
            return {"outcome": "clock_skew", "reason": "client clock is outside the accepted window",
                    "policy_bundle_hash": policy}
        try:
            parsed = env_mod.parse(raw)
        except env_mod.EnvelopeError:
            parsed = None
        # Only a signed envelope names a license: an unsigned one must not
        # charge that license's verify budget or write rows under it
        # (red-team R3-S-6). _assess repeats the check and reports it.
        signed = parsed is not None and self.signer.verify(
            parsed.kms_key_id, parsed.signature, parsed.signed_bytes)
        if parsed is not None:
            self._check_client_cert(ctx, parsed.body.device_pubkey, now, endpoint_requires=True,
                                    license_id=str(parsed.body.license_id) if signed else None)
            if signed:
                self._rate_limit("verify", "license", str(parsed.body.license_id))
        elif self.settings.client_cert_mode == "required" and ctx.client_cert is None:
            raise ApiError(401, "client_certificate_required",
                           "this endpoint requires the device's TLS client certificate")
        with self.db.read() as conn:
            result = self._assess(conn, raw, now)
        response = {"outcome": result.outcome, "policy_bundle_hash": policy}
        if result.outcome == "pass" and result.binding is not None:
            if not hmac.compare_digest(hwid_hash, result.binding["hwid_hash"]):
                response.update(outcome="rechallenge",
                                reason="hardware fingerprint changed since the last binding")
            else:
                response["score"] = int(result.binding["last_score"])
                if result.advise_rechallenge:
                    response["reason"] = result.reason
        elif result.outcome != "pass":
            response["reason"] = result.reason
        license_id = (str(result.envelope.body.license_id)
                      if result.envelope is not None and signed else None)
        with self.db.write() as conn:
            self._audit(conn, ctx, "verify", response["outcome"], license_id=license_id,
                        hwid=hwid_hash, detail=result.reason or None)
        return response

    def grant(self, body: object, ctx: RequestContext) -> dict:
        """``POST /api/shard/v3/grant``: release a build's shard to a bound device."""
        return self._grant(body, ctx, launch_bound=False)

    def release(self, body: object, ctx: RequestContext) -> dict:
        """``POST /api/shard/v3/release``: a launch-bound (KR2) release.

        Same authorization as ``grant``. The shard is sealed to the stub's
        own per-launch P-256 key and signed with the release key the stub was
        packed with, so the broker relays it without ever being able to read it.
        """
        if self.release_signer is None:
            raise ApiError(404, "not_found", "launch-bound releases are not enabled")
        return self._grant(body, ctx, launch_bound=True)

    def _grant(self, body: object, ctx: RequestContext, *, launch_bound: bool) -> dict:
        operation = "release" if launch_bound else "grant"
        body = _fields(body, {"build_id", "envelope", "hwid_vector",
                              "kr2_request" if launch_bound else "recipient_pubkey",
                              "timestamp_ms", "nonce", "signature"},
                       optional=frozenset({"kr2_salt_domain", "kr2_info_domain"})
                       if launch_bound else frozenset())
        build_id = body["build_id"]
        if not is_build_id(build_id):
            raise bad_request("build_id must be 64 lowercase hex characters")
        raw = b64d(body["envelope"], None, "envelope")
        vector = hwid_mod.HwidVector.from_json(body["hwid_vector"])
        recipient = recipient_raw = kr2_request = kr2_request_raw = None
        if launch_bound:
            kr2_request_raw = b64d(body["kr2_request"], None, "kr2_request")
            try:
                kr2_request = kr2_protocol.decode_request(kr2_request_raw)
            except kr2_protocol.ProtocolError as exc:
                raise bad_request(f"kr2_request is malformed: {exc}") from None
            if kr2_request.build_id != bytes.fromhex(build_id):
                raise bad_request("kr2_request is for a different build")
        else:
            recipient_raw = b64d(body["recipient_pubkey"], 32, "recipient_pubkey")
            try:
                recipient = load_x25519_public(recipient_raw)
            except ValueError:
                raise bad_request("recipient_pubkey is not an X25519 key") from None
        timestamp = body["timestamp_ms"]
        if type(timestamp) is not int:
            raise bad_request("timestamp_ms must be an integer")
        nonce = b64d(body["nonce"], 32, "nonce")
        signature = b64d(body["signature"], 64, "signature",
                         code="signature_invalid")
        self._rate_limit_ip("grant", ctx)

        # Every refusal from here on is audited and so counted by failure_burst,
        # authentication failures included; the per-IP limit above bounds the
        # rows one address can add. The license is known, and charged, only
        # once the envelope's server signature has verified.
        license_id = None
        try:
            # Stateless authentication first: server signature on the envelope,
            # then the device's signature over the transcript.
            try:
                envelope = env_mod.parse(raw)
            except env_mod.EnvelopeError as exc:
                raise ApiError(400, "signature_invalid",
                               f"envelope is malformed: {exc}") from None
            if not self.signer.verify(envelope.kms_key_id, envelope.signature,
                                      envelope.signed_bytes):
                raise ApiError(401, "signature_invalid", "envelope signature is not valid")
            license_id = str(envelope.body.license_id)
            if launch_bound:
                transcript = release_transcript(
                    build_id=build_id, envelope_sha256=envelope.sha256,
                    hwid_vector_sha256=vector.hash(),
                    kr2_request_sha256=hashlib.sha256(kr2_request_raw).digest(),
                    timestamp_ms=timestamp, nonce=nonce)
            else:
                transcript = grant_transcript(
                    build_id=build_id, envelope_sha256=envelope.sha256,
                    hwid_vector_sha256=vector.hash(), recipient_pubkey=recipient_raw,
                    timestamp_ms=timestamp, nonce=nonce)
            try:
                Ed25519PublicKey.from_public_bytes(envelope.body.device_pubkey).verify(
                    signature, transcript)
            except (InvalidSignature, ValueError):
                raise ApiError(401, "device_signature_invalid",
                               f"{operation} request is not signed by the envelope's device key"
                               ) from None
            now = self._now()
            self._check_client_cert(ctx, envelope.body.device_pubkey, now,
                                    endpoint_requires=True, license_id=license_id)
            if abs(now - timestamp) > self.settings.clock_skew_seconds * 1000:
                raise ApiError(403, "clock_skew",
                               "request timestamp is outside the accepted window")
            if launch_bound:
                # The KR2 request must name this license and this device, and be fresh.
                if kr2_request.license_id != license_id:
                    raise bad_request("kr2_request is for a different license")
                if kr2_request.device_id != kr2_device_id(envelope.body.device_pubkey):
                    raise bad_request("kr2_request is for a different device")
                if abs(now // 1000 - kr2_request.requested_at) > self.settings.clock_skew_seconds:
                    raise ApiError(403, "clock_skew", "kr2_request.requested_at is not current")
                # The wire format checks only the length and the 0x04 prefix; an
                # off-curve point would fail in sealing, after the vault is opened.
                try:
                    kr2_crypto.load_p256_public_key(kr2_request.client_ephemeral_key)
                except kr2_crypto.KeyReleaseCryptoError:
                    raise bad_request("kr2_request.client_ephemeral_key is not a P-256 "
                                      "public key") from None
                # Brokers relay the per-pack HKDF domains from the launch config.
                # The server seals with the domains the publisher signed at store
                # time; relayed ones must equal them (checked once the build row
                # is loaded) and are otherwise only a consistency check.
                relayed_salt = b64d(body["kr2_salt_domain"], KR2_SALT_DOMAIN_SIZE,
                                    "kr2_salt_domain") if "kr2_salt_domain" in body else None
                relayed_info = b64d(body["kr2_info_domain"], KR2_INFO_DOMAIN_SIZE,
                                    "kr2_info_domain") if "kr2_info_domain" in body else None
            self._rate_limit("grant", "binding",
                             license_id + ":" + envelope.body.device_pubkey.hex())

            with self.db.write() as conn:
                result = self._assess(conn, raw, now)
                if result.outcome == "malformed":
                    raise ApiError(400, result.code, result.reason)
                if result.outcome == "revoked":
                    raise ApiError(403, result.code, result.reason)
                if result.outcome == "rechallenge":
                    raise ApiError(401, result.code, result.reason)
                lic, binding = result.license, result.binding
                self._consume_nonce(conn, operation.encode(), nonce, now)
                scored = self._score(binding, vector, now)
                if scored.band == "fail":
                    raise ApiError(403, "hwid_mismatch",
                                   "hardware does not match this device binding")
                # A grant is held to the same drift budget as a refresh: score 50
                # alone would let another machine borrow this binding.
                self.anomalies.check_drift(binding, vector, now)
                conn.execute("UPDATE bindings SET hwid_last_match = ?, last_score = ?, "
                             "updated_ms = ? WHERE binding_id = ?",
                             (json.dumps(scored.last_match_ms), scored.score, now,
                              binding["binding_id"]))
                build = conn.execute("SELECT * FROM builds WHERE build_id = ?",
                                     (build_id,)).fetchone()
                if build is None:
                    raise ApiError(404, "build_not_found", "unknown build_id")
                if build["product_id"] != lic["product_id"]:
                    raise ApiError(403, "not_entitled", "the license does not cover this build")
                if build["revoked"]:
                    raise ApiError(403, "build_revoked", "this build has been withdrawn")
                if build["expires_ms"] is not None and now >= build["expires_ms"]:
                    raise ApiError(410, "build_expired", "this build's shard has expired")
                # The publisher-signed mode decides the endpoint: /grant would
                # hand a launch-bound build's shard to the broker in plaintext.
                if build["mode"] is None:
                    raise ApiError(403, "build_mode_unknown",
                                   "this build was published without a build mode; "
                                   "republish it or record it with `build set-mode`")
                if build["mode"] != ("kr2" if launch_bound else "static"):
                    raise ApiError(403, "build_mode_mismatch",
                                   "this build is launch-bound; only /release serves it"
                                   if build["mode"] == "kr2" else
                                   "this build is static; only /grant serves it")
                if launch_bound:
                    kr2_salt_domain = bytes(build["kr2_salt_domain"])
                    kr2_info_domain = bytes(build["kr2_info_domain"])
                    if ((relayed_salt is not None and relayed_salt != kr2_salt_domain)
                            or (relayed_info is not None and relayed_info != kr2_info_domain)):
                        raise ApiError(400, "kr2_domain_mismatch",
                                       "kr2_salt_domain or kr2_info_domain is not the one "
                                       "published for this build")
                shard = self.vault.open(build_id, build["shard_sealed"])
                if launch_bound:
                    issued = max(now // 1000, kr2_request.requested_at)
                    response = kr2_crypto.seal_release_share(
                        kr2_request, shard, kr2_crypto.generate_p256_private_key(),
                        self.release_signer.private_key,
                        launch_id=secrets.token_bytes(kr2_protocol.LAUNCH_ID_SIZE),
                        issued_at=issued, expires_at=issued + RELEASE_LIFETIME_SECONDS,
                        salt_domain=kr2_salt_domain, info_domain=kr2_info_domain)
                    sealed_field = {"kr2_response": b64e(kr2_protocol.encode_response(response))}
                else:
                    sealed_field = {"sealed_shard": b64e(
                        seal_grant(shard, recipient, grant_seal_info(transcript)))}
                advise = result.advise_rechallenge or scored.band == "rechallenge" or bool(
                    scored.drifted)
                self._audit(conn, ctx, operation, "pass", license_id=license_id,
                            build_id=build_id, hwid=vector.hash(), score=scored.score,
                            detail="drifted=" + ",".join(scored.drifted) if scored.drifted
                            else None)
                self.anomalies.check_sharing(conn, ctx, license_id, now)
                return {
                    "ok": True,
                    "build_id": build_id,
                    **sealed_field,
                    "expires_at": (build["expires_ms"] // 1000) if build["expires_ms"] else None,
                    "score": scored.score,
                    "rechallenge_advised": advise,
                    "policy_bundle_hash": b64e(self.policy_bundle_hash),
                }
        except ApiError as exc:
            self._audit_failure(ctx, operation, exc, license_id=license_id, build_id=build_id,
                                hwid=vector.hash())
            raise

    def telemetry(self, body: object, ctx: RequestContext) -> dict:
        """``POST /api/shard/v3/telemetry``: opt-in client metrics, device-signed.

        Telemetry feeds operator dashboards and, later, anomaly detection, so it
        is authenticated like a grant: a valid current envelope, a signature by
        its device key over the exact metrics, a fresh nonce and timestamp,
        and the device certificate when mutual TLS is on. Unauthenticated
        clients therefore cannot inject data that would skew those decisions.
        """
        if not self.settings.telemetry_enabled:
            raise ApiError(403, "telemetry_disabled", "this server does not accept telemetry")
        body = _fields(body, {"envelope", "timestamp_ms", "nonce", "metrics", "signature"})
        raw = b64d(body["envelope"], None, "envelope")
        timestamp = body["timestamp_ms"]
        if type(timestamp) is not int:
            raise bad_request("timestamp_ms must be an integer")
        nonce = b64d(body["nonce"], 32, "nonce")
        metrics = validate_metrics(body["metrics"])
        signature = b64d(body["signature"], 64, "signature", code="signature_invalid")
        self._rate_limit_ip("telemetry", ctx)
        try:
            envelope = env_mod.parse(raw)
        except env_mod.EnvelopeError as exc:
            raise ApiError(400, "signature_invalid", f"envelope is malformed: {exc}") from None
        if not self.signer.verify(envelope.kms_key_id, envelope.signature, envelope.signed_bytes):
            raise ApiError(401, "signature_invalid", "envelope signature is not valid")
        transcript = telemetry_transcript(envelope_sha256=envelope.sha256,
                                          timestamp_ms=timestamp, nonce=nonce, metrics=metrics)
        try:
            Ed25519PublicKey.from_public_bytes(envelope.body.device_pubkey).verify(
                signature, transcript)
        except (InvalidSignature, ValueError):
            raise ApiError(401, "device_signature_invalid",
                           "telemetry is not signed by the envelope's device key") from None
        now = self._now()
        self._check_client_cert(ctx, envelope.body.device_pubkey, now, endpoint_requires=True,
                                license_id=str(envelope.body.license_id))
        if abs(now - timestamp) > self.settings.clock_skew_seconds * 1000:
            raise ApiError(403, "clock_skew", "telemetry timestamp is outside the accepted window")
        license_id = str(envelope.body.license_id)
        self._rate_limit("telemetry", "binding",
                         license_id + ":" + envelope.body.device_pubkey.hex())
        with self.db.write() as conn:
            result = self._assess(conn, raw, now)
            if result.outcome == "malformed":
                raise ApiError(400, result.code, result.reason)
            if result.outcome == "revoked":
                raise ApiError(403, result.code, result.reason)
            if result.superseded:
                raise ApiError(403, "license_revoked", result.reason)
            # An expired time shard may still report (that is often why it reports).
            self._consume_nonce(conn, b"telemetry", nonce, now)
            conn.execute("DELETE FROM telemetry WHERE received_ms < ?",
                         (now - self.settings.telemetry_retention_days * DAY_MS,))
            conn.execute(
                "INSERT INTO telemetry(binding_id, license_id, client_ms, received_ms, metrics) "
                "VALUES (?, ?, ?, ?, ?)",
                (result.binding["binding_id"], license_id, timestamp, now,
                 json.dumps(metrics, sort_keys=True)))
        return {"ok": True}

    def telemetry_summary(self, *, license_id: str | None = None,
                          since_ms: int | None = None) -> dict:
        """Aggregates for the operator: counts, latency percentiles, outcome mix."""
        query = "SELECT metrics FROM telemetry WHERE received_ms >= ?"
        params: list = [since_ms if since_ms is not None else self._now() - DAY_MS]
        if license_id:
            query += " AND license_id = ?"
            params.append(license_id)
        numeric: dict[str, list[int]] = {}
        enums: dict[str, dict[str, int]] = {}
        reports = 0
        with self.db.read() as conn:
            for row in conn.execute(query, params):
                reports += 1
                for name, value in json.loads(row["metrics"]).items():
                    if isinstance(value, int):
                        numeric.setdefault(name, []).append(value)
                    else:
                        bucket = enums.setdefault(name, {})
                        bucket[value] = bucket.get(value, 0) + 1

        def pct(values: list[int], p: float) -> int:
            ordered = sorted(values)
            return ordered[min(len(ordered) - 1, int(p * len(ordered)))]
        return {
            "reports": reports,
            "numeric": {name: {"count": len(v), "p50": pct(v, 0.5), "p95": pct(v, 0.95),
                               "p99": pct(v, 0.99), "max": max(v)}
                        for name, v in sorted(numeric.items())},
            "counts": {name: dict(sorted(c.items())) for name, c in sorted(enums.items())},
        }

    def crl(self, license_id: str, ctx: RequestContext) -> dict:
        """A signed revocation statement for one license, safe to serve from a CDN.

        Always answers (a license with no revocations gets cutoff 0, tier
        ``none``), so a cache or proxy cannot hide a revocation by answering
        404. ``issued_at`` is rounded down to a cache bucket so the signed
        bytes, and therefore the ETag, are stable within it; clients refuse
        an entry past ``next_update``.

        The request is unauthenticated and the envelope key may be a KMS key
        whose Sign quota launch-bound releases share, so signing is bounded:
        an entry is signed once per (license, state, bucket) and then served
        from memory, and an ID the server does not know gets one shared entry
        per bucket for :data:`UNKNOWN_LICENSE` (a client refuses it as not its
        own), so random IDs cost no signatures.
        """
        license_id = _uuid(license_id, "license_id")
        self._rate_limit_ip("crl", ctx)
        with self.db.read() as conn:
            known = conn.execute("SELECT 1 FROM licenses WHERE license_id = ?",
                                 (license_id,)).fetchone() is not None
            row = conn.execute("SELECT * FROM crl WHERE license_id = ?",
                               (license_id,)).fetchone() if known else None
            revoked = [r["device_pubkey"] for r in conn.execute(
                "SELECT device_pubkey FROM bindings WHERE license_id = ? "
                "AND status IN ('revoked', 'migrated') ORDER BY binding_id",
                (license_id,))] if known else []
        now_s = self._now() // 1000
        cache = max(1, self.settings.crl_cache_seconds)
        bucket = min(cache, 3600)
        issued = now_s - now_s % bucket
        if not known:
            tier, reason = "none", "unknown_license"
        elif row is None and not revoked:
            tier, reason = "none", "none"
        else:
            tier = row["cutoff_tier"] if row else "hard"
            reason = row["reason"] if row else "device"
        entry = {
            "license_id": license_id if known else UNKNOWN_LICENSE,
            "cutoff_counter": int(row["cutoff_counter"]) if row else 0,
            "cutoff_tier": tier,
            "reason": reason,
            "published_at": int(row["published_ms"]) if row else 0,
            "revoked_device_keys": [b64e(key) for key in revoked],
            "issued_at": issued,
            "next_update": issued + cache,
        }
        key_id, signature = self._crl_signature(crl_message(entry))
        entry["kms_key_id"] = key_id
        entry["signature"] = b64e(signature)
        return entry

    def _crl_signature(self, message: bytes) -> tuple[int, bytes]:
        """Sign a CRL entry once; the same signed bytes are answered from memory.

        The message covers license, state and bucket, so a revocation (a new
        state) or the next bucket signs afresh. Keyed by the active key too,
        so a rotation is not answered with the old key's signature.
        """
        cache_key = (self.signer.status().get("active_signing_key_id"),
                     hashlib.sha256(message).digest())
        with self._crl_lock:
            hit = self._crl_signatures.get(cache_key)
            if hit is not None:
                self._crl_signatures.move_to_end(cache_key)
                return hit
        signed = self.signer.sign(message)
        with self._crl_lock:
            self._crl_signatures[cache_key] = signed
            while len(self._crl_signatures) > CRL_SIGNATURE_CACHE:
                self._crl_signatures.popitem(last=False)
        return signed

    def health(self) -> tuple[int, dict]:
        signer = self.signer.status()
        db_ok = self.db.ping()
        if not db_ok or signer.get("kms_status") == "unreachable":
            status = "unhealthy"
        elif signer.get("key_rotation_due_in_days", 1) <= 0:
            status = "degraded"
        else:
            status = "healthy"
        payload = {"status": status, "protocol": PROTOCOL_VERSION, **signer}
        return (200 if status != "unhealthy" else 503), payload

    # =========================================================================
    # Operator actions (CLI)
    # =========================================================================
    def add_product(self, name: str) -> str:
        product_id = str(uuid.uuid4())
        with self.db.write() as conn:
            conn.execute("INSERT INTO products(product_id, name, created_ms) VALUES (?, ?, ?)",
                         (product_id, name, self._now()))
            self._admin_audit(conn, "product_add",
                              detail=_detail(product_id=product_id, name=name))
        return product_id

    def product_id(self, name_or_id: str) -> str:
        with self.db.read() as conn:
            row = conn.execute("SELECT product_id FROM products WHERE name = ? OR product_id = ?",
                               (name_or_id, name_or_id)).fetchone()
        if row is None:
            raise KeyError(f"no product {name_or_id!r}")
        return row["product_id"]

    def add_publisher(self, product: str, public_key: bytes, label: str) -> int:
        load_ed25519_public(public_key)
        product_id = self.product_id(product)
        with self.db.write() as conn:
            cursor = conn.execute(
                "INSERT INTO publishers(product_id, public_key, label, created_ms) "
                "VALUES (?, ?, ?, ?)", (product_id, public_key, label, self._now()))
            publisher_id = int(cursor.lastrowid)
            self._admin_audit(conn, "publisher_add", detail=_detail(
                publisher_id=publisher_id, product_id=product_id, public_key=public_key.hex(),
                label=label))
            return publisher_id

    def revoke_publisher(self, publisher_id: int) -> None:
        with self.db.write() as conn:
            if not conn.execute("UPDATE publishers SET revoked = 1 WHERE publisher_id = ?",
                                (publisher_id,)).rowcount:
                raise KeyError(f"no publisher {publisher_id}")
            self._admin_audit(conn, "publisher_revoke", detail=_detail(publisher_id=publisher_id))

    def create_license(self, product: str, *, tier: int = 1, max_devices: int = 1,
                       capabilities: int | None = None, validity_days: int | None = None,
                       expires_ms: int | None = None, label: str = "",
                       activation_required: bool = False) -> str:
        if not 0 <= tier <= 255 or not 1 <= max_devices <= 255:
            raise ValueError("tier must be 0-255 and max_devices 1-255")
        if capabilities is not None and not 0 <= capabilities < 2 ** 64:
            raise ValueError("capabilities must fit in 64 bits")
        product_id = self.product_id(product)
        license_id = str(uuid.uuid4())
        with self.db.write() as conn:
            conn.execute(
                "INSERT INTO licenses(license_id, product_id, tier, max_devices, capabilities, "
                "license_version, validity_days, status, label, created_ms, expires_ms, "
                "activation_required) VALUES (?, ?, ?, ?, ?, 1, ?, 'active', ?, ?, ?, ?)",
                (license_id, product_id, tier, max_devices, capabilities,
                 validity_days or self.settings.envelope_validity_days, label, self._now(),
                 expires_ms, int(activation_required)))
            self._admin_audit(conn, "license_create", license_id=license_id)
        return license_id

    def update_license(self, license_id: str, *, tier: int | None = None,
                       max_devices: int | None = None, capabilities: int | None = None,
                       clear_capabilities: bool = False, expires_ms: int | None = None,
                       downgrade: bool = False) -> int:
        """Change a grant; bumps license_version. ``downgrade`` also soft-revokes
        the current envelopes so the reduced grant takes effect within the grace week."""
        now = self._now()
        with self.db.write() as conn:
            lic = conn.execute("SELECT * FROM licenses WHERE license_id = ?",
                               (license_id,)).fetchone()
            if lic is None:
                raise KeyError(f"no license {license_id}")
            if downgrade and lic["status"] != "active":
                # A soft cutoff on a suspended or revoked license could only weaken it.
                raise ValueError(f"--downgrade needs an active license; this one is "
                                 f"{lic['status']}")
            new_caps = None if clear_capabilities else (
                capabilities if capabilities is not None else lic["capabilities"])
            new = {"tier": tier if tier is not None else lic["tier"],
                   "max_devices": max_devices if max_devices is not None else lic["max_devices"],
                   "capabilities": new_caps,
                   "expires_ms": expires_ms if expires_ms is not None else lic["expires_ms"]}
            conn.execute(
                "UPDATE licenses SET tier = ?, max_devices = ?, capabilities = ?, "
                "expires_ms = ?, license_version = license_version + 1 WHERE license_id = ?",
                (new["tier"], new["max_devices"], new["capabilities"], new["expires_ms"],
                 license_id))
            if downgrade and lic["rotation_counter"]:
                self._publish_cutoff(conn, license_id, lic["rotation_counter"], "soft",
                                     "downgrade", now)
            version = int(lic["license_version"]) + 1
            self._admin_audit(conn, "license_update", license_id=license_id, detail=_detail(
                changes={name: [lic[name], value] for name, value in new.items()
                         if value != lic[name]},
                license_version=version, downgrade=bool(downgrade)))
            return version

    def set_license_status(self, license_id: str, status: str, *, tier: str = "hard",
                           reason: str = "admin") -> None:
        if status not in ("active", "suspended", "revoked"):
            raise ValueError("status must be active, suspended or revoked")
        now = self._now()
        with self.db.write() as conn:
            lic = conn.execute("SELECT * FROM licenses WHERE license_id = ?",
                               (license_id,)).fetchone()
            if lic is None:
                raise KeyError(f"no license {license_id}")
            conn.execute("UPDATE licenses SET status = ? WHERE license_id = ?",
                         (status, license_id))
            if status == "revoked":
                self._publish_cutoff(conn, license_id, lic["rotation_counter"], tier, reason, now)
            self._admin_audit(conn, "license_" + status, license_id=license_id,
                              detail=f"tier={tier} reason={reason}" if status == "revoked"
                              else None)

    def revoke_device(self, license_id: str, device_pubkey: bytes) -> bool:
        """Drop one device. Its slot stays occupied until ``release_device_slot``,
        and new devices of the license need an activation code from now on: the
        dropped device knows the license UUID, and the UUID cannot be rotated.
        Returns True if that turned activation codes on for the license."""
        with self.db.write() as conn:
            if not conn.execute(
                    "UPDATE bindings SET status = 'revoked', slot_held = 1, updated_ms = ? "
                    "WHERE license_id = ? AND device_pubkey = ? AND status = 'active'",
                    (self._now(), license_id, device_pubkey)).rowcount:
                raise KeyError("no active binding for that device key")
            required = bool(conn.execute(
                "UPDATE licenses SET activation_required = 1 WHERE license_id = ? "
                "AND activation_required = 0", (license_id,)).rowcount)
            self._admin_audit(conn, "device_revoke", license_id=license_id,
                              detail="activation_required=set" if required else None)
        return required

    def release_device_slot(self, license_id: str, device_pubkey: bytes) -> None:
        """Give a revoked device's slot back to the license (``device release``)."""
        with self.db.write() as conn:
            if not conn.execute(
                    "UPDATE bindings SET slot_held = 0, updated_ms = ? WHERE license_id = ? "
                    "AND device_pubkey = ? AND status = 'revoked' AND slot_held = 1",
                    (self._now(), license_id, device_pubkey)).rowcount:
                raise KeyError("no revoked device holding a slot for that device key")
            self._admin_audit(conn, "device_release", license_id=license_id)

    def create_migration_token(self, license_id: str, *, device_pubkey: bytes | None = None,
                               created_by: str = "operator") -> str:
        now = self._now()
        token = secrets.token_bytes(32)
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM licenses WHERE license_id = ?",
                            (license_id,)).fetchone() is None:
                raise KeyError(f"no license {license_id}")
            binding_id = None
            if device_pubkey is not None:
                row = conn.execute("SELECT binding_id FROM bindings WHERE license_id = ? "
                                   "AND device_pubkey = ? AND status = 'active'",
                                   (license_id, device_pubkey)).fetchone()
                if row is None:
                    raise KeyError("no active binding for that device key")
                binding_id = row["binding_id"]
            conn.execute(
                "INSERT INTO migration_tokens(token_hash, license_id, binding_id, created_ms, "
                "expires_ms, created_by) VALUES (?, ?, ?, ?, ?, ?)",
                (_token_hash(token), license_id, binding_id, now,
                 now + self.settings.migration_token_days * DAY_MS, created_by))
            self._admin_audit(conn, "migration_token", license_id=license_id,
                              detail=f"binding={binding_id}")
        return b64e(token)

    def revoke_build(self, build_id: str) -> None:
        with self.db.write() as conn:
            if not conn.execute("UPDATE builds SET revoked = 1 WHERE build_id = ?",
                                (build_id,)).rowcount:
                raise KeyError(f"no build {build_id}")
            self._admin_audit(conn, "build_revoke", build_id=build_id)

    def set_build_mode(self, build_id: str, mode: str, *,
                       kr2_salt_domain: bytes | None = None,
                       kr2_info_domain: bytes | None = None) -> None:
        """Record the mode of a build published before modes were (schema < 4).

        Until then ``grant`` and ``release`` both refuse it. A recorded mode,
        which the publisher signed, is never changed here.
        """
        if mode not in BUILD_MODES:
            raise ValueError("mode must be static or kr2")
        if mode == "kr2":
            if (not isinstance(kr2_salt_domain, bytes)
                    or len(kr2_salt_domain) != KR2_SALT_DOMAIN_SIZE
                    or not isinstance(kr2_info_domain, bytes)
                    or len(kr2_info_domain) != KR2_INFO_DOMAIN_SIZE):
                raise ValueError("a kr2 build needs its 20-byte KR2 salt domain and 34-byte "
                                 "KR2 info domain (from the build's <exe>.vsg.json)")
        elif kr2_salt_domain is not None or kr2_info_domain is not None:
            raise ValueError("a static build has no KR2 domains")
        with self.db.write() as conn:
            row = conn.execute("SELECT mode FROM builds WHERE build_id = ?",
                               (build_id,)).fetchone()
            if row is None:
                raise KeyError(f"no build {build_id}")
            if row["mode"] is not None:
                raise ValueError(f"build {build_id} already has the signed mode {row['mode']}")
            conn.execute("UPDATE builds SET mode = ?, kr2_salt_domain = ?, kr2_info_domain = ? "
                         "WHERE build_id = ?", (mode, kr2_salt_domain, kr2_info_domain, build_id))
            self._admin_audit(conn, "build_set_mode", build_id=build_id, detail=_detail(mode=mode))

    # -- key and token lifecycle (files, recorded in the audit log) -------------
    # The change runs inside the write transaction, so its row is written only
    # if it succeeds, and a failed row write rolls back with an error.
    def rotate_signing_key(self, *, kms_ref: str | None = None) -> int:
        """``keys rotate``: a new active envelope key, recorded with its id and KMS ref."""
        with self.db.write() as conn:
            key_id = self.signer.rotate(kms_ref=kms_ref)
            self._admin_audit(conn, "signing_key_rotate",
                              detail=_detail(key_id=key_id, kms_ref=kms_ref or None))
        return key_id

    def retire_signing_key(self, key_id: int) -> None:
        """``keys retire``: envelopes signed by ``key_id`` stop verifying."""
        with self.db.write() as conn:
            self.signer.retire(key_id)
            self._admin_audit(conn, "signing_key_retire", detail=_detail(key_id=key_id))

    def replace_metrics_token(self) -> str:
        """``metrics-token``: a new /metrics bearer token (the token is not logged)."""
        from .runtime import create_metrics_token
        with self.db.write() as conn:
            token = create_metrics_token(self.settings.data_dir)
            self._admin_audit(conn, "metrics_token")
        return token

    # -- activation codes -----------------------------------------------------
    def mint_activation_code(self, license_id: str, *, expires_ms: int | None = None,
                             require: bool = False) -> str:
        """Mint a signed activation code for a license (``require`` makes it mandatory)."""
        if self.activation_key is None:
            raise RuntimeError("this deployment has no activation key")
        now = self._now()
        if expires_ms is not None and expires_ms <= now:
            raise ValueError("the activation code would already be expired")
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM licenses WHERE license_id = ?",
                            (license_id,)).fetchone() is None:
                raise KeyError(f"no license {license_id}")
            while True:
                code_id = secrets.randbits(32)
                if code_id and not conn.execute("SELECT 1 FROM activation_codes WHERE "
                                                "code_id = ?", (code_id,)).fetchone():
                    break
            expires_s = -(-expires_ms // 1000) if expires_ms is not None else None
            conn.execute("INSERT INTO activation_codes(code_id, license_id, created_ms, "
                         "expires_ms) VALUES (?, ?, ?, ?)",
                         (code_id, license_id, now,
                          expires_s * 1000 if expires_s is not None else None))
            if require:
                conn.execute("UPDATE licenses SET activation_required = 1 WHERE license_id = ?",
                             (license_id,))
            self._admin_audit(conn, "activation_mint", license_id=license_id,
                              detail=f"code={code_id} expires_s={expires_s}")
        return self.activation_key.mint(license_id, code_id, expires_s)

    def revoke_activation_code(self, code: str) -> None:
        """Revoke a code by its text or its numeric serial."""
        code_id = int(code) if code.isdigit() else activation_mod.parse(code)[0].code_id
        with self.db.write() as conn:
            row = conn.execute("SELECT license_id FROM activation_codes WHERE code_id = ?",
                               (code_id,)).fetchone()
            if row is None:
                raise KeyError(f"no activation code {code_id}")
            conn.execute("UPDATE activation_codes SET revoked = 1 WHERE code_id = ?", (code_id,))
            self._admin_audit(conn, "activation_revoke", license_id=row["license_id"],
                              detail=f"code={code_id}")

    def set_activation_required(self, license_id: str, required: bool) -> None:
        with self.db.write() as conn:
            if not conn.execute("UPDATE licenses SET activation_required = ? "
                                "WHERE license_id = ?", (int(required), license_id)).rowcount:
                raise KeyError(f"no license {license_id}")
            self._admin_audit(conn, "activation_required", license_id=license_id,
                              detail=str(bool(required)).lower())

    def _verify_activation(self, text: str) -> activation_mod.ActivationCode:
        if self.activation_key is None:
            raise ApiError(400, "activation_code_invalid",
                           "this server does not accept activation codes")
        try:
            code = self.activation_key.verify(text)
        except activation_mod.ActivationError as exc:
            raise ApiError(400, "activation_code_invalid", str(exc)) from None
        if code.expires_s is not None and self._now() // 1000 >= code.expires_s:
            raise ApiError(403, "activation_code_expired", "the activation code has expired")
        return code

    def _redeem_activation(self, conn: sqlite3.Connection, code: activation_mod.ActivationCode,
                           now: int) -> sqlite3.Row:
        """The code's database row, which decides: the signed expiry in the code
        is checked too, but a code re-minted with the activation key cannot
        outlive the expiry recorded when it was issued."""
        row = conn.execute("SELECT * FROM activation_codes WHERE code_id = ?",
                           (code.code_id,)).fetchone()
        if row is None or row["license_id"] != code.license_id:
            raise ApiError(400, "activation_code_invalid", "the activation code is unknown")
        if row["revoked"]:
            raise ApiError(403, "activation_code_revoked", "the activation code was revoked")
        if row["expires_ms"] is not None and now >= row["expires_ms"]:
            raise ApiError(403, "activation_code_expired", "the activation code has expired")
        conn.execute("UPDATE activation_codes SET last_used_ms = ? WHERE code_id = ?",
                     (now, code.code_id))
        return row

    # -- audit log --------------------------------------------------------------
    def verify_audit(self, expected_head=None) -> dict:
        """Check the chain on a read-only connection (``expected_head``: an
        ``audit_chain.RecordedHead`` or ``(seq, hash)``)."""
        with self.db.read_only() as conn:
            return self.audit_chain.verify(conn, expected_head=expected_head,
                                           now_ms=self._now())

    def audit_head(self) -> dict:
        """The head to record off the host, for ``audit verify --expect-head``.

        Refused (AuditChainError) when the chain does not verify, so a broken
        chain's head is never recorded as good. Besides seq and hash it carries
        what shows later whether retention could have removed the head row: its
        time and tier, the earliest time the configured retention could compact
        it away (``retained_until_ms``: once every row up to it has expired;
        null for never) and the anchor's seq. All of it comes from one snapshot.
        """
        retention_ms = {tier: int(self.settings.audit_retention_days.get(tier, 0)) * DAY_MS
                        for tier in TIERS}
        with self.db.read_only() as conn:
            report = self.audit_chain.verify(conn, now_ms=self._now())
            if not report["ok"]:
                raise AuditChainError("the audit chain does not verify; no head was exported",
                                      report["errors"])
            head = dict(report["head"])
            head["retained_until_ms"] = self.audit_chain.retained_until(
                conn, head["seq"], retention_ms)
        head["anchor_seq"] = report["anchor_seq"]
        return head

    def backfill_audit(self) -> int:
        """``audit backfill``: chain rows written before schema v3, once, after an
        upgrade. Refused for a log that was ever chained (AuditChainError)."""
        with self.db.write() as conn:
            count = self.audit_chain.backfill(conn)
            if count:
                self._admin_audit(conn, "audit_backfill", detail=_detail(rows=count))
        return count

    def rotate_audit_key(self) -> int:
        """``audit rotate-key``: start the next audit-chain key epoch (a new key in
        ``secrets/``, a chained hand-over row). Refused if the chain does not verify.

        The whole chain is verified on a read-only snapshot, so live requests
        are not held up; the write transaction re-checks the tip and markers.
        """
        with self.db.read_only() as conn:
            epoch = self.audit_chain.handover_epoch(conn)
        with self.db.write() as conn:
            return self.audit_chain.hand_over(conn, {
                "request_id": str(uuid.uuid4()), "client_request_id": None, "license_id": None,
                "operation": "", "build_id": None, "hwid_vector_hash": None, "score": None,
                "outcome": "", "source_ip_hash": None, "user_agent": "",
                "kms_signing_key_id": None, "detail": None, "timestamp_ms": self._now()},
                epoch)

    def erase_personal_data(self, license_id: str) -> dict:
        """GDPR erasure: drop personal data tied to a license, keep the chain verifiable.

        Clears client-IP hashes, user agents and HWID hashes from the
        license's audit rows (their ``pii_hash`` commitments stay), the
        license label, and its telemetry, then records the erasure as its own
        chained ``audit_erase`` row. Device bindings are kept while the license
        exists: they hold the hashed hardware identity the license is enforced
        against, so revoke the license first if the customer is leaving.
        """
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM licenses WHERE license_id = ?",
                            (license_id,)).fetchone() is None:
                raise KeyError(f"no license {license_id}")
            rows = self.audit_chain.erase_license(conn, license_id)
            conn.execute("UPDATE licenses SET label = '' WHERE license_id = ?", (license_id,))
            telemetry = conn.execute("DELETE FROM telemetry WHERE license_id = ?",
                                     (license_id,)).rowcount
            self._audit(conn, RequestContext(request_id=str(uuid.uuid4())), "audit_erase",
                        "pass", license_id=license_id,
                        detail=json.dumps({"audit_rows": rows, "telemetry_rows": telemetry,
                                           "label": True}, sort_keys=True))
        return {"license_id": license_id, "audit_rows": rows, "telemetry_rows": telemetry}

    def prune_audit(self) -> dict:
        """Apply ``audit_retention_days`` tiers; the run is a chained ``audit_prune`` row.

        Refused (AuditChainError, nothing changed) unless the whole chain
        verifies first: pruning and compaction must never launder rows that
        were flagged or deleted behind the server's back. The full check runs
        on a read-only snapshot, so live requests are not held up for it;
        inside the write transaction, compaction re-verifies every row it
        deletes, and only an expired row loses its content to pruning.
        """
        now = self._now()
        cutoffs = {tier: (now - days * DAY_MS if days else None)
                   for tier, days in ((t, int(self.settings.audit_retention_days.get(t, 0)))
                                      for t in TIERS)}
        report = self.verify_audit()
        if not report["ok"]:
            raise AuditChainError("the audit chain does not verify; nothing was pruned",
                                  report["errors"])
        with self.db.write() as conn:
            pruned = self.audit_chain.prune(conn, cutoffs)
            request_id = str(uuid.uuid4())
            self._audit(conn, RequestContext(request_id=request_id), "audit_prune",
                        "pass", detail=json.dumps({"cutoffs": cutoffs, "pruned": pruned},
                                                  sort_keys=True))
            prune_seq = conn.execute("SELECT seq FROM audit WHERE request_id = ?",
                                     (request_id,)).fetchone()["seq"]
            removed = self.audit_chain.compact(conn, prune_seq)
        return {"pruned": pruned, "removed": removed, "cutoffs": cutoffs}

    def _admin_audit(self, conn: sqlite3.Connection, action: str, *,
                     license_id: str | None = None, build_id: str | None = None,
                     detail: str | None = None) -> None:
        self._audit(conn, RequestContext(request_id=str(uuid.uuid4())), "admin", action,
                    license_id=license_id, build_id=build_id, detail=detail)

    # =========================================================================
    # Internals
    # =========================================================================
    def _device_key(self, raw: bytes) -> bytes:
        try:
            load_ed25519_public(raw)
        except ValueError:
            raise bad_request("client_pubkey is not an Ed25519 public key") from None
        return raw

    def _check_client_cert(self, ctx: RequestContext, device_pubkey: bytes, now: int, *,
                           endpoint_requires: bool, license_id: str | None = None,
                           binding: sqlite3.Row | None = None) -> None:
        """Bind the TLS client certificate (mutual TLS) to the request's device key
        and, for a binding that registered a P-256 TLS key, to that key: a copy of
        the Ed25519 device key cannot use a certificate on any other key."""
        mode = self.settings.client_cert_mode
        if mode == "off":
            return
        if ctx.client_cert is None:
            if mode == "required" and endpoint_requires:
                raise ApiError(401, "client_certificate_required",
                               "this endpoint requires the device's TLS client certificate")
            return
        identity = self.device_ca.identity_of(ctx.client_cert, now)
        if identity is None:
            raise ApiError(401, "client_certificate_mismatch",
                           "the TLS client certificate was not issued by this server or expired")
        cert_key, cert_tls = identity
        if not hmac.compare_digest(cert_key, device_pubkey):
            raise ApiError(401, "client_certificate_mismatch",
                           "the TLS client certificate belongs to a different device")
        if binding is None and license_id is not None:
            with self.db.read() as conn:
                binding = conn.execute(
                    "SELECT tls_pubkey FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                    (license_id, device_pubkey)).fetchone()
        bound = binding["tls_pubkey"] if binding is not None else None
        if bound is not None and (cert_tls is None
                                  or not hmac.compare_digest(cert_tls, bytes(bound))):
            raise ApiError(401, "client_certificate_mismatch",
                           "the TLS client certificate is not on the TLS key this device "
                           "registered")

    def _bound_tls_key(self, ctx: RequestContext, binding: sqlite3.Row,
                       requested: bytes | None, now: int) -> bytes | None:
        """The TLS key the re-issued certificate of an existing binding goes on.

        A binding keeps the P-256 TLS key it registered with. The device key
        alone cannot move it (a copy of the Ed25519 seed would otherwise get a
        certificate of its own), nor drop back to an Ed25519-form certificate.
        Moving needs proof of the current key: the request arrives over the
        device's current client certificate, so the TLS handshake was signed
        with it. Otherwise only a migration token moves the device. A binding
        without a recorded key (Ed25519-form certificate, or bound before keys
        were recorded) takes the device-signed key it is offered.
        """
        current = binding["tls_pubkey"]
        if current is None:
            return requested
        current = bytes(current)
        if requested is not None and hmac.compare_digest(requested, current):
            return current
        if requested is not None and ctx.client_cert is not None and self.device_ca is not None:
            identity = self.device_ca.identity_of(ctx.client_cert, now)
            if (identity is not None and identity[1] is not None
                    and hmac.compare_digest(identity[0], bytes(binding["device_pubkey"]))
                    and hmac.compare_digest(identity[1], current)):
                return requested
        raise ApiError(403, "tls_key_mismatch",
                       "this device is bound to another TLS key: send the request over the "
                       "device's current client certificate, or ask the vendor for a "
                       "migration token")

    @staticmethod
    def _slots_used(conn: sqlite3.Connection, license_id: str) -> int:
        """Active bindings, plus revoked ones whose slot the operator has not released."""
        return conn.execute("SELECT COUNT(*) FROM bindings WHERE license_id = ? "
                            "AND (status = 'active' OR slot_held = 1)",
                            (license_id,)).fetchone()[0]

    def _active_license(self, conn: sqlite3.Connection, license_id: str, now: int) -> sqlite3.Row:
        lic = conn.execute("SELECT * FROM licenses WHERE license_id = ?",
                           (license_id,)).fetchone()
        if lic is None:
            raise ApiError(403, "license_not_found", "license_id does not resolve to a grant")
        if lic["status"] != "active":
            raise ApiError(403, "license_revoked", f"license is {lic['status']}")
        if lic["expires_ms"] is not None and now >= lic["expires_ms"]:
            raise ApiError(403, "license_revoked", "license has expired")
        return lic

    def _migrations_used(self, conn: sqlite3.Connection, license_id: str, now: int) -> int:
        """Moves to new hardware in the last year: redeemed migration tokens
        and deregister-then-register moves (_claim_deregistered_slot)."""
        tokens = conn.execute(
            "SELECT COUNT(*) FROM migration_tokens WHERE license_id = ? "
            "AND used_ms IS NOT NULL AND used_ms > ?", (license_id, now - YEAR_MS)).fetchone()[0]
        moves = conn.execute(
            "SELECT COUNT(*) FROM bindings WHERE license_id = ? AND replaced_by_move = 1 "
            "AND replaced_ms > ?", (license_id, now - YEAR_MS)).fetchone()[0]
        return int(tokens) + int(moves)

    def _claim_deregistered_slot(self, conn: sqlite3.Connection, license_id: str,
                                 vector: hwid_mod.HwidVector, now: int) -> None:
        """A new device taking a slot a device gave up (deregister) this year.

        On the same hardware (the deregistered binding still scores it) it
        re-enrols freely: a broker's ``register`` over its own registration.
        On other hardware it is a move and spends the license's yearly
        migration budget, as a migration token does. Without this, deregister
        then register moved a single seat between any number of machines with
        no token and no drift check (red-team R3-S-2). A slot freed by
        ``device revoke`` (support) is not counted.
        """
        freed = conn.execute(
            "SELECT * FROM bindings WHERE license_id = ? AND deregistered_ms > ? "
            "AND replaced_ms IS NULL ORDER BY deregistered_ms DESC",
            (license_id, now - YEAR_MS)).fetchall()
        if not freed:
            return
        for row in freed:
            if self._score(row, vector, now).band != "fail":
                conn.execute("UPDATE bindings SET replaced_ms = ? WHERE binding_id = ?",
                             (now, row["binding_id"]))
                return
        if self._migrations_used(conn, license_id, now) >= self.settings.migrations_per_year:
            raise ApiError(403, "migration_rate_exceeded",
                           "this license has moved to new hardware as often as its yearly "
                           "migrations allow; ask support for a migration token")
        conn.execute("UPDATE bindings SET replaced_ms = ?, replaced_by_move = 1 "
                     "WHERE binding_id = ?", (now, freed[0]["binding_id"]))

    def _score(self, binding: sqlite3.Row, vector: hwid_mod.HwidVector, now: int) -> hwid_mod.Score:
        return hwid_mod.score(
            hwid_mod.HwidVector.from_packed(binding["hwid_vector"]),
            int(binding["hwid_components"]),
            tuple(json.loads(binding["hwid_last_match"])), vector, now)

    def _mint(self, conn: sqlite3.Connection, lic: sqlite3.Row, binding: sqlite3.Row | None,
              pubkey: bytes, vector: hwid_mod.HwidVector, now: int, score: int, *,
              tls_pubkey: bytes | None = None) -> dict:
        counter = int(lic["rotation_counter"]) + 1
        conn.execute("UPDATE licenses SET rotation_counter = ? WHERE license_id = ?",
                     (counter, lic["license_id"]))
        validity = int(lic["validity_days"]) * DAY_MS
        not_after = now + validity
        if lic["expires_ms"] is not None:
            not_after = min(not_after, int(lic["expires_ms"]))
        skew = self.settings.clock_skew_seconds * 1000
        body = env_mod.EnvelopeBody(
            license_id=uuid.UUID(lic["license_id"]), hwid_vector_hash=vector.hash(),
            hwid_components=vector.readable_bitmap(), device_pubkey=pubkey, issued_at_ms=now,
            product_id=uuid.UUID(lic["product_id"]), tier=int(lic["tier"]),
            max_devices=int(lic["max_devices"]), license_version=int(lic["license_version"]),
            not_before_ms=now - skew, not_after_ms=max(not_after, now - skew + 1),
            capabilities=lic["capabilities"], rotation_counter=counter,
            previous_hash=binding["envelope_hash"] if binding is not None else bytes(32))
        key_id, signature = self.signer.sign(body.unsigned_bytes())
        raw = env_mod.assemble(body, key_id, signature)
        envelope_hash = hashlib.sha256(raw).digest()
        last_match = json.dumps([now] * len(hwid_mod.COMPONENTS))
        origin, origin_bitmap, origin_ms = self.anomalies.next_origin(binding, vector, now)
        if binding is None:
            cursor = conn.execute(
                "INSERT INTO bindings(license_id, device_pubkey, hwid_components, hwid_vector, "
                "hwid_last_match, hwid_hash, current_counter, envelope_hash, status, last_score, "
                "created_ms, updated_ms, hwid_origin_vector, hwid_origin_components, "
                "hwid_origin_ms, tls_pubkey) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)",
                (lic["license_id"], pubkey, vector.readable_bitmap(), vector.packed(),
                 last_match, vector.hash(), counter, envelope_hash, score, now, now,
                 origin, origin_bitmap, origin_ms, tls_pubkey))
            binding_id = int(cursor.lastrowid)
        else:
            # tls_pubkey is what _bound_tls_key allowed for this binding.
            binding_id = int(binding["binding_id"])
            conn.execute(
                "UPDATE bindings SET hwid_components = ?, hwid_vector = ?, hwid_last_match = ?, "
                "hwid_hash = ?, current_counter = ?, envelope_hash = ?, last_score = ?, "
                "updated_ms = ?, hwid_origin_vector = ?, hwid_origin_components = ?, "
                "hwid_origin_ms = ?, tls_pubkey = ? WHERE binding_id = ?",
                (vector.readable_bitmap(), vector.packed(), last_match, vector.hash(), counter,
                 envelope_hash, score, now, origin, origin_bitmap, origin_ms, tls_pubkey,
                 binding_id))
        # Only the newest rechallenge token of a binding is usable.
        conn.execute("UPDATE rechallenge_tokens SET used_ms = ? "
                     "WHERE binding_id = ? AND used_ms IS NULL", (now, binding_id))
        conn.execute("DELETE FROM rechallenge_tokens WHERE expires_ms < ?", (now - DAY_MS,))
        token = secrets.token_bytes(32)
        conn.execute("INSERT INTO rechallenge_tokens(token_hash, binding_id, expires_ms) "
                     "VALUES (?, ?, ?)",
                     (_token_hash(token), binding_id,
                      now + self.settings.rechallenge_token_hours * HOUR_MS))
        response = {
            "envelope": b64e(raw),
            "rechallenge_token": b64e(token),
            "policy_bundle_hash": b64e(self.policy_bundle_hash),
            "issued_at": now,
            "_key_id": key_id,
        }
        if self.device_ca is not None:
            response["client_certificate"] = b64e(
                self.device_ca.issue(pubkey, lic["license_id"], now, tls_pubkey=tls_pubkey))
        return response

    def _assess(self, conn: sqlite3.Connection, raw: bytes, now: int) -> Assessment:
        try:
            envelope = env_mod.parse(raw)
        except env_mod.EnvelopeError as exc:
            return Assessment("malformed", f"envelope is malformed: {exc}", "malformed_request")
        if not self.signer.verify(envelope.kms_key_id, envelope.signature, envelope.signed_bytes):
            return Assessment("malformed", "envelope signature is not valid (unknown or "
                              "retired signing key)", "signature_invalid", envelope)
        body = envelope.body
        license_id = str(body.license_id)
        lic = conn.execute("SELECT * FROM licenses WHERE license_id = ?",
                           (license_id,)).fetchone()
        if lic is None:
            return Assessment("revoked", "license is unknown", "license_not_found", envelope)
        binding = conn.execute("SELECT * FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                               (license_id, body.device_pubkey)).fetchone()
        if binding is None:
            return Assessment("revoked", "device is not bound to this license",
                              "license_revoked", envelope, lic)
        crl = conn.execute("SELECT * FROM crl WHERE license_id = ?", (license_id,)).fetchone()
        soft_grace = False
        if crl is not None and body.rotation_counter <= crl["cutoff_counter"]:
            grace_end = crl["published_ms"] + self.settings.crl_soft_grace_days * DAY_MS
            if crl["cutoff_tier"] == "soft" and now < grace_end:
                soft_grace = True
            else:
                return Assessment("revoked", f"envelope revoked ({crl['reason']})",
                                  "license_revoked", envelope, lic, binding)
        if lic["status"] == "suspended":
            return Assessment("revoked", "license is suspended", "license_revoked",
                              envelope, lic, binding)
        if lic["status"] == "revoked" and not soft_grace:
            return Assessment("revoked", "license is revoked", "license_revoked",
                              envelope, lic, binding)
        if lic["expires_ms"] is not None and now >= lic["expires_ms"]:
            return Assessment("revoked", "license has expired", "license_revoked",
                              envelope, lic, binding)
        if binding["status"] != "active":
            return Assessment("revoked", f"device binding is {binding['status']}",
                              "license_revoked", envelope, lic, binding)
        if (body.rotation_counter != binding["current_counter"]
                or not hmac.compare_digest(envelope.sha256, binding["envelope_hash"])):
            # Refused, but the device key is still bound: a newer envelope was
            # minted for it (a lost response, or another holder of the seed
            # re-issuing on this device's TLS key). The remedy is the device's
            # own refresh, and brokers refresh on envelope_expired only, so a
            # terminal license_revoked here would lock the device out.
            return Assessment("rechallenge", "envelope was superseded by a newer one; "
                              "rechallenge or re-issue", "envelope_expired", envelope, lic,
                              binding, superseded=True)
        if not body.not_before_ms <= now < body.not_after_ms:
            return Assessment("rechallenge", "time shard has expired; rechallenge",
                              "envelope_expired", envelope, lic, binding)
        advise, reason = soft_grace, ("license revocation grace period" if soft_grace else "")
        rotation_window = self.settings.time_rotation_days * DAY_MS
        if body.license_version != lic["license_version"]:
            advise, reason = True, "license grant changed; rechallenge to refresh"
        elif body.not_after_ms - now < rotation_window:
            advise, reason = True, "time shard expires soon; rechallenge to renew"
        return Assessment("pass", reason, "", envelope, lic, binding, advise_rechallenge=advise)

    def _publish_cutoff(self, conn: sqlite3.Connection, license_id: str, counter: int,
                        tier: str, reason: str, now: int) -> None:
        if tier not in ("soft", "hard"):
            raise ValueError("tier must be soft or hard")
        existing = conn.execute("SELECT * FROM crl WHERE license_id = ?",
                                (license_id,)).fetchone()
        if existing is not None and existing["cutoff_counter"] >= counter:
            # The same (or a later) cutoff is already published. Never weaken
            # it, and never restart its grace period: a hard cutoff stays as it
            # is, and a soft one only escalates to hard, keeping published_ms.
            if existing["cutoff_tier"] == "hard" or tier == "soft":
                return
            counter, now = existing["cutoff_counter"], existing["published_ms"]
        conn.execute(
            "INSERT INTO crl(license_id, cutoff_counter, cutoff_tier, reason, published_ms) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(license_id) DO UPDATE SET "
            "cutoff_counter = excluded.cutoff_counter, cutoff_tier = excluded.cutoff_tier, "
            "reason = excluded.reason, published_ms = excluded.published_ms",
            (license_id, counter, tier, reason, now))

    def _consume_nonce(self, conn: sqlite3.Connection, scope: bytes, nonce: bytes, now: int) -> None:
        digest = hashlib.sha256(scope + b"\n" + nonce).digest()
        conn.execute("DELETE FROM request_nonces WHERE seen_ms < ?", (now - NONCE_RETENTION_MS,))
        try:
            conn.execute("INSERT INTO request_nonces(nonce_hash, seen_ms) VALUES (?, ?)",
                         (digest, now))
        except sqlite3.IntegrityError:
            raise ApiError(409, "nonce_reused", "request nonce was already used") from None

    def _rate_limit_ip(self, operation: str, ctx: RequestContext) -> None:
        if ctx.ip:
            self._rate_limit(operation, "ip", self._ip_hash(_rate_limit_client(ctx.ip)).hex())

    def _rate_limit(self, operation: str, scope: str, key: str,
                    conn: sqlite3.Connection | None = None) -> None:
        """Charge one request to a bucket: in its own transaction, or in ``conn``'s
        (where a later failure rolls the charge back with everything else)."""
        limit = self.settings.rate_limits.get(f"{operation}:{scope}")
        if not limit:
            return
        now = self._now()
        window = now - now % HOUR_MS
        bucket = f"{operation}:{scope}:{key}"
        with contextlib.nullcontext(conn) if conn is not None else self.db.write() as conn:
            conn.execute("DELETE FROM rate_windows WHERE window_start < ?", (window - HOUR_MS,))
            row = conn.execute("SELECT count FROM rate_windows WHERE bucket = ? AND "
                               "window_start = ?", (bucket, window)).fetchone()
            count = row["count"] if row else 0
            if count >= limit:
                retry = max(1, (window + HOUR_MS - now + 999) // 1000)
                raise ApiError(429, "rate_limit_exceeded",
                               f"{operation} rate limit exceeded", retry_after=retry)
            conn.execute(
                "INSERT INTO rate_windows(bucket, window_start, count) VALUES (?, ?, 1) "
                "ON CONFLICT(bucket, window_start) DO UPDATE SET count = count + 1",
                (bucket, window))

    def _ip_hash(self, ip: str) -> bytes:
        month = time.strftime("%Y-%m", time.gmtime(self._now() / 1000))
        return hmac.new(self._ip_salt, f"{month}\n{ip}".encode(), hashlib.sha256).digest()

    def _audit(self, conn: sqlite3.Connection, ctx: RequestContext, operation: str,
               outcome: str, *, license_id: str | None = None, build_id: str | None = None,
               hwid: bytes | None = None, score: int | None = None, key_id: int | None = None,
               detail: str | None = None) -> None:
        self.audit_chain.append(conn, {
            "request_id": ctx.request_id, "client_request_id": ctx.client_request_id,
            "license_id": license_id, "operation": operation, "build_id": build_id,
            "hwid_vector_hash": hwid, "score": score, "outcome": outcome,
            "source_ip_hash": self._ip_hash(ctx.ip) if ctx.ip else None,
            "user_agent": (ctx.user_agent or "")[:256], "kms_signing_key_id": key_id,
            "detail": detail, "timestamp_ms": self._now()})

    def _audit_failure(self, ctx: RequestContext, operation: str, exc: ApiError,
                       *, claimed_license: str | None = None, **fields) -> None:
        detail = exc.message
        if claimed_license is not None:
            detail = f"claimed license {claimed_license} (not proven): {detail}"
        try:
            with self.db.write() as conn:
                self._audit(conn, ctx, operation, exc.code, detail=detail, **fields)
                now = self._now()
                drift = getattr(exc, "anomaly", None)
                if drift:
                    self.anomalies.record_drift(conn, ctx, drift, now)
                if operation in ("grant", "release"):
                    self.anomalies.check_failures(
                        conn, ctx, fields.get("license_id"),
                        self._ip_hash(ctx.ip) if ctx.ip else None, now)
        except sqlite3.Error as err:          # never mask the request's own error
            print(f"audit write failed for {ctx.request_id}: {err}", file=sys.stderr)
