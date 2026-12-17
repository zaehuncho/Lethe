"""Wire helpers shared by the server and the reference client.

The grant transcript is the one message a device signs with its Ed25519 key.
It commits to the build, the exact envelope, the current HWID vector, the
one-shot HPKE recipient key, a timestamp and a nonce, so a captured grant
request cannot be replayed, redirected to another build, or re-sealed to a key
the attacker holds.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json

from .errors import ApiError

GRANT_DOMAIN = b"lethe-shard-v3-grant\n"
GRANT_SEAL_DOMAIN = b"lethe-shard-v3-grant-seal\n"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: object, size: int | None, name: str, *, code: str = "malformed_request") -> bytes:
    if not isinstance(value, str) or len(value) > 4096:
        raise ApiError(400, code, f"{name} must be a base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError(400, code, f"{name} must be base64") from None
    if size is not None and len(raw) != size:
        raise ApiError(400, code, f"{name} must be {size} bytes")
    return raw


def grant_transcript(*, build_id: str, envelope_sha256: bytes, hwid_vector_sha256: bytes,
                     recipient_pubkey: bytes, timestamp_ms: int, nonce: bytes) -> bytes:
    canonical = {
        "protocol": 1,
        "build_id": build_id,
        "envelope_sha256": envelope_sha256.hex(),
        "hwid_vector_sha256": hwid_vector_sha256.hex(),
        "recipient_pubkey": recipient_pubkey.hex(),
        "timestamp_ms": timestamp_ms,
        "nonce": nonce.hex(),
    }
    return GRANT_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")


RELEASE_DOMAIN = b"lethe-shard-v3-release\n"
RELEASE_LIFETIME_SECONDS = 120     # KR2 caps a release grant at 300 s


def release_transcript(*, build_id: str, envelope_sha256: bytes, hwid_vector_sha256: bytes,
                       kr2_request_sha256: bytes, timestamp_ms: int, nonce: bytes) -> bytes:
    """What the device signs to ask for a launch-bound (KR2) release.

    Same shape as the grant transcript, under its own domain, with the hash of
    the stub's KR2 request in place of an HPKE recipient key.
    """
    canonical = {
        "protocol": 1,
        "build_id": build_id,
        "envelope_sha256": envelope_sha256.hex(),
        "hwid_vector_sha256": hwid_vector_sha256.hex(),
        "kr2_request_sha256": kr2_request_sha256.hex(),
        "timestamp_ms": timestamp_ms,
        "nonce": nonce.hex(),
    }
    return RELEASE_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                       ensure_ascii=True).encode("ascii")


def kr2_device_id(device_pubkey: bytes) -> bytes:
    """The KR2 ``device_id`` for a device: SHA-256 of its raw Ed25519 key."""
    import hashlib
    return hashlib.sha256(b"lethe-kr2-device\n" + device_pubkey).digest()


BUILD_MODES = ("static", "kr2")


def publish_message(*, build_id: str, shard_hex: str, mode: str, ttl_hours: int, reason: str,
                    publish_timestamp: int, publish_nonce: str,
                    kr2_salt_domain_hex: str | None = None,
                    kr2_info_domain_hex: str | None = None) -> bytes:
    """The packer's offline publication transcript (``packer.orchestrator._v3_publish_message``).

    Duplicated so the server image does not need the packer's dependencies;
    ``tests/test_shard_server.py`` pins the two byte-for-byte. Protocol 2 adds
    the build's mode and, for a launch-bound (``kr2``) build, its KR2 HKDF
    domains, so the publisher's signature fixes which endpoint may serve the
    shard and which domains a release is sealed with.
    """
    canonical = {
        "protocol": 2,
        "build_id": build_id,
        "shard": shard_hex,
        "mode": mode,
    }
    if mode == "kr2":
        canonical["kr2_salt_domain"] = kr2_salt_domain_hex
        canonical["kr2_info_domain"] = kr2_info_domain_hex
    canonical.update({
        "ttl_hours": ttl_hours,
        "reason": reason,
        "publish_timestamp": publish_timestamp,
        "publish_nonce": publish_nonce,
    })
    return (b"orion-shard-v3-store-publish\n"
            + json.dumps(canonical, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


TELEMETRY_DOMAIN = b"lethe-shard-v3-telemetry\n"

# Client metrics the server accepts (design §6.2): name -> (min, max) for
# integers, or the allowed values for an enum. Anything else is refused, so a
# client cannot use telemetry as a channel for arbitrary data.
TELEMETRY_METRICS: dict[str, tuple[int, int] | frozenset[str]] = {
    "verify_latency_ms": (0, 600_000),
    "launch_latency_ms": (0, 600_000),
    "hwid_score": (0, 100),
    "crl_freshness_seconds": (0, 100_000_000),
    "rechallenge_reason": frozenset({"none", "hwid_drift", "expired", "grant_changed",
                                     "anomaly", "server_advised"}),
    "launch_outcome": frozenset({"ok", "grant_refused", "network_error", "child_failed"}),
}


def validate_metrics(metrics: object) -> dict:
    if not isinstance(metrics, dict) or not 1 <= len(metrics) <= len(TELEMETRY_METRICS):
        raise ApiError(400, "malformed_request", "metrics must be a non-empty object")
    for name, value in metrics.items():
        rule = TELEMETRY_METRICS.get(name)
        if rule is None:
            raise ApiError(400, "malformed_request", f"unknown metric {name!r}")
        if isinstance(rule, frozenset):
            # Only strings can name an enum value; a list or object would make
            # the set lookup itself raise (unhashable).
            if not isinstance(value, str) or value not in rule:
                raise ApiError(400, "malformed_request", f"metric {name} has an unknown value")
        elif type(value) is not int or not rule[0] <= value <= rule[1]:
            raise ApiError(400, "malformed_request", f"metric {name} is out of range")
    return metrics


def telemetry_transcript(*, envelope_sha256: bytes, timestamp_ms: int, nonce: bytes,
                         metrics: dict) -> bytes:
    canonical = {
        "protocol": 1,
        "envelope_sha256": envelope_sha256.hex(),
        "timestamp_ms": timestamp_ms,
        "nonce": nonce.hex(),
        "metrics": {name: metrics[name] for name in sorted(metrics)},
    }
    return TELEMETRY_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                         ensure_ascii=True).encode("ascii")


CRL_DOMAIN = b"lethe-shard-v3-crl\n"
CRL_FIELDS = frozenset({"license_id", "cutoff_counter", "cutoff_tier", "reason", "published_at",
                        "revoked_device_keys", "issued_at", "next_update"})
# license_id of the one signed entry the server shares, per cache bucket,
# among every license ID it does not know (reason "unknown_license").
UNKNOWN_LICENSE = "00000000-0000-0000-0000-000000000000"


def crl_message(entry: dict) -> bytes:
    """What the envelope signing key signs for a CRL response.

    Every field except ``kms_key_id`` (a lookup hint; a wrong one just fails
    verification) and ``signature``. Ed25519 is deterministic, so the same
    entry in the same cache window is byte-identical, which keeps CDN ETags
    stable.
    """
    if set(entry) - {"kms_key_id", "signature"} != CRL_FIELDS:
        raise ValueError("CRL entry fields do not match the contract")
    canonical = {name: entry[name] for name in sorted(CRL_FIELDS)}
    return CRL_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                   ensure_ascii=True).encode("ascii")


TLS_BINDING_DOMAIN = b"lethe-shard-v3-tls-binding\n"
TLS_PUBKEY_SIZE = 65               # uncompressed SEC1 P-256 point
# X.509 extension carrying the device's raw Ed25519 key in a P-256 client
# certificate. A UUID arc (ITU-T X.667, 2.25.<uuid>) needs no registration;
# the UUID is fa7d3ed3-4c3b-4e1b-9425-0b9a912ea7a1.
DEVICE_KEY_EXTENSION_OID = "2.25.332957310303676094815961787495707748257"


def tls_binding_transcript(*, operation: str, client_pubkey: bytes, tls_pubkey: bytes,
                           nonce: bytes) -> bytes:
    """What a device signs to bind a separate P-256 TLS key to its Ed25519 key.

    TPMs and Schannel cannot use Ed25519 keys, so a native broker keeps its
    TLS client key as a non-exportable P-256 key and asks for a certificate on
    that key instead. ``issue``, ``rechallenge`` and ``migrate`` are not
    otherwise signed, so the binding is: the device key signs the TLS key, the
    operation and the request's one-time nonce. On ``rechallenge`` the
    signature is checked against the binding's device key, so a stolen
    rechallenge token alone cannot get a certificate on another key.
    """
    canonical = {
        "protocol": 1,
        "operation": operation,
        "client_pubkey": client_pubkey.hex(),
        "tls_pubkey": tls_pubkey.hex(),
        "nonce": nonce.hex(),
    }
    return TLS_BINDING_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                           ensure_ascii=True).encode("ascii")


ISSUE_DOMAIN = b"lethe-shard-v3-issue\n"


def issue_transcript(*, license_id: str, client_pubkey: bytes, hwid_vector_sha256: bytes,
                     client_build_id: bytes, nonce: bytes, tls_pubkey: bytes | None) -> bytes:
    """What a device signs (``signature``) to prove it holds ``client_pubkey`` on issue.

    Re-issuing an existing binding needs this proof (or ``tls_signature``,
    which is also made with the device key), so nobody else can re-mint a
    device's credential and supersede its envelope. ``license_id`` is the
    license UUID in canonical lowercase form, also when the request carries
    an activation code; ``tls_pubkey`` is empty when the request has none.
    """
    canonical = {
        "protocol": 1,
        "operation": "issue",
        "license_id": license_id,
        "client_pubkey": client_pubkey.hex(),
        "hwid_vector_sha256": hwid_vector_sha256.hex(),
        "client_build_id": client_build_id.hex(),
        "tls_pubkey": tls_pubkey.hex() if tls_pubkey else "",
        "nonce": nonce.hex(),
    }
    return ISSUE_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")


DEREGISTER_DOMAIN = b"lethe-shard-v3-deregister\n"


def deregister_transcript(*, envelope_sha256: bytes, timestamp_ms: int, nonce: bytes) -> bytes:
    """What a device signs to give up its own binding (and its device slot)."""
    canonical = {
        "protocol": 1,
        "operation": "deregister",
        "envelope_sha256": envelope_sha256.hex(),
        "timestamp_ms": timestamp_ms,
        "nonce": nonce.hex(),
    }
    return DEREGISTER_DOMAIN + json.dumps(canonical, separators=(",", ":"),
                                          ensure_ascii=True).encode("ascii")


def grant_seal_info(transcript: bytes) -> bytes:
    return GRANT_SEAL_DOMAIN + hashlib.sha256(transcript).digest()


def is_build_id(value: object) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))
