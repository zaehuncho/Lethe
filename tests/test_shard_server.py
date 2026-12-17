"""Shard server: contract, lifecycle, and negative-path tests.

Rows of docs/SHARD_V3_COMPLETE_DESIGN.md §5 that are server-side are marked
``# §5 row N``. Most tests drive the WSGI app in-process through the reference
client; ``test_end_to_end_over_pinned_tls`` runs the real HTTPS server with the
packer's own upload client.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import io
import json
import os
import secrets
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packer import launch_config, orchestrator
from shard_server import activation as activation_mod
from shard_server import db as db_mod
from shard_server import envelope as env_mod
from shard_server import hwid as hwid_mod
from shard_server.__main__ import main as cli_main
from shard_server.app import CLIENT_CERT_ENVIRON, ShardApp, serve
from packer import key_release_crypto as kr2_crypto
from packer import key_release_protocol as kr2_protocol
from shard_server.client import (
    ShardClient,
    ShardClientError,
    grant_frame,
    load_key_history,
    raw_public,
    run_launch_bound,
)
from shard_server.db import Database
from shard_server.keys import DeviceCA
from shard_server.protocol import publish_message
from shard_server.runtime import initialize, open_service

HOUR = 3_600_000
DAY = 24 * HOUR
T0 = 1_800_000_000_000


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> int:
        return self.now


def wsgi_transport(app, *, present_certs: bool = True, ip: str = "203.0.113.7"):
    """In-process transport. A client identity becomes the verified peer
    certificate, exactly as ``serve()`` passes it after a TLS handshake."""
    def send(method, path, headers, body, identity=None):
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "REMOTE_ADDR": ip,
            "CONTENT_LENGTH": str(len(body)) if body else "",
            "wsgi.input": io.BytesIO(body or b""),
        }
        if identity is not None and present_certs:
            environ[CLIENT_CERT_ENVIRON] = identity[0]
        for name, value in headers.items():
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, response_headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(response_headers)

        data = b"".join(app(environ, start_response))
        return captured["status"], captured["headers"], data
    return send


def vector(**overrides) -> hwid_mod.HwidVector:
    parts = {"cpu_id": b"\x01" * 32, "mb_uuid": b"\x02" * 16, "os_sid": b"\x03" * 32,
             "drive_serial": b"\x04" * 32, "mac_primary": b"\x05" * 32}
    parts.update(overrides)
    return hwid_mod.HwidVector(tuple(parts[name] for name, *_ in hwid_mod.COMPONENTS))


class Deployment:
    def __init__(self, tmp_path) -> None:
        self.clock = Clock()
        self.data = str(tmp_path / "data")
        initialize(self.data, clock_ms=self.clock)
        self.service = open_service(self.data, clock_ms=self.clock)
        self.app = ShardApp(self.service)
        self.client = ShardClient(wsgi_transport(self.app), clock_ms=self.clock,
                                  envelope_keys=self.service.signer.public_keys())
        self.product = self.service.add_product("orion")
        self.publish_key = Ed25519PrivateKey.generate()
        self.publish_key_path = tmp_path / "publisher.pem"
        self.publish_key_path.write_bytes(self.publish_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        self.service.add_publisher("orion", raw_public(self.publish_key), "test")

    def publish(self, build_id: str | None = None, shard: bytes | None = None, *,
                ttl_hours: int = 0, key_path=None, mode: str = "static",
                launch: launch_config.LaunchConfig | None = None) -> tuple[str, bytes]:
        """Publish a build. ``mode="kr2"`` records ``launch``'s KR2 domains, or
        the placeholder domains a pre-variance stub uses when it is None."""
        build_id = build_id or secrets.token_hex(32)
        shard = shard or secrets.token_bytes(32)
        domains = {}
        if mode == "kr2":
            domains = {
                "kr2_salt_domain": launch.kr2_salt_domain if launch
                else kr2_crypto.HKDF_SALT_DOMAIN,
                "kr2_info_domain": launch.kr2_info_domain if launch
                else kr2_crypto.HKDF_INFO_DOMAIN}
        original = orchestrator.time.time
        orchestrator.time.time = lambda: self.clock.now / 1000
        try:
            body = orchestrator._build_v3_publish_body(
                build_id=build_id, shard=shard, ttl_hours=ttl_hours, reason="release",
                signing_key_pem=str(key_path or self.publish_key_path), mode=mode, **domains)
        finally:
            orchestrator.time.time = original
        status, _h, raw = wsgi_transport(self.app)(
            "POST", "/api/shard/v3/store", {}, json.dumps(body).encode())
        payload = json.loads(raw)
        if status != 200:
            raise ShardClientError(status, payload["code"], payload["error"], None)
        return build_id, shard

    def license(self, **kwargs) -> str:
        return self.service.create_license("orion", **kwargs)

    def device(self, license_id: str, hw: hwid_mod.HwidVector | None = None):
        key = Ed25519PrivateKey.generate()
        credential = self.client.issue(license_id, hw or vector(), key)
        return key, credential


@pytest.fixture
def dep(tmp_path):
    return Deployment(tmp_path)


def code_of(excinfo) -> tuple[int, str]:
    return excinfo.value.status, excinfo.value.code


def dep_now() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# Wire formats
# ---------------------------------------------------------------------------
def test_publish_transcript_matches_packer_byte_for_byte():
    fields = dict(build_id="a" * 64, shard_hex="b" * 64, ttl_hours=5, reason="rélease",
                  publish_timestamp=123, publish_nonce="n" * 20)
    static = dict(fields, mode="static")
    kr2 = dict(fields, mode="kr2", kr2_salt_domain_hex="c" * 40, kr2_info_domain_hex="d" * 68)
    assert publish_message(**static) == orchestrator._v3_publish_message(**static)
    assert publish_message(**kr2) == orchestrator._v3_publish_message(**kr2)
    # The mode, and for kr2 the domains, are part of what the publisher signs.
    assert b'"mode":"static"' in publish_message(**static)
    assert b'"kr2_salt_domain":"' + b"c" * 40 in publish_message(**kr2)
    assert publish_message(**static) != publish_message(**dict(static, mode="kr2"))


def test_envelope_round_trip_and_strict_parsing(dep):
    lic = dep.license(capabilities=0b101)
    _key, cred = dep.device(lic)
    envelope = env_mod.parse(cred.envelope)
    assert envelope.raw[:8] == b"LTHSHARD"
    assert str(envelope.body.license_id) == lic
    assert envelope.body.capabilities == 0b101
    assert envelope.body.rotation_counter == 1
    assert envelope.body.previous_hash == bytes(32)
    assert dep.service.signer.verify(envelope.kms_key_id, envelope.signature,
                                     envelope.signed_bytes)
    for bad in (cred.envelope[:-1], cred.envelope + b"\0", b"X" + cred.envelope[1:]):
        with pytest.raises(env_mod.EnvelopeError):
            env_mod.parse(bad)
    # Any flipped body bit breaks the signature even though it still parses.
    flipped = bytearray(cred.envelope)
    flipped[40] ^= 1
    parsed = env_mod.parse(bytes(flipped))
    assert not dep.service.signer.verify(parsed.kms_key_id, parsed.signature, parsed.signed_bytes)


def test_hwid_scoring_follows_the_design_weights():
    bound = vector()
    full = (0,) * 5
    bitmap = bound.readable_bitmap()
    assert hwid_mod.score(bound, bitmap, full, bound, DAY).score == 100
    mac = vector(mac_primary=b"\x09" * 32)
    assert hwid_mod.score(bound, bitmap, full, mac, DAY).score == 90          # §5 row 9
    # Within the MAC's 24 h grace window the drifted component earns half weight.
    assert hwid_mod.score(bound, bitmap, (HOUR,) * 5, mac, 2 * HOUR).score == 95
    two = vector(os_sid=b"\x09" * 32, mac_primary=b"\x09" * 32)
    assert hwid_mod.score(bound, bitmap, full, two, DAY).band == "rechallenge"  # §5 row 10
    swapped = vector(cpu_id=b"\x09" * 32, mb_uuid=b"\x09" * 16, os_sid=b"\x09" * 32)
    assert hwid_mod.score(bound, bitmap, full, swapped, DAY).band == "fail"
    # A component unreadable at issue never contributes.
    partial = vector(mac_primary=bytes(32))
    assert hwid_mod.score(partial, partial.readable_bitmap(), full, partial, DAY).score == 90


# ---------------------------------------------------------------------------
# Publication (packer contract)
# ---------------------------------------------------------------------------
def test_store_accepts_the_packers_signed_body_and_rejects_abuse(dep, tmp_path):
    build_id, shard = dep.publish()
    # Same build, same shard: idempotent.
    dep.publish(build_id, shard)
    with pytest.raises(ShardClientError) as exc:
        dep.publish(build_id, secrets.token_bytes(32))
    assert code_of(exc) == (409, "build_conflict")

    stranger = tmp_path / "stranger.pem"
    stranger.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    with pytest.raises(ShardClientError) as exc:
        dep.publish(key_path=stranger)
    assert code_of(exc) == (403, "signature_invalid")

    original = orchestrator.time.time
    orchestrator.time.time = lambda: dep.clock.now / 1000 - 3600
    try:
        body = orchestrator._build_v3_publish_body(
            build_id="c" * 64, shard=bytes(32), ttl_hours=0, reason="r",
            signing_key_pem=str(dep.publish_key_path), mode="static")
    finally:
        orchestrator.time.time = original
    send = wsgi_transport(dep.app)
    status, _h, raw = send("POST", "/api/shard/v3/store", {}, json.dumps(body).encode())
    assert (status, json.loads(raw)["code"]) == (403, "clock_skew")

    body = orchestrator._build_v3_publish_body(
        build_id="d" * 64, shard=bytes(32), ttl_hours=0, reason="r",
        signing_key_pem=str(dep.publish_key_path), mode="static")
    dep.clock.now = int(body["publish_timestamp"]) * 1000
    assert send("POST", "/api/shard/v3/store", {}, json.dumps(body).encode())[0] == 200
    status, _h, raw = send("POST", "/api/shard/v3/store", {}, json.dumps(body).encode())
    assert (status, json.loads(raw)["code"]) == (409, "nonce_reused")


def test_stored_shards_are_encrypted_at_rest(dep):
    build_id, shard = dep.publish()
    with dep.service.db.read() as conn:
        blob = conn.execute("SELECT shard_sealed FROM builds WHERE build_id = ?",
                            (build_id,)).fetchone()[0]
    assert shard not in blob and shard.hex().encode() not in blob


# ---------------------------------------------------------------------------
# Issue / grant / verify
# ---------------------------------------------------------------------------
def test_issue_then_grant_releases_the_published_shard(dep):
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    grant = dep.client.grant(build_id, cred, vector(), key)
    assert grant.shard == shard
    assert grant.score == 100 and not grant.rechallenge_advised
    assert dep.client.verify(cred, vector())["outcome"] == "pass"
    with dep.service.db.read() as conn:
        ops = [r[0] for r in conn.execute("SELECT operation FROM audit ORDER BY timestamp_ms")]
    assert {"store", "issue", "grant", "verify"} <= set(ops)


def test_grant_refuses_forged_replayed_and_unentitled_requests(dep):
    build_id, _shard = dep.publish()
    lic = dep.license()
    key, cred = dep.device(lic)

    with pytest.raises(ShardClientError) as exc:                 # not the device's key
        dep.client.grant(build_id, cred, vector(), Ed25519PrivateKey.generate())
    assert code_of(exc) == (401, "device_signature_invalid")

    with pytest.raises(ShardClientError) as exc:                 # unknown build
        dep.client.grant("e" * 64, cred, vector(), key)
    assert code_of(exc) == (404, "build_not_found")

    other = dep.service.add_product("other")
    other_key = Ed25519PrivateKey.generate()
    dep.service.add_publisher(other, raw_public(other_key), "other")
    other_pem = dep.publish_key_path.parent / "other.pem"
    other_pem.write_bytes(other_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    other_build, _ = dep.publish(key_path=other_pem)
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(other_build, cred, vector(), key)
    assert code_of(exc) == (403, "not_entitled")

    # §5 row 3: an exact replay of a signed grant request.
    captured = {}
    send = wsgi_transport(dep.app)

    def recording(method, path, headers, body, identity=None):
        captured["body"] = body
        return send(method, path, headers, body, identity)
    ShardClient(recording, clock_ms=dep.clock).grant(build_id, cred, vector(), key)
    status, _h, raw = send("POST", "/api/shard/v3/grant",
                           {"X-Shard-Protocol": "3.0.0"}, captured["body"])
    assert (status, json.loads(raw)["code"]) == (409, "nonce_reused")


def test_grant_clock_skew_and_expired_or_withdrawn_builds(dep):          # §5 row 8
    build_id, _ = dep.publish(ttl_hours=1)
    key, cred = dep.device(dep.license())
    skewed = ShardClient(wsgi_transport(dep.app), clock_ms=lambda: dep.clock.now - 10 * 60_000)
    with pytest.raises(ShardClientError) as exc:
        skewed.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (403, "clock_skew")
    dep.clock.now += 2 * HOUR
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (410, "build_expired")
    other, _ = dep.publish()
    dep.service.revoke_build(other)
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(other, cred, vector(), key)
    assert code_of(exc) == (403, "build_revoked")


def test_hardware_drift_bands_at_grant(dep):
    build_id, _ = dep.publish()
    key, cred = dep.device(dep.license())
    dep.clock.now += 2 * DAY
    grant = dep.client.grant(build_id, cred, vector(mac_primary=b"\x09" * 32), key)
    assert grant.score == 90 and grant.rechallenge_advised
    grant = dep.client.grant(build_id, cred,
                             vector(os_sid=b"\x09" * 32, mac_primary=b"\x09" * 32), key)
    assert grant.score == 65 and grant.rechallenge_advised
    with pytest.raises(ShardClientError) as exc:                 # another machine
        dep.client.grant(build_id, cred, vector(cpu_id=b"\x09" * 32, mb_uuid=b"\x09" * 16,
                                                os_sid=b"\x09" * 32), key)
    assert code_of(exc) == (403, "hwid_mismatch")


def test_rechallenge_rotates_and_supersedes_the_old_envelope(dep):        # §5 row 3
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    drifted = vector(mac_primary=b"\x09" * 32)
    fresh = dep.client.rechallenge(cred, drifted)
    new = env_mod.parse(fresh.envelope)
    assert new.body.rotation_counter == 2
    assert new.body.previous_hash == env_mod.parse(cred.envelope).sha256
    assert dep.client.grant(build_id, fresh, drifted, key).shard == shard
    # The old envelope is refused. The binding is still active, so the code is
    # the refreshable one (RT-37): only the device's own key can act on it.
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, drifted, key)
    assert code_of(exc) == (401, "envelope_expired") and "superseded" in str(exc.value)
    assert dep.client.verify(cred, drifted)["outcome"] == "rechallenge"
    with pytest.raises(ShardClientError) as exc:                 # tokens are single-use
        dep.client.rechallenge(cred, drifted)
    assert code_of(exc) == (401, "rechallenge_token_invalid")


def test_expired_time_shard_needs_rechallenge_then_reissue(dep):
    build_id, _ = dep.publish()
    key, cred = dep.device(dep.license(validity_days=2))
    dep.clock.now += 3 * DAY
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (401, "envelope_expired")
    with pytest.raises(ShardClientError) as exc:                 # token is 12 h
        dep.client.rechallenge(cred, vector())
    assert code_of(exc) == (401, "rechallenge_token_expired")
    again = dep.client.issue(cred.license_id, vector(), key)     # same device key re-issues
    assert dep.client.grant(build_id, again, vector(), key).score == 100


def test_device_limit_and_multi_device_licenses(dep):
    lic = dep.license()
    dep.device(lic)
    with pytest.raises(ShardClientError) as exc:
        dep.device(lic, vector(cpu_id=b"\x07" * 32))
    assert code_of(exc) == (403, "device_limit_reached")
    two = dep.license(max_devices=2)
    dep.device(two)
    dep.device(two, vector(cpu_id=b"\x07" * 32))


# ---------------------------------------------------------------------------
# Revocation, keys, migration
# ---------------------------------------------------------------------------
def test_hard_and_soft_revocation(dep):                                   # §5 row 11
    build_id, _ = dep.publish()
    hard = dep.license()
    key, cred = dep.device(hard)
    assert dep.client.crl(hard) is None
    dep.service.set_license_status(hard, "revoked", reason="abuse")
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (403, "license_revoked")
    entry = dep.client.crl(hard)
    assert entry["cutoff_counter"] == 1 and entry["cutoff_tier"] == "hard"

    soft = dep.license()
    skey, scred = dep.device(soft)
    dep.service.set_license_status(soft, "revoked", tier="soft")
    assert dep.client.grant(build_id, scred, vector(), skey).rechallenge_advised
    with pytest.raises(ShardClientError) as exc:                 # no new credentials
        dep.client.rechallenge(scred, vector())
    assert code_of(exc) == (403, "license_revoked")
    dep.clock.now += 8 * DAY
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, scred, vector(), skey)
    assert code_of(exc) == (403, "license_revoked")


def test_suspension_is_reversible(dep):
    build_id, _ = dep.publish()
    lic = dep.license()
    key, cred = dep.device(lic)
    dep.service.set_license_status(lic, "suspended")
    with pytest.raises(ShardClientError):
        dep.client.grant(build_id, cred, vector(), key)
    dep.service.set_license_status(lic, "active")
    dep.client.grant(build_id, cred, vector(), key)


def test_retiring_a_signing_key_invalidates_its_envelopes(dep):           # §5 row 13
    build_id, _ = dep.publish()
    key, cred = dep.device(dep.license())
    dep.service.signer.rotate()
    assert dep.client.grant(build_id, cred, vector(), key)        # key history still verifies
    dep.service.signer.retire(1)
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (401, "signature_invalid")
    assert dep.client.verify(cred, vector())["outcome"] == "malformed"
    fresh = dep.client.issue(cred.license_id, vector(), key)
    assert env_mod.parse(fresh.envelope).kms_key_id == 2


def test_migration_tokens_are_single_use_expiring_and_rate_limited(dep):  # §5 rows 17-19
    build_id, shard = dep.publish()
    lic = dep.license()
    old_key, old = dep.device(lic)
    token = dep.service.create_migration_token(lic)
    new_key = Ed25519PrivateKey.generate()
    new_hw = vector(cpu_id=b"\x0a" * 32, mb_uuid=b"\x0a" * 16)
    moved = dep.client.migrate(token, new_hw, new_key)
    assert dep.client.grant(build_id, moved, new_hw, new_key).shard == shard
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, old, vector(), old_key)
    assert code_of(exc) == (403, "license_revoked")
    assert dep.client.crl(lic)["revoked_device_keys"] == [
        base64.b64encode(raw_public(old_key)).decode()]
    with pytest.raises(ShardClientError) as exc:
        dep.client.migrate(token, new_hw, Ed25519PrivateKey.generate())
    assert code_of(exc) == (401, "migration_token_used")

    stale = dep.service.create_migration_token(lic)
    dep.clock.now += 8 * DAY
    with pytest.raises(ShardClientError) as exc:
        dep.client.migrate(stale, new_hw, Ed25519PrivateKey.generate())
    assert code_of(exc) == (401, "migration_token_invalid")

    for _ in range(2):
        dep.clock.now += HOUR
        dep.client.migrate(dep.service.create_migration_token(lic), new_hw,
                           Ed25519PrivateKey.generate())
    with pytest.raises(ShardClientError) as exc:
        dep.client.migrate(dep.service.create_migration_token(lic), new_hw,
                           Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "migration_rate_exceeded")


def test_tier_downgrade_lands_on_next_refresh(dep):                       # §5 row 20
    build_id, _ = dep.publish()
    lic = dep.license(tier=3)
    key, cred = dep.device(lic)
    dep.service.update_license(lic, tier=1, downgrade=True)
    result = dep.client.verify(cred, vector())
    assert result["outcome"] == "pass" and "reason" in result
    fresh = dep.client.rechallenge(cred, vector())
    assert env_mod.parse(fresh.envelope).body.tier == 1
    assert dep.client.grant(build_id, fresh, vector(), key).score == 100
    dep.clock.now += 8 * DAY                                     # old envelope's grace is over
    assert dep.client.verify(cred, vector())["outcome"] == "revoked"


# ---------------------------------------------------------------------------
# HTTP behaviour
# ---------------------------------------------------------------------------
def test_protocol_header_is_enforced(dep):
    send = wsgi_transport(dep.app)
    body = json.dumps({"x": 1}).encode()
    status, headers, raw = send("POST", "/api/shard/v3/issue", {}, body)
    assert (status, json.loads(raw)["code"]) == (400, "protocol_mismatch")
    status, _h, raw = send("POST", "/api/shard/v3/issue", {"X-Shard-Protocol": "4.0.0"}, body)
    assert (status, json.loads(raw)["code"]) == (400, "protocol_mismatch")
    status, headers, raw = send("POST", "/api/shard/v3/issue", {"X-Shard-Protocol": "3.7.1"}, body)
    assert status == 400 and json.loads(raw)["code"] == "malformed_request"
    assert headers["X-Shard-Protocol"] == "3.0.0" and headers["Cache-Control"] == "no-store"
    status, _h, raw = send("GET", "/api/shard/v3/health", {}, None)
    health = json.loads(raw)
    assert status == 200 and health["status"] == "healthy" and health["active_signing_key_id"] == 1


def test_rate_limits_return_retry_after(dep):                            # §5 rows 15-16
    dep.service.settings.rate_limits["issue:license"] = 2
    lic = dep.license(max_devices=5)
    dep.device(lic)
    dep.device(lic, vector(cpu_id=b"\x07" * 32))
    with pytest.raises(ShardClientError) as exc:
        dep.device(lic, vector(cpu_id=b"\x08" * 32))
    assert code_of(exc) == (429, "rate_limit_exceeded")
    assert 0 < exc.value.retry_after <= 3600


def test_concurrent_grants_all_succeed(dep):                             # §5 row 14
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    results, errors = [], []

    def run():
        try:
            results.append(dep.client.grant(build_id, cred, vector(), key).shard)
        except Exception as exc:                                  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=run) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors and results == [shard] * 3


# ---------------------------------------------------------------------------
# Mutual TLS and telemetry
# ---------------------------------------------------------------------------
def test_mutual_tls_binds_the_certificate_to_the_device(dep):
    build_id, shard = dep.publish()
    dep.service.settings.client_cert_mode = "required"
    lic = dep.license(max_devices=2)
    key, cred = dep.device(lic)
    other_key, other = dep.device(lic, vector(cpu_id=b"\x07" * 32))
    assert dep.service.device_ca.device_key_of(cred.client_certificate, dep.clock.now) == \
        raw_public(key)
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    assert dep.client.verify(cred, vector(), key)["outcome"] == "pass"

    no_certs = ShardClient(wsgi_transport(dep.app, present_certs=False), clock_ms=dep.clock)
    for call in (lambda: no_certs.grant(build_id, cred, vector(), key),
                 lambda: no_certs.verify(cred, vector(), key),
                 lambda: no_certs.telemetry(cred, key, {"hwid_score": 100})):
        with pytest.raises(ShardClientError) as exc:
            call()
        assert code_of(exc) == (401, "client_certificate_required")

    # The request is signed by device A but arrives on device B's certificate.
    mixed = dataclasses.replace(cred, client_certificate=other.client_certificate)
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, mixed, vector(), key)
    assert code_of(exc) == (401, "client_certificate_mismatch")

    # Rechallenge is token-authenticated: no certificate needed, a wrong one refused.
    fresh = no_certs.rechallenge(cred, vector())
    with pytest.raises(ShardClientError) as exc:
        dep.client.rechallenge(dataclasses.replace(fresh, client_certificate=other.client_certificate),
                               vector(), key)
    assert code_of(exc) == (401, "client_certificate_mismatch")

    # Certificates expire with their validity window.
    dep.clock.now += 400 * DAY
    assert dep.service.device_ca.device_key_of(cred.client_certificate, dep.clock.now) is None
    del other_key


def test_telemetry_is_device_signed_bounded_and_aggregated(dep):
    lic = dep.license()
    key, cred = dep.device(lic)
    dep.client.telemetry(cred, key, {"launch_latency_ms": 120, "hwid_score": 100,
                                     "rechallenge_reason": "none", "launch_outcome": "ok"})
    dep.client.telemetry(cred, key, {"launch_latency_ms": 480, "launch_outcome": "ok"})
    summary = dep.service.telemetry_summary(license_id=lic)
    assert summary["reports"] == 2
    assert summary["numeric"]["launch_latency_ms"]["max"] == 480
    assert summary["counts"]["launch_outcome"] == {"ok": 2}

    send = wsgi_transport(dep.app)
    headers = {"X-Shard-Protocol": "3.0.0"}

    def post(metrics, signer=key, nonce=None, timestamp=None):
        from shard_server.protocol import telemetry_transcript
        nonce = nonce or secrets.token_bytes(32)
        timestamp = dep.clock.now if timestamp is None else timestamp
        envelope = env_mod.parse(cred.envelope)
        transcript = telemetry_transcript(envelope_sha256=envelope.sha256, timestamp_ms=timestamp,
                                          nonce=nonce, metrics=metrics)
        body = {"envelope": base64.b64encode(cred.envelope).decode(), "timestamp_ms": timestamp,
                "nonce": base64.b64encode(nonce).decode(), "metrics": metrics,
                "signature": base64.b64encode(signer.sign(transcript)).decode()}
        status, _h, raw = send("POST", "/api/shard/v3/telemetry", headers,
                               json.dumps(body).encode())
        return status, json.loads(raw).get("code")

    assert post({"free_text": 1}) == (400, "malformed_request")          # unknown metric
    assert post({"hwid_score": 101}) == (400, "malformed_request")       # out of range
    assert post({"launch_outcome": "pwned"}) == (400, "malformed_request")
    assert post({"hwid_score": 1}, signer=Ed25519PrivateKey.generate()) == (
        401, "device_signature_invalid")                                  # forged
    assert post({"hwid_score": 1}, timestamp=dep.clock.now - HOUR) == (403, "clock_skew")
    nonce = secrets.token_bytes(32)
    assert post({"hwid_score": 1}, nonce=nonce) == (200, None)
    assert post({"hwid_score": 1}, nonce=nonce) == (409, "nonce_reused")  # replay
    dep.service.set_license_status(lic, "revoked")
    assert post({"hwid_score": 1}) == (403, "license_revoked")
    dep.service.settings.telemetry_enabled = False
    assert post({"hwid_score": 1}) == (403, "telemetry_disabled")
    assert dep.service.telemetry_summary(license_id=lic)["reports"] == 3


# ---------------------------------------------------------------------------
# Launch-bound (KR2) release
# ---------------------------------------------------------------------------
class FakeStub:
    """What stub/src/launch_release.c does, in Python, for in-process tests.

    ``launch`` is a varied build's launch config: its own frame magics and
    KR2 domains. Without it the stub is pre-variance (the literals)."""

    def __init__(self, launch: launch_config.LaunchConfig | None = None) -> None:
        self.launch = launch
        self.key = kr2_crypto.generate_p256_private_key()
        self.challenge = secrets.token_bytes(32)
        self.hello = ((launch.hello_magic if launch else b"VSH4") + struct.pack("<HH", 4, 97)
                      + kr2_crypto.public_key_sec1(self.key) + self.challenge)

    def open(self, frame: bytes, release_pubkey, now: int) -> bytes:
        assert frame[:4] == (self.launch.grant_magic if self.launch else b"VSG4")
        _ver, req_len, resp_len = struct.unpack_from("<HHH", frame, 4)
        assert 10 + req_len + resp_len == len(frame)
        request = kr2_protocol.decode_request(frame[10:10 + req_len])
        assert request.challenge == self.challenge
        assert request.client_ephemeral_key == kr2_crypto.public_key_sec1(self.key)
        response = kr2_protocol.decode_response(frame[10 + req_len:])
        domains = ({"salt_domain": self.launch.kr2_salt_domain,
                    "info_domain": self.launch.kr2_info_domain} if self.launch else {})
        return kr2_crypto.open_release_share(request, response, self.key, release_pubkey,
                                             now=now, **domains)


def _varied_launch() -> launch_config.LaunchConfig:
    return launch_config.LaunchConfig(
        mode="kr2", vsg3_magic=secrets.token_bytes(4), hello_magic=secrets.token_bytes(4),
        grant_magic=secrets.token_bytes(4),
        kr2_salt_domain=secrets.token_bytes(launch_config.SALT_DOMAIN_SIZE),
        kr2_info_domain=secrets.token_bytes(launch_config.INFO_DOMAIN_SIZE))


def test_launch_bound_release_uses_the_builds_own_magics_and_domains(dep):
    """A varied build's hello, grant and HKDF domains come from its launch config;
    the publisher signs the domains at store time and the server seals with them."""
    launch = _varied_launch()
    build_id, shard = dep.publish(mode="kr2", launch=launch)
    key, cred = dep.device(dep.license())
    release_pub = dep.service.release_signer.private_key.public_key()
    stub = FakeStub(launch)
    frame = dep.client.release(build_id, cred, vector(), key, stub.hello, launch)
    assert stub.open(frame, release_pub, dep.clock.now // 1000) == shard
    # Sealed under these domains: a stub with the placeholder domains cannot open it.
    placeholder = FakeStub(dataclasses.replace(launch, kr2_salt_domain=kr2_crypto.HKDF_SALT_DOMAIN,
                                               kr2_info_domain=kr2_crypto.HKDF_INFO_DOMAIN))
    placeholder.key, placeholder.challenge = stub.key, stub.challenge
    with pytest.raises(kr2_crypto.KeyReleaseCryptoError):
        placeholder.open(frame, release_pub, dep.clock.now // 1000)
    # Without the config, the client refuses a hello that is not the literal one.
    with pytest.raises(ValueError, match="launch hello"):
        dep.client.release(build_id, cred, vector(), key, FakeStub(launch).hello)


def _release_body(dep, build_id, cred, key, hello, launch, **domains) -> dict:
    """A device-signed /release body that relays ``domains`` (none if omitted).
    The domains are not in the signed transcript, as a relay would find."""
    captured = {}

    def capture(method, path, headers, body, identity=None):
        captured["body"] = json.loads(body)
        return 599, {}, b"{}"
    with pytest.raises(ShardClientError):
        ShardClient(capture, clock_ms=dep.clock).release(build_id, cred, vector(), key,
                                                         hello, launch)
    body = captured["body"]
    for name in ("kr2_salt_domain", "kr2_info_domain"):
        body.pop(name, None)
        if domains.get(name) is not None:
            body[name] = base64.b64encode(domains[name]).decode()
    return body


def test_release_seals_with_the_published_domains_not_relayed_ones(dep):   # RT-50
    """Relayed KR2 domains must equal the ones the publisher signed; a relay or
    sidecar that rewrites them is refused and audited instead of getting a
    ``pass`` for a release the stub will reject. Omitted, the server uses the
    published ones."""
    launch = _varied_launch()
    build_id, shard = dep.publish(mode="kr2", launch=launch)
    key, cred = dep.device(dep.license())
    release_pub = dep.service.release_signer.private_key.public_key()
    headers = {"X-Shard-Protocol": "3.0.0"}
    send = wsgi_transport(dep.app)

    for rewritten in ({"kr2_salt_domain": secrets.token_bytes(20),
                       "kr2_info_domain": launch.kr2_info_domain},
                      {"kr2_salt_domain": launch.kr2_salt_domain,
                       "kr2_info_domain": kr2_crypto.HKDF_INFO_DOMAIN}):
        body = _release_body(dep, build_id, cred, key, FakeStub(launch).hello, launch,
                             **rewritten)
        status, _h, raw = send("POST", "/api/shard/v3/release", headers,
                               json.dumps(body).encode())
        assert (status, json.loads(raw)["code"]) == (400, "kr2_domain_mismatch")
    refused = _ops(dep, operation="release", outcome="kr2_domain_mismatch")
    assert len(refused) == 2 and all(row["build_id"] == build_id for row in refused)
    assert not _ops(dep, operation="release", outcome="pass")

    # Nothing relayed: sealed with the published domains, so the stub opens it.
    stub = FakeStub(launch)
    body = _release_body(dep, build_id, cred, key, stub.hello, launch)
    status, _h, raw = send("POST", "/api/shard/v3/release", headers, json.dumps(body).encode())
    assert status == 200, raw
    frame = grant_frame(base64.b64decode(body["kr2_request"]),
                        base64.b64decode(json.loads(raw)["kr2_response"]), launch.grant_magic)
    assert stub.open(frame, release_pub, dep.clock.now // 1000) == shard


# ---------------------------------------------------------------------------
# Build modes: the publisher signs static or kr2 (RT-3 routes A and C, RT-16)
# ---------------------------------------------------------------------------
def test_grant_refuses_a_launch_bound_build_and_release_a_static_one(dep):
    """/grant on a kr2 build would hand its shard to the broker in plaintext
    (RT-3 route A; RT-16 / route C when a broker loses the sidecar)."""
    bound, _ = dep.publish(mode="kr2")
    static, static_shard = dep.publish()
    key, cred = dep.device(dep.license())

    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(bound, cred, vector(), key)
    assert code_of(exc) == (403, "build_mode_mismatch")
    assert "only /release" in exc.value.message
    with pytest.raises(ShardClientError) as exc:
        dep.client.release(static, cred, vector(), key, FakeStub().hello)
    assert code_of(exc) == (403, "build_mode_mismatch")
    assert "only /grant" in exc.value.message

    for operation, build_id in (("grant", bound), ("release", static)):
        rows = _ops(dep, operation=operation, build_id=build_id)
        assert [row["outcome"] for row in rows] == ["build_mode_mismatch"]
    # A refusal consumed nothing: the right endpoint still works for each.
    assert dep.client.grant(static, cred, vector(), key).shard == static_shard
    assert dep.client.release(bound, cred, vector(), key, FakeStub().hello)


def test_store_requires_a_signed_mode(dep):
    send = wsgi_transport(dep.app)

    def store(body):
        status, _h, raw = send("POST", "/api/shard/v3/store", {}, json.dumps(body).encode())
        return status, json.loads(raw).get("code")

    def body(**fields):
        original = orchestrator.time.time
        orchestrator.time.time = lambda: dep.clock.now / 1000
        try:
            return orchestrator._build_v3_publish_body(
                build_id=fields.pop("build_id", secrets.token_hex(32)),
                shard=secrets.token_bytes(32), ttl_hours=0, reason="r",
                signing_key_pem=str(dep.publish_key_path), **fields)
        finally:
            orchestrator.time.time = original

    old = body(mode="static")                       # an old packer sends no mode
    del old["mode"]
    assert store(old) == (400, "build_mode_required")
    kr2 = body(mode="kr2", kr2_salt_domain=bytes(20), kr2_info_domain=bytes(34))
    assert store({k: v for k, v in kr2.items() if k != "kr2_info_domain"}) == \
        (400, "malformed_request")
    assert store(dict(body(mode="static"), kr2_salt_domain="00" * 20,
                      kr2_info_domain="00" * 34)) == (400, "malformed_request")
    assert store(dict(body(mode="static"), mode="vsg3")) == (400, "malformed_request")
    # The mode is signed: flipping it, or a domain, breaks the signature.
    assert store(dict(body(mode="kr2", kr2_salt_domain=bytes(20), kr2_info_domain=bytes(34)),
                      mode="static", kr2_salt_domain=None, kr2_info_domain=None)
                 ) == (400, "malformed_request")
    flipped = body(mode="static")
    flipped.update(mode="kr2", kr2_salt_domain="00" * 20, kr2_info_domain="00" * 34)
    assert store(flipped) == (403, "signature_invalid")
    assert store(dict(kr2, kr2_salt_domain="11" * 20)) == (403, "signature_invalid")
    # The packer refuses to build a body without a usable mode.
    with pytest.raises(ValueError, match="build mode"):
        body(mode="")
    with pytest.raises(ValueError, match="kr2"):
        body(mode="kr2")

    assert store(kr2) == (200, None)
    with dep.service.db.read() as conn:
        row = conn.execute("SELECT mode, kr2_salt_domain, kr2_info_domain FROM builds "
                           "WHERE build_id = ?", (kr2["build_id"],)).fetchone()
    assert tuple(row) == ("kr2", bytes(20), bytes(34))
    assert _ops(dep, operation="store", build_id=kr2["build_id"])[0]["detail"].endswith(
        "mode=kr2")


def test_a_published_mode_never_changes(dep):
    build_id, shard = dep.publish(mode="kr2")
    dep.publish(build_id, shard, mode="kr2")                  # idempotent
    with pytest.raises(ShardClientError) as exc:
        dep.publish(build_id, shard)
    assert code_of(exc) == (409, "build_conflict")
    with pytest.raises(ShardClientError) as exc:
        dep.publish(build_id, shard, mode="kr2", launch=_varied_launch())
    assert code_of(exc) == (409, "build_conflict")
    with pytest.raises(ValueError, match="already has the signed mode"):
        dep.service.set_build_mode(build_id, "static")


def test_builds_published_before_modes_are_refused_until_recorded(dep, tmp_path, capsys):
    """Schema v3 rows have no mode: neither endpoint guesses."""
    static, static_shard = dep.publish()
    bound, bound_shard = dep.publish(mode="kr2")
    other, _ = dep.publish()
    with dep.service.db.write() as conn:
        conn.execute("UPDATE builds SET mode = NULL, kr2_salt_domain = NULL, "
                     "kr2_info_domain = NULL")
    key, cred = dep.device(dep.license())
    for call in (lambda b: dep.client.grant(b, cred, vector(), key),
                 lambda b: dep.client.release(b, cred, vector(), key, FakeStub().hello)):
        for build_id in (static, bound):
            with pytest.raises(ShardClientError) as exc:
                call(build_id)
            assert code_of(exc) == (403, "build_mode_unknown")
    assert len(_ops(dep, outcome="build_mode_unknown")) == 4

    # The operator records the mode (audited) ...
    assert cli_main(["--data", dep.data, "build", "set-mode", static, "static"]) == 0
    with pytest.raises(SystemExit, match="KR2 salt domain"):
        cli_main(["--data", dep.data, "build", "set-mode", bound, "kr2"])
    assert cli_main(["--data", dep.data, "build", "set-mode", bound, "kr2",
                     "--kr2-salt-domain", kr2_crypto.HKDF_SALT_DOMAIN.hex(),
                     "--kr2-info-domain", kr2_crypto.HKDF_INFO_DOMAIN.hex()]) == 0
    assert {row["detail"] for row in _ops(dep, operation="admin", outcome="build_set_mode")} \
        == {'{"mode":"static"}', '{"mode":"kr2"}'}
    assert dep.client.grant(static, cred, vector(), key).shard == static_shard
    stub = FakeStub()
    frame = dep.client.release(bound, cred, vector(), key, stub.hello)
    assert stub.open(frame, dep.service.release_signer.private_key.public_key(),
                     dep.clock.now // 1000) == bound_shard
    # ... or the publisher republishes it, which signs the mode.
    with dep.service.db.read() as conn:
        sealed = conn.execute("SELECT shard_sealed FROM builds WHERE build_id = ?",
                              (other,)).fetchone()[0]
    dep.publish(other, dep.service.vault.open(other, sealed))
    capsys.readouterr()
    assert cli_main(["--data", dep.data, "build", "list"]) == 0
    modes = {row["build_id"]: row["mode"]
             for row in map(json.loads, capsys.readouterr().out.splitlines())}
    assert modes == {static: "static", bound: "kr2", other: "static"}


def test_schema_v3_databases_gain_build_modes(tmp_path):
    path = str(tmp_path / "v3.db")
    db = Database(path)
    db.initialize()
    with db.write() as conn:
        for column in ("mode", "kr2_salt_domain", "kr2_info_domain"):
            conn.execute(f"ALTER TABLE builds DROP COLUMN {column}")
        conn.execute("INSERT INTO products(product_id, name, created_ms) VALUES ('p', 'p', 0)")
        conn.execute("INSERT INTO publishers(product_id, public_key, label, created_ms) "
                     "VALUES ('p', x'00', 'l', 0)")
        conn.execute("INSERT INTO builds(build_id, product_id, publisher_id, shard_sealed, "
                     "reason, published_ms) VALUES ('b', 'p', 1, x'00', 'r', 0)")
        conn.execute("UPDATE meta SET value = '3' WHERE key = 'schema_version'")
    db.initialize()
    with db.read() as conn:
        assert conn.execute("SELECT value FROM meta WHERE key = 'schema_version'"
                            ).fetchone()[0] == str(db_mod.SCHEMA_VERSION) == "4"
        row = conn.execute("SELECT mode, kr2_salt_domain, kr2_info_domain FROM builds"
                           ).fetchone()
        assert tuple(row) == (None, None, None)
    with db.write() as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE builds SET mode = 'vsg3'")


def test_launch_bound_release_is_sealed_to_the_stub(dep):
    build_id, shard = dep.publish(mode="kr2")
    lic = dep.license(max_devices=2)
    key, cred = dep.device(lic)
    release_pub = dep.service.release_signer.private_key.public_key()
    stub = FakeStub()
    frame = dep.client.release(build_id, cred, vector(), key, stub.hello)
    assert shard not in frame                                 # the broker never sees it
    assert stub.open(frame, release_pub, dep.clock.now // 1000) == shard

    # A captured frame is useless to any other launch (other ephemeral key).
    with pytest.raises(AssertionError):
        FakeStub().open(frame, release_pub, dep.clock.now // 1000)
    # It is also dead after its lifetime.
    with pytest.raises(kr2_crypto.KeyReleaseCryptoError):
        stub.open(frame, release_pub, dep.clock.now // 1000 + 121)
    # A release signed by anything but the baked key is refused.
    forged = kr2_crypto.generate_p256_private_key().public_key()
    with pytest.raises(kr2_crypto.KeyReleaseCryptoError):
        stub.open(frame, forged, dep.clock.now // 1000)

    # The server ties the KR2 request to the envelope's own license and device.
    other_key, other = dep.device(lic, vector(cpu_id=b"\x07" * 32))
    with pytest.raises(ShardClientError) as exc:
        dep.client.release(build_id, other, vector(), key, FakeStub().hello)
    assert code_of(exc)[0] == 401                         # signed by the wrong device
    assert dep.client.release(build_id, other, vector(cpu_id=b"\x07" * 32), other_key,
                              FakeStub().hello)
    with pytest.raises(ShardClientError) as exc:
        dep.client.release(secrets.token_hex(32), cred, vector(), key, FakeStub().hello)
    assert code_of(exc) == (404, "build_not_found")
    with pytest.raises(ValueError):
        dep.client.release(build_id, cred, vector(), key, stub.hello[:-1])


def test_launch_bound_release_requires_a_release_key(dep):
    build_id, _ = dep.publish()
    key, cred = dep.device(dep.license())
    dep.service.release_signer = None
    with pytest.raises(ShardClientError) as exc:
        dep.client.release(build_id, cred, vector(), key, FakeStub().hello)
    assert code_of(exc) == (404, "not_found")


def test_schema_v1_databases_upgrade_in_place(tmp_path):
    path = str(tmp_path / "old.db")
    db = Database(path)
    db.initialize()
    with db.write() as conn:
        conn.execute("DROP TABLE telemetry")
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    db.initialize()
    with db.read() as conn:
        assert conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0] \
            == str(db_mod.SCHEMA_VERSION)
        conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()
        conn.execute("SELECT seq, row_hash FROM audit").fetchall()


def test_end_to_end_over_pinned_tls(tmp_path, monkeypatch):
    """The real HTTPS server, the packer's own upload client, the reference client."""
    data = str(tmp_path / "deploy")
    assert cli_main(["--data", data, "init", "--hostname", "localhost"]) == 0
    service = open_service(data)
    service.settings.host, service.settings.port = "127.0.0.1", 0
    server = serve(ShardApp(service), "127.0.0.1", 0,
                   tls_cert=service.settings.tls_cert, tls_key=service.settings.tls_key,
                   device_ca=service.settings.device_ca_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"https://localhost:{server.server_address[1]}"
        ca = str(tmp_path / "deploy" / "tls" / "ca.pem")
        publisher = Ed25519PrivateKey.generate()
        pem = tmp_path / "release.pem"
        pem.write_bytes(publisher.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        service.add_product("orion")
        service.add_publisher("orion", raw_public(publisher), "release")
        build_id, shard = secrets.token_hex(32), secrets.token_bytes(32)
        result = orchestrator._upload_shard(
            shard, build_id=build_id, url=url, signing_key_pem=str(pem), reason="ci",
            mode="static", allow_unpinned_host=True, pin_pem=ca)
        assert result["ok"] and result["build_id"] == build_id

        assert service.settings.client_cert_mode == "required"   # init --hostname turns it on
        client = ShardClient.connect(url, pin_pem=ca)
        assert client.health()["status"] == "healthy"
        lic = service.create_license("orion", max_devices=2)
        key = Ed25519PrivateKey.generate()
        cred = client.issue(lic, vector(), key)
        assert cred.client_certificate
        assert client.grant(build_id, cred, vector(), key).shard == shard   # mutual TLS
        client.telemetry(cred, key, {"launch_latency_ms": 42, "launch_outcome": "ok"})

        # Without its certificate the same, otherwise valid, device is refused.
        bare = dataclasses.replace(cred, client_certificate=b"")
        with pytest.raises(ShardClientError) as exc:
            client.grant(build_id, bare, vector(), key)
        assert code_of(exc) == (401, "client_certificate_required")
        # Another registered device's certificate does not stand in for this one.
        other_key = Ed25519PrivateKey.generate()
        other_cred = client.issue(lic, vector(cpu_id=b"\x07" * 32), other_key)
        swapped = dataclasses.replace(cred, client_certificate=other_cred.client_certificate)
        with pytest.raises(ShardClientError) as exc:
            client.grant(build_id, swapped, vector(), other_key)
        assert exc.value.code in ("device_signature_invalid", "client_certificate_mismatch")

        # A certificate from any other CA fails the TLS handshake itself.
        rogue_key = Ed25519PrivateKey.generate()
        rogue_ca = DeviceCA.open_or_create(str(tmp_path / "rogue-keys"), str(tmp_path / "rogue"),
                                           create=True)
        rogue = dataclasses.replace(
            cred, client_certificate=rogue_ca.issue(raw_public(key), lic, dep_now()))
        with pytest.raises((ssl.SSLError, OSError, urllib.error.URLError)):
            client.grant(build_id, rogue, vector(), key)
        del rogue_key

        # TLS 1.2 is refused: the server speaks TLS 1.3 only.
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy.maximum_version = ssl.TLSVersion.TLSv1_2
        legacy.load_verify_locations(cafile=ca)
        with pytest.raises((ssl.SSLError, OSError)):
            with socket.create_connection(("127.0.0.1", server.server_address[1]), 5) as raw:
                with legacy.wrap_socket(raw, server_hostname="localhost") as tls:
                    tls.sendall(b"GET /api/shard/v3/health HTTP/1.0\r\n\r\n")
                    tls.recv(1)

        # A client that pins a different CA refuses to talk to this server.
        other = tmp_path / "other"
        cli_main(["--data", str(other), "init", "--hostname", "localhost"])
        with pytest.raises(Exception):
            ShardClient.connect(url, pin_pem=str(other / "tls" / "ca.pem")).health()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_pack_publish_grant_and_launch(tmp_path, monkeypatch):
    """Opt-in: LETHE_NATIVE_STUB_PATH + LETHE_NATIVE_SAMPLE_EXE.

    Packs a real EXE against this server, then runs it with a shard obtained
    through a device-signed grant: the full production path minus the broker's
    native implementation.
    """
    stub, sample = (os.environ.get("LETHE_NATIVE_STUB_PATH"),
                    os.environ.get("LETHE_NATIVE_SAMPLE_EXE"))
    if not (stub and sample and os.path.isfile(stub) and os.path.isfile(sample)):
        pytest.skip("LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE are required")
    data = str(tmp_path / "deploy")
    cli_main(["--data", data, "init", "--hostname", "localhost"])
    service = open_service(data)
    server = serve(ShardApp(service), "127.0.0.1", 0,
                   tls_cert=service.settings.tls_cert, tls_key=service.settings.tls_key,
                   device_ca=service.settings.device_ca_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"https://localhost:{server.server_address[1]}"
        ca = str(tmp_path / "deploy" / "tls" / "ca.pem")
        release = Ed25519PrivateKey.generate()
        pem = tmp_path / "release.pem"
        pem.write_bytes(release.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        service.add_product("sample")
        service.add_publisher("sample", raw_public(release), "release")
        monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")
        packed = tmp_path / "sample.sharded.exe"
        result = orchestrator.pack_file(sample, orchestrator.PackOptions(
            output_path=str(packed), stub_path=stub, server_shard=True, shard_url=url,
            shard_publish_signing_key_pem=str(pem), shard_reason="native e2e",
            allow_unpinned_host=True, shard_pin_pem=ca))
        assert result.ok, result.error

        client = ShardClient.connect(url, pin_pem=ca)
        key = Ed25519PrivateKey.generate()
        credential = client.issue(service.create_license("sample"), vector(), key)
        grant = client.grant(orchestrator._pe_content_id(str(packed)), credential, vector(), key)
        expected = subprocess.run([sample], capture_output=True, timeout=30)
        bare = subprocess.run([str(packed)], input=b"", capture_output=True, timeout=30)
        assert bare.returncode != expected.returncode or bare.stdout != expected.stdout
        static = launch_config.load(str(packed))
        assert static is not None and static.mode == "static"
        assert not list(tmp_path.glob("*.pending*"))          # nothing left from staging
        frame = static.vsg3_magic + struct.pack("<HH", 3, 32) + grant.shard
        legacy = b"VSG3" + struct.pack("<HH", 3, 32) + grant.shard
        refused = subprocess.run([str(packed)], input=legacy, capture_output=True, timeout=30)
        assert refused.returncode != expected.returncode or refused.stdout != expected.stdout
        launched = subprocess.run([str(packed)], input=frame, capture_output=True, timeout=30,
                                  cwd=str(tmp_path))
        assert (launched.returncode, launched.stdout) == (expected.returncode, expected.stdout)

        # Launch-bound build of the same EXE: per-launch KR2 release over stdio.
        release_pem = tmp_path / "release-pub.pem"
        release_pem.write_bytes(service.release_signer.public_pem())
        bound = tmp_path / "sample.bound.exe"
        result = orchestrator.pack_file(sample, orchestrator.PackOptions(
            output_path=str(bound), stub_path=stub, server_shard=True, shard_url=url,
            shard_publish_signing_key_pem=str(pem), shard_reason="native e2e kr2",
            allow_unpinned_host=True, shard_pin_pem=ca,
            shard_release_pubkey_pem=str(release_pem)))
        assert result.ok, result.error
        bound_id = orchestrator._pe_content_id(str(bound))
        launch = launch_config.load(str(bound))
        assert launch is not None and launch.launch_bound

        def fetch(hello):
            return client.release(bound_id, credential, vector(), key, hello, launch)

        code, out = run_launch_bound([str(bound)], fetch, cwd=str(tmp_path), timeout=30)
        assert (code, out) == (expected.returncode, expected.stdout)
        # The static VSG3 frame no longer opens it, and neither does a replayed release.
        refused = subprocess.run([str(bound)], input=frame, capture_output=True, timeout=30)
        assert refused.returncode != expected.returncode or refused.stdout != expected.stdout
        captured = {}

        def capture(hello):
            captured["frame"] = client.release(bound_id, credential, vector(), key, hello,
                                               launch)
            return captured["frame"]

        run_launch_bound([str(bound)], capture, cwd=str(tmp_path), timeout=30)
        code, out = run_launch_bound([str(bound)], lambda _hello: captured["frame"],
                                     cwd=str(tmp_path), timeout=30)
        assert (code, out) != (expected.returncode, expected.stdout)
    finally:
        server.shutdown()
        server.server_close()


def test_cli_manages_products_licenses_and_tokens(tmp_path, capsys):
    data = str(tmp_path / "cli")
    assert cli_main(["--data", data, "init"]) == 0
    assert cli_main(["--data", data, "product", "add", "orion"]) == 0
    key_pem = tmp_path / "pub.pem"
    key_pem.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert cli_main(["--data", data, "publisher", "add", "--product", "orion",
                     "--public-key", str(key_pem)]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "license", "create", "--product", "orion",
                     "--max-devices", "2", "--expires", "2030-01-01"]) == 0
    license_id = capsys.readouterr().out.strip()
    uuid.UUID(license_id)
    assert cli_main(["--data", data, "migration-token", license_id]) == 0
    assert len(base64.b64decode(capsys.readouterr().out.strip())) == 32
    assert cli_main(["--data", data, "keys", "rotate"]) == 0
    assert cli_main(["--data", data, "keys", "export-public"]) == 0
    exported = json.loads(capsys.readouterr().out.split("\n", 2)[-1])
    assert exported["active"] == 2 and set(exported["keys"]) == {"1", "2"}
    assert cli_main(["--data", data, "license", "revoke", license_id, "--soft"]) == 0
    with pytest.raises(FileExistsError):
        cli_main(["--data", data, "init"])


# ---------------------------------------------------------------------------
# Hardening: activation codes, anomaly detection, audit chain, signed CRL, metrics
# ---------------------------------------------------------------------------
def _ops(dep, **where) -> list[sqlite3.Row]:
    query, params = "SELECT * FROM audit", []
    if where:
        query += " WHERE " + " AND ".join(f"{k} = ?" for k in where)
        params = list(where.values())
    with dep.service.db.read() as conn:
        return conn.execute(query + " ORDER BY seq", params).fetchall()


def _anomalies(dep, kind=None) -> list[sqlite3.Row]:
    with dep.service.db.read() as conn:
        rows = conn.execute("SELECT * FROM anomalies ORDER BY anomaly_id").fetchall()
    return [r for r in rows if kind is None or r["kind"] == kind]


def test_activation_codes_are_signed_typeable_and_checksummed(dep):
    lic = dep.license()
    code = dep.service.mint_activation_code(lic)
    assert code.startswith("LTH1-") and set(code[5:]) <= set(activation_mod.ALPHABET + "-")
    assert all(len(group) <= 5 for group in code.split("-"))
    parsed = dep.service.activation_key.verify(code)
    assert parsed.license_id == lic and parsed.expires_s is None
    # Case, spacing and the Crockford look-alikes do not matter.
    sloppy = code.lower().replace("-", " ").replace("0", "o").replace("1", "l")
    assert dep.service.activation_key.verify(sloppy) == parsed
    # One mistyped character is caught by the checksum before any crypto.
    index = 12
    swapped = "Z" if code[index] != "Z" else "Y"
    with pytest.raises(activation_mod.ActivationError, match="typo"):
        activation_mod.parse(code[:index] + swapped + code[index + 1:])
    # A code minted by another deployment's key does not verify here.
    other = activation_mod.ActivationKey(Ed25519PrivateKey.generate(),
                                         Ed25519PrivateKey.generate().public_key())
    with pytest.raises(activation_mod.ActivationError, match="not issued"):
        dep.service.activation_key.verify(other.mint(lic, 7))
    with pytest.raises(activation_mod.ActivationError):
        activation_mod.parse("LTH1-ABCDE")
    assert not activation_mod.looks_like_code(lic)


def test_issue_with_activation_codes(dep):
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=3, activation_required=True)
    with pytest.raises(ShardClientError) as exc:                 # bare UUID, new device
        dep.device(lic)
    assert code_of(exc) == (403, "activation_code_required")
    code = dep.service.mint_activation_code(lic)
    key = Ed25519PrivateKey.generate()
    cred = dep.client.issue(code, vector(), key)
    assert cred.license_id == lic
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    # The same device re-issues with the bare UUID (e.g. after its token expired).
    assert dep.client.issue(lic, vector(), key).license_id == lic
    issued = [r for r in _ops(dep, operation="issue", outcome="pass")]
    assert any("activation_code=" in (r["detail"] or "") for r in issued)

    dep.service.revoke_activation_code(code)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(code, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "activation_code_revoked")
    short = dep.service.mint_activation_code(lic, expires_ms=dep.clock.now + DAY)
    dep.clock.now += 2 * DAY
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(short, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "activation_code_expired")
    forged = activation_mod.ActivationKey(Ed25519PrivateKey.generate(),
                                          Ed25519PrivateKey.generate().public_key()).mint(lic, 1)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(forged, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())
    assert code_of(exc) == (400, "activation_code_invalid")

    # Licenses that do not require codes keep the bare-UUID path, unless the
    # deployment makes codes mandatory.
    plain = dep.license()
    dep.device(plain)
    dep.service.settings.activation_code_required = True
    with pytest.raises(ShardClientError) as exc:
        dep.device(dep.license())
    assert code_of(exc) == (403, "activation_code_required")


def test_hwid_slow_drift_is_refused_and_needs_migration(dep):
    build_id, shard = dep.publish()
    lic = dep.license()
    key, cred = dep.device(lic)
    # One component at a time: each step alone scores well against the last vector.
    steps = [dict(mac_primary=b"\x09" * 32),                                  # +10
             dict(mac_primary=b"\x09" * 32, drive_serial=b"\x09" * 32)]       # +15 = 25
    for overrides in steps:
        cred = dep.client.rechallenge(cred, vector(**overrides))
    walked = vector(mac_primary=b"\x09" * 32, drive_serial=b"\x09" * 32, mb_uuid=b"\x09" * 16)
    with pytest.raises(ShardClientError) as exc:                 # cumulative 55 > 40
        dep.client.rechallenge(cred, walked)
    assert code_of(exc) == (403, "hwid_drift_exceeded")
    flags = _anomalies(dep, "hwid_drift")
    assert len(flags) == 1 and flags[0]["action"] == "refused"
    assert json.loads(flags[0]["detail"])["changed_weight"] == 55
    assert [r["outcome"] for r in _ops(dep, operation="anomaly")] == ["hwid_drift"]
    assert _ops(dep, operation="rechallenge", outcome="hwid_drift_exceeded")
    # Re-issuing with the same device key is refused the same way.
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(lic, walked, key)
    assert code_of(exc) == (403, "hwid_drift_exceeded")
    # The sanctioned path: a support-issued migration token, on a new device key.
    new_key = Ed25519PrivateKey.generate()
    moved = dep.client.migrate(dep.service.create_migration_token(lic), walked, new_key)
    assert dep.client.grant(build_id, moved, walked, new_key).shard == shard


def test_hwid_drift_origin_rebases_after_its_window(dep):
    lic = dep.license()
    key, _cred = dep.device(lic)
    dep.clock.now += 91 * DAY                                    # past drift_window_days
    changed = vector(mb_uuid=b"\x09" * 16, mac_primary=b"\x09" * 32)   # 40: within budget
    dep.client.issue(lic, changed, key)                          # score 60: allowed, rebased
    with dep.service.db.read() as conn:
        row = conn.execute("SELECT * FROM bindings WHERE license_id = ?", (lic,)).fetchone()
    # The new window starts now, from the vector the binding held when it began.
    assert row["hwid_origin_ms"] == dep.clock.now
    assert row["hwid_origin_vector"] == vector().packed()
    # Slow, genuine upgrades keep working: one more component a window later.
    dep.clock.now += 91 * DAY
    later = vector(mb_uuid=b"\x09" * 16, mac_primary=b"\x09" * 32, drive_serial=b"\x09" * 32)
    dep.client.issue(lic, later, key)
    with dep.service.db.read() as conn:
        row = conn.execute("SELECT * FROM bindings WHERE license_id = ?", (lic,)).fetchone()
    assert row["hwid_origin_vector"] == changed.packed()
    assert not _anomalies(dep, "hwid_drift")


def test_license_sharing_is_flagged_and_can_auto_suspend(dep):
    build_id, _ = dep.publish()
    dep.service.settings.anomaly["sharing_max_ip_hashes"] = 2
    lic = dep.license()
    key, cred = dep.device(lic)                                   # from 203.0.113.7
    for octet in (1, 2, 3):
        client = ShardClient(wsgi_transport(dep.app, ip=f"198.51.100.{octet}"),
                             clock_ms=dep.clock)
        client.grant(build_id, cred, vector(), key)
    flags = _anomalies(dep, "license_sharing")
    assert len(flags) == 1                                        # once per window
    assert flags[0]["action"] == "flagged" and flags[0]["license_id"] == lic
    assert json.loads(flags[0]["detail"])["distinct_ip_hashes"] == 3
    anomaly_rows = _ops(dep, operation="anomaly", outcome="license_sharing")
    assert len(anomaly_rows) == 1 and anomaly_rows[0]["source_ip_hash"] is None
    with dep.service.db.read() as conn:
        assert conn.execute("SELECT status FROM licenses WHERE license_id = ?",
                            (lic,)).fetchone()[0] == "active"

    dep.service.settings.anomaly["auto_suspend"] = True
    shared = dep.license()
    skey, scred = dep.device(shared)
    for octet in (4, 5):
        ShardClient(wsgi_transport(dep.app, ip=f"198.51.100.{octet}"),
                    clock_ms=dep.clock).grant(build_id, scred, vector(), skey)
    assert _anomalies(dep, "license_sharing")[-1]["action"] == "suspended"
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, scred, vector(), skey)
    assert code_of(exc) == (403, "license_revoked")
    dep.service.set_license_status(shared, "active")              # reversible


def test_distinct_hwids_count_as_sharing(dep):
    dep.service.settings.anomaly["sharing_hwid_slack"] = 0
    lic = dep.license(max_devices=1)
    key, cred = dep.device(lic)
    dep.client.rechallenge(cred, vector(mac_primary=b"\x09" * 32))
    assert _anomalies(dep, "license_sharing")
    assert json.loads(_anomalies(dep)[0]["detail"])["distinct_hwids"] == 2


def test_failed_grant_bursts_are_flagged(dep):
    dep.service.settings.anomaly["failure_burst_max"] = 3
    key, cred = dep.device(dep.license())
    for _ in range(5):
        with pytest.raises(ShardClientError):
            dep.client.grant("e" * 64, cred, vector(), key)
    kinds = sorted(r["kind"] for r in _anomalies(dep))
    assert kinds == ["failure_burst", "failure_burst_ip"]
    assert json.loads(_anomalies(dep, "failure_burst")[0]["detail"])["failures"] == 4
    # The CLI-side scan finds nothing new in the same window.
    assert dep.service.anomalies.scan(since_ms=dep.clock.now - HOUR) == []


def test_anomaly_scan_flags_history(dep):
    build_id, _ = dep.publish()
    lic = dep.license()
    key, cred = dep.device(lic)
    for octet in (1, 2):
        ShardClient(wsgi_transport(dep.app, ip=f"198.51.100.{octet}"),
                    clock_ms=dep.clock).grant(build_id, cred, vector(), key)
    assert not _anomalies(dep)
    dep.service.settings.anomaly["sharing_max_ip_hashes"] = 1   # tighten, then rescan
    flags = dep.service.anomalies.scan(since_ms=dep.clock.now - HOUR)
    assert [f["kind"] for f in flags] == ["license_sharing"]
    dep.service.settings.anomaly["enabled"] = False
    assert dep.service.anomalies.scan(since_ms=dep.clock.now - HOUR) == []


def _activity(dep):
    build_id, _ = dep.publish()
    lic = dep.license(label="ACME Corp")
    key, cred = dep.device(lic)
    dep.client.grant(build_id, cred, vector(), key)
    with pytest.raises(ShardClientError):
        dep.client.grant("e" * 64, cred, vector(), key)
    dep.client.telemetry(cred, key, {"launch_outcome": "ok"})
    return build_id, lic, key, cred


def _verify_copy(dep, tmp_path, *statements) -> dict:
    """Run tampering SQL on a copy of the deployment database, then verify it."""
    path = str(tmp_path / f"copy-{secrets.token_hex(4)}.db")
    source = sqlite3.connect(dep.service.db.path)
    target = sqlite3.connect(path)
    source.backup(target)
    source.close()
    for sql, *params in statements:
        target.execute(sql, params[0] if params else ())
    target.commit()
    target.close()
    with Database(path).read() as conn:
        return dep.service.audit_chain.verify(conn)


def test_audit_chain_detects_tampering(dep, tmp_path):
    _activity(dep)
    report = dep.service.verify_audit()
    assert report["ok"], report["errors"]
    last = report["head"]["seq"]
    issue = _ops(dep, operation="issue")[0]["seq"]
    grant = _ops(dep, operation="grant")[0]["seq"]

    def errors(*statements) -> str:
        result = _verify_copy(dep, tmp_path, *statements)
        assert not result["ok"]
        return " | ".join(result["errors"])

    assert "content was modified" in errors(
        ("UPDATE audit SET detail = 'nothing to see' WHERE seq = ?", (grant,)))
    assert "personal-data columns were modified" in errors(
        ("UPDATE audit SET user_agent = 'forged' WHERE seq = ?", (issue,)))
    assert "missing" in errors(("DELETE FROM audit WHERE seq = ?", (grant,)))
    assert "removed from the end" in errors(("DELETE FROM audit WHERE seq = ?", (last,)))
    assert "row hash does not verify" in errors(
        ("UPDATE audit SET timestamp_ms = timestamp_ms - 1 WHERE seq = ?", (grant,)))
    assert "row hash does not verify" in errors(
        ("UPDATE audit SET outcome = 'pass' WHERE operation = 'grant' AND outcome != 'pass'",))
    assert "without an erasure record" in errors(
        ("UPDATE audit SET source_ip_hash = NULL, user_agent = NULL, hwid_vector_hash = NULL, "
         "erased = 1 WHERE seq = ?", (issue,)))
    assert "covering retention record" in errors(
        ("UPDATE audit SET pruned = 1, detail = NULL WHERE seq = ?", (grant,)))
    assert "head marker was modified" in errors(
        ("UPDATE meta SET value = ? WHERE key = 'audit_head'",
         (json.dumps({"seq": last - 1, "hash": "00" * 32, "mac": "00" * 32}),)))
    # Recomputing the hashes needs the chain key: a plain re-hash does not pass.
    forged = _verify_copy(dep, tmp_path, (
        "UPDATE audit SET row_hash = ? WHERE seq = ?", (hashlib.sha256(b"x").digest(), grant)))
    assert not forged["ok"]


def test_gdpr_erasure_keeps_the_chain_verifiable(dep, tmp_path):
    _build, lic, _key, _cred = _activity(dep)
    other = dep.license(label="Other Ltd")
    dep.device(other, vector(cpu_id=b"\x07" * 32))
    result = dep.service.erase_personal_data(lic)
    assert result["audit_rows"] >= 3 and result["telemetry_rows"] == 1
    rows = [r for r in _ops(dep, license_id=lic) if r["operation"] != "audit_erase"]
    assert rows and all(r["erased"] == 1 for r in rows)
    assert all(r["source_ip_hash"] is None and r["user_agent"] is None
               and r["hwid_vector_hash"] is None for r in rows)
    assert all(r["source_ip_hash"] is not None for r in _ops(dep, license_id=other,
                                                             operation="issue"))
    with dep.service.db.read() as conn:
        assert conn.execute("SELECT label FROM licenses WHERE license_id = ?",
                            (lic,)).fetchone()[0] == ""
        assert conn.execute("SELECT COUNT(*) FROM telemetry WHERE license_id = ?",
                            (lic,)).fetchone()[0] == 0
    assert [r["operation"] for r in _ops(dep, license_id=lic)][-1] == "audit_erase"
    report = dep.service.verify_audit()
    assert report["ok"], report["errors"]
    assert report["erased_rows"] == len(rows)
    # Putting personal data back into an erased row is itself tampering.
    broken = _verify_copy(dep, tmp_path, ("UPDATE audit SET user_agent = 'back' WHERE seq = ?",
                                          (rows[0]["seq"],)))
    assert any("still holds personal data" in e for e in broken["errors"])


def test_audit_retention_tiers_prune_and_compact(dep, tmp_path):
    # The deployment's first rows are operator actions (product and publisher
    # add), so the security tier must expire too for a leading run to compact.
    dep.service.settings.audit_retention_days = {"routine": 1, "failure": 1, "security": 2}
    build_id, lic, key, cred = _activity(dep)                     # T0: all expire
    dep.clock.now += DAY
    dep.service.set_license_status(lic, "suspended")              # security rows: kept
    dep.service.set_license_status(lic, "active")
    dep.client.grant(build_id, cred, vector(), key)               # a skeleton behind them
    dep.clock.now += DAY
    dep.client.grant(build_id, cred, vector(), key)               # recent: kept
    dep.clock.now += DAY // 2
    before = len(_ops(dep))
    result = dep.service.prune_audit()
    assert result["pruned"] >= 4 and result["removed"] >= 1
    report = dep.service.verify_audit()
    assert report["ok"], report["errors"]
    assert report["anchor_seq"] == result["removed"]
    remaining = _ops(dep)
    assert len(remaining) == before + 1 - result["removed"]
    skeletons = [r for r in remaining if r["pruned"]]
    assert skeletons and all(r["license_id"] is None and r["detail"] is None
                             for r in skeletons)
    kept = {r["operation"] for r in remaining if not r["pruned"]}
    assert {"admin", "audit_prune", "grant"} <= kept               # security + recent
    assert "missing" in " ".join(_verify_copy(
        dep, tmp_path, ("DELETE FROM audit WHERE seq = ?", (skeletons[0]["seq"],)))["errors"])
    assert "anchor in meta was modified" in " ".join(_verify_copy(
        dep, tmp_path, ("UPDATE meta SET value = ? WHERE key = 'audit_anchor'",
                        (json.dumps({"seq": 0, "hash": "00" * 32, "mac": "00" * 32}),)))["errors"])


def test_schema_v2_databases_upgrade_and_chain_old_rows(tmp_path):
    clock = Clock()
    data = str(tmp_path / "v2")
    initialize(data, clock_ms=clock)
    service = open_service(data, clock_ms=clock)
    service.add_product("orion")
    lic = service.create_license("orion")
    client = ShardClient(wsgi_transport(ShardApp(service)), clock_ms=clock)
    key = Ed25519PrivateKey.generate()
    cred = client.issue(lic, vector(), key)
    # Turn the database back into a schema-v2 one, with unchained audit rows.
    conn = sqlite3.connect(service.db.path)
    conn.execute("DROP INDEX audit_seq")
    for table, columns in db_mod._ADDED_COLUMNS.items():
        for name, _decl in columns:
            conn.execute(f"ALTER TABLE {table} DROP COLUMN {name}")
    conn.execute("DROP TABLE anomalies")
    conn.execute("DROP TABLE activation_codes")
    conn.execute("DELETE FROM meta WHERE key LIKE 'audit_%'")
    conn.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")
    conn.commit()
    legacy = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    conn.close()

    service = open_service(data, clock_ms=clock)
    with service.db.read() as conn:
        assert conn.execute("SELECT value FROM meta WHERE key = 'schema_version'"
                            ).fetchone()[0] == str(db_mod.SCHEMA_VERSION)
    # Opening the upgraded deployment chains nothing: the operator runs
    # `audit backfill` once, which records itself.
    report = service.verify_audit()
    assert not report["ok"] and "audit backfill" in report["errors"][0]
    assert service.backfill_audit() == legacy >= 2
    report = service.verify_audit()
    assert report["ok"] and report["rows"] == legacy + 1
    # A binding made before v3 has no stored origin; its current vector serves.
    client = ShardClient(wsgi_transport(ShardApp(service)), clock_ms=clock)
    fresh = client.rechallenge(cred, vector(mac_primary=b"\x09" * 32))
    assert fresh.license_id == lic
    assert service.verify_audit()["ok"]


def test_crl_is_signed_cacheable_and_verified_by_the_client(dep):
    lic = dep.license()
    key, cred = dep.device(lic)
    assert dep.client.crl(lic) is None                           # signed "nothing revoked"
    dep.service.set_license_status(lic, "revoked", reason="abuse")
    entry = dep.client.crl(lic)
    assert entry["cutoff_counter"] == 1 and entry["kms_key_id"] == 1

    send = wsgi_transport(dep.app)
    path = f"/api/shard/v3/crl/{lic}"
    status, headers, body = send("GET", path, {"X-Shard-Protocol": "3.0.0"}, None)
    assert status == 200
    cache = headers["Cache-Control"]
    assert cache.startswith("public") and "s-maxage=" in cache and "no-store" not in cache
    max_age = int(cache.split("max-age=")[1].split(",")[0])
    assert 0 < max_age <= dep.service.settings.crl_cache_seconds
    status2, _h, body2 = send("GET", path, {"X-Shard-Protocol": "3.0.0"}, None)
    assert body2 == body                                          # stable within the bucket
    status, _h, raw = send("GET", path, {"X-Shard-Protocol": "3.0.0",
                                         "If-None-Match": headers["ETag"]}, None)
    assert status == 304 and raw == b""

    def tampering(mutate):
        def transport(method, p, h, b, identity=None):
            code, hdrs, data = send(method, p, h, b, identity)
            doc = json.loads(data)
            mutate(doc)
            return code, hdrs, json.dumps(doc).encode()
        return ShardClient(transport, clock_ms=dep.clock,
                           envelope_keys=dep.service.signer.public_keys())

    for mutate in (lambda d: d.update(cutoff_counter=0),
                   lambda d: d.update(revoked_device_keys=[base64.b64encode(bytes(32)).decode()]),
                   lambda d: d.update(cutoff_tier="soft"),
                   lambda d: d.update(license_id=str(uuid.uuid4())),
                   lambda d: d.update(signature=base64.b64encode(bytes(64)).decode()),
                   lambda d: d.pop("next_update")):
        with pytest.raises(ShardClientError) as exc:
            tampering(mutate).crl(lic)
        assert exc.value.code == "crl_invalid"
    stranger = ShardClient(send, clock_ms=dep.clock,
                           envelope_keys={1: Ed25519PrivateKey.generate().public_key()})
    with pytest.raises(ShardClientError, match="does not verify"):
        stranger.crl(lic)
    stale = ShardClient(lambda *a, **k: (status2, headers, body2),
                        clock_ms=lambda: dep.clock.now + 3 * DAY,
                        envelope_keys=dep.service.signer.public_keys())
    with pytest.raises(ShardClientError, match="stale"):
        stale.crl(lic)
    with pytest.raises(ValueError):
        ShardClient(send, clock_ms=dep.clock).crl(lic)
    history = load_key_history(json.dumps({"active": 1, "keys": {"1": raw_public_ed(
        dep.service.signer.public_keys()[1])}}))
    assert ShardClient(send, clock_ms=dep.clock, envelope_keys=history).crl(lic)
    del key, cred


def raw_public_ed(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw).hex()


def test_metrics_endpoint_is_off_by_default_and_access_controlled(dep):
    build_id, _ = dep.publish()
    key, cred = dep.device(dep.license())
    dep.client.grant(build_id, cred, vector(), key)
    with pytest.raises(ShardClientError):
        dep.client.grant("e" * 64, cred, vector(), key)
    local = wsgi_transport(dep.app, ip="10.1.2.3")
    remote = wsgi_transport(dep.app, ip="198.51.100.9")
    assert local("GET", "/metrics", {}, None)[0] == 404             # disabled by default
    dep.service.settings.metrics_enabled = True
    assert local("GET", "/metrics", {}, None)[0] == 404             # no allowlist, no token
    dep.service.settings.metrics_allow = ["10.0.0.0/8"]
    status, headers, body = local("GET", "/metrics", {}, None)
    assert status == 200 and headers["Content-Type"].startswith("text/plain; version=0.0.4")
    text = body.decode()
    assert 'lethe_shard_requests_total{endpoint="grant",outcome="ok"} 1' in text
    assert 'lethe_shard_requests_total{endpoint="grant",outcome="build_not_found"} 1' in text
    assert 'lethe_shard_requests_total{endpoint="issue",outcome="ok"} 1' in text
    assert 'lethe_shard_request_duration_seconds_bucket{endpoint="grant",le="+Inf"} 2' in text
    assert 'lethe_shard_request_duration_seconds_count{endpoint="grant"} 2' in text
    assert 'lethe_shard_signing_key_age_days{key_id="1"} 0' in text
    assert "lethe_shard_signing_key_rotation_due_days 365" in text
    assert 'lethe_shard_anomalies_total{kind="hwid_drift"} 0' in text
    assert "lethe_shard_up 1" in text
    assert remote("GET", "/metrics", {}, None)[0] == 404
    dep.service.metrics_token = b"m" * 32
    assert remote("GET", "/metrics", {"Authorization": "Bearer " + "m" * 32}, None)[0] == 200
    assert remote("GET", "/metrics", {"Authorization": "Bearer " + "x" * 32}, None)[0] == 404
    dep.service.settings.metrics_enabled = False
    assert remote("GET", "/metrics", {"Authorization": "Bearer " + "m" * 32}, None)[0] == 404


def test_hardening_settings_are_validated(tmp_path):
    from shard_server import config
    data = tmp_path / "cfg"
    data.mkdir()
    toml = data / config.CONFIG_NAME
    toml.write_text('[anomaly]\nsharing_max_ip_hashes = 3\nauto_suspend = true\n'
                    '[audit_retention_days]\nroutine = 30\n', encoding="utf-8")
    settings = config.load(str(data))
    assert settings.anomaly["sharing_max_ip_hashes"] == 3 and settings.anomaly["auto_suspend"]
    assert settings.anomaly["drift_max_changed_weight"] == 40
    assert settings.audit_retention_days == {"routine": 30, "failure": 400, "security": 0}
    for bad in ('[anomaly]\nnope = 1\n', '[anomaly]\nauto_suspend = 1\n',
                '[audit_retention_days]\nroutine = -1\n', 'metrics_allow = ["not-an-ip"]\n'):
        toml.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            config.load(str(data))


def test_cli_hardening_commands(tmp_path, capsys):
    data = str(tmp_path / "cli")
    assert cli_main(["--data", data, "init"]) == 0
    assert cli_main(["--data", data, "product", "add", "orion"]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "license", "create", "--product", "orion",
                     "--require-activation-code", "--label", "ACME"]) == 0
    license_id = capsys.readouterr().out.strip()
    assert cli_main(["--data", data, "activation-code", "mint", license_id,
                     "--expires", "2099-01-01"]) == 0
    code = capsys.readouterr().out.strip()
    assert activation_mod.parse(code)[0].license_id == license_id
    assert cli_main(["--data", data, "activation-code", "list"]) == 0
    assert license_id in capsys.readouterr().out
    assert cli_main(["--data", data, "activation-code", "revoke", code]) == 0
    assert cli_main(["--data", data, "anomalies", "scan"]) == 0
    assert cli_main(["--data", data, "anomalies"]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "audit", "verify"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    with pytest.raises(SystemExit):
        cli_main(["--data", data, "audit", "erase", license_id])
    assert cli_main(["--data", data, "audit", "erase", license_id, "--yes"]) == 0
    assert cli_main(["--data", data, "audit", "prune"]) == 0
    assert cli_main(["--data", data, "audit", "head"]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "audit", "verify"]) == 0
    assert cli_main(["--data", data, "audit", "--limit", "3"]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "metrics-token"]) == 0
    token = capsys.readouterr().out.strip()
    assert open_service(data).metrics_token == token.encode()
    # A tampered database makes `audit verify` exit non-zero.
    conn = sqlite3.connect(os.path.join(data, "shard.db"))
    conn.execute("UPDATE audit SET detail = 'x' WHERE seq = 1")
    conn.commit()
    conn.close()
    assert cli_main(["--data", data, "audit", "verify"]) == 1


def test_restart_does_not_chain_rows_planted_in_a_chained_log(dep):
    _activity(dep)
    assert dep.service.verify_audit()["ok"]
    with sqlite3.connect(dep.service.db.path) as conn:
        conn.execute("INSERT INTO audit(request_id, operation, outcome, timestamp_ms, detail) "
                     "VALUES ('planted', 'admin', 'license_create', 1, 'not from the server')")
    report = dep.service.verify_audit()
    assert not report["ok"] and any("not part of the chain" in e for e in report["errors"])
    restarted = open_service(dep.data, clock_ms=dep.clock)      # backfill runs at start
    report = restarted.verify_audit()
    assert not report["ok"] and any("not part of the chain" in e for e in report["errors"])
    with restarted.db.read() as conn:
        assert conn.execute("SELECT seq FROM audit WHERE request_id = 'planted'"
                            ).fetchone()[0] is None


def test_audit_truncation_to_a_replayed_head_needs_the_off_host_head(dep, tmp_path, capsys):
    _activity(dep)
    recorded = dep.service.verify_audit()["head"]
    expected = (recorded["seq"], bytes.fromhex(recorded["hash"]))
    with dep.service.db.read() as conn:
        old_marker = conn.execute("SELECT value FROM meta WHERE key = 'audit_head'").fetchone()[0]
    dep.service.create_license("orion")
    dep.service.create_license("orion")
    report = dep.service.verify_audit(expected)
    assert report["ok"] and report["expected_head"] == "match"
    last = report["head"]["seq"]

    # Someone with only database access copies an old head marker, later cuts the
    # tail back to it: the local marker alone cannot tell.
    cut = ("DELETE FROM audit WHERE seq > ?", (recorded["seq"],))
    replay = ("UPDATE meta SET value = ? WHERE key = 'audit_head'", (old_marker,))
    assert _verify_copy(dep, tmp_path, cut, replay)["ok"]
    newer = (last, bytes.fromhex(report["head"]["hash"]))
    path = str(tmp_path / "cut.db")
    source = sqlite3.connect(dep.service.db.path)
    target = sqlite3.connect(path)
    source.backup(target)
    source.close()
    target.execute(cut[0], cut[1])
    target.execute(replay[0], replay[1])
    target.commit()
    target.close()
    with Database(path).read() as conn:
        caught = dep.service.audit_chain.verify(conn, expected_head=newer)
        wrong = dep.service.audit_chain.verify(conn, expected_head=(recorded["seq"], bytes(32)))
    assert not caught["ok"] and caught["expected_head"] == "missing"
    assert any("recorded head" in e for e in caught["errors"])
    assert not wrong["ok"] and wrong["expected_head"] == "mismatch"

    # A full wipe of rows and markers also verifies on its own, but not against the head.
    wipe = (("DELETE FROM audit",), ("DELETE FROM meta WHERE key LIKE 'audit_%'",))
    assert _verify_copy(dep, tmp_path, *wipe)["ok"]
    path = str(tmp_path / "wiped.db")
    source = sqlite3.connect(dep.service.db.path)
    target = sqlite3.connect(path)
    source.backup(target)
    source.close()
    for sql, in wipe:
        target.execute(sql)
    target.commit()
    target.close()
    with Database(path).read() as conn:
        assert not dep.service.audit_chain.verify(conn, expected_head=newer)["ok"]

    # The CLI takes what `audit head` printed.
    assert cli_main(["--data", dep.data, "audit", "head"]) == 0
    head_text = capsys.readouterr().out.strip()
    assert cli_main(["--data", dep.data, "audit", "verify", "--expect-head", head_text]) == 0
    capsys.readouterr()
    seq_hash = f"{json.loads(head_text)['seq'] + 5}:{json.loads(head_text)['hash']}"
    assert cli_main(["--data", dep.data, "audit", "verify", "--expect-head", seq_hash]) == 1
    with pytest.raises(SystemExit):
        cli_main(["--data", dep.data, "audit", "verify", "--expect-head", "nonsense"])
