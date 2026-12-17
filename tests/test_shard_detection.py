"""Shard server: HWID drift, HWID scoring, and refusal auditing.

Regression tests for red-team findings RT-24 (release refusals without an
audit row; off-curve KR2 ephemeral key answered with a 500), RT-29 (no drift
check on the first refresh after the drift window), RT-30 (``cpu_id`` is the
CPU model string; grants skipped the drift check) and RT-32 (grant and release
authentication failures neither audited nor counted by ``failure_burst``).
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import secrets
import sys
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from packer import key_release_crypto as kr2_crypto  # noqa: E402
from packer import key_release_protocol as kr2_protocol  # noqa: E402
from shard_server import envelope as env_mod  # noqa: E402
from shard_server import hwid as hwid_mod  # noqa: E402
from shard_server.client import ShardClient, ShardClientError, raw_public  # noqa: E402
from shard_server.protocol import kr2_device_id, release_transcript  # noqa: E402

from test_shard_server import (  # noqa: E402
    DAY,
    HOUR,
    Deployment,
    FakeStub,
    _anomalies,
    _ops,
    code_of,
    vector,
    wsgi_transport,
)

ROOT = Path(__file__).resolve().parents[1]
OTHER = {"cpu_id": b"\x09" * 32, "mb_uuid": b"\x09" * 16, "os_sid": b"\x09" * 32,
         "drive_serial": b"\x09" * 32, "mac_primary": b"\x09" * 32}


def other(*names: str) -> hwid_mod.HwidVector:
    """The bound machine's vector with the named components replaced."""
    return vector(**{name: OTHER[name] for name in names})


@pytest.fixture
def dep(tmp_path):
    return Deployment(tmp_path)


def _binding(dep, license_id: str):
    with dep.service.db.read() as conn:
        return conn.execute("SELECT * FROM bindings WHERE license_id = ?",
                            (license_id,)).fetchone()


# ---------------------------------------------------------------------------
# RT-29: the drift window boundary is not a free step
# ---------------------------------------------------------------------------
def test_hwid_drift_is_checked_on_the_first_refresh_after_its_window(dep):
    lic = dep.license()
    key, cred = dep.device(lic)
    origin_ms = _binding(dep, lic)["hwid_origin_ms"]
    window = dep.service.settings.anomaly["drift_window_days"] * DAY
    # A routine re-issue just before the boundary keeps the token and grace windows fresh.
    dep.clock.now = origin_ms + window - 2 * HOUR
    cred = dep.client.issue(lic, vector(), key)

    dep.clock.now = origin_ms + window + HOUR                  # first refresh of a new window
    with pytest.raises(ShardClientError) as exc:               # scores 77, but 45 > 40 changed
        dep.client.rechallenge(cred, other("mb_uuid", "drive_serial"))
    assert code_of(exc) == (403, "hwid_drift_exceeded")
    flags = _anomalies(dep, "hwid_drift")
    assert len(flags) == 1 and json.loads(flags[0]["detail"])["changed_weight"] == 45

    # Within the budget the step is accepted. The new window starts from the
    # vector the binding held, so the budget cannot be spent twice around the
    # boundary.
    cred = dep.client.rechallenge(cred, other("mb_uuid", "mac_primary"))     # 40
    row = _binding(dep, lic)
    assert row["hwid_origin_vector"] == vector().packed()
    assert row["hwid_origin_ms"] == dep.clock.now
    dep.clock.now += HOUR
    with pytest.raises(ShardClientError) as exc:               # 40 + 15 in this window
        dep.client.rechallenge(cred, other("mb_uuid", "mac_primary", "drive_serial"))
    assert code_of(exc) == (403, "hwid_drift_exceeded")


# ---------------------------------------------------------------------------
# RT-30: cpu_id weight, and grants held to the drift budget
# ---------------------------------------------------------------------------
def test_a_shared_cpu_model_alone_stays_below_the_rechallenge_band():
    bound = vector()
    now = 10 * DAY
    warm = (now - HOUR,) * len(hwid_mod.COMPONENTS)    # the bound machine launched an hour ago
    same_model = other("mb_uuid", "os_sid", "drive_serial", "mac_primary")
    result = hwid_mod.score(bound, bound.readable_bitmap(), warm, same_model, now)
    assert (result.score, result.band) == (47, "fail")
    weights = {name: weight for name, _size, weight, _grace in hwid_mod.COMPONENTS}
    assert sum(weights.values()) == 100
    # os_sid is the per-machine component without a grace window.
    assert weights["cpu_id"] < weights["os_sid"]


def test_hwid_hash_keeps_the_wire_weights_the_brokers_sign():
    """Scoring weights are policy; the canonical form is wire format. The native
    broker's unit tests check these same packed vectors and hashes."""
    assert vector().canonical()[-5:] == bytes((30, 25, 20, 15, 10))
    text = (ROOT / "broker" / "tests" / "vectors.h").read_text(encoding="utf-8")

    def array(name: str) -> bytes:
        body = re.search(rf"\b{name}\[\] = \{{([^}}]*)\}}", text).group(1)
        return bytes(int(item, 16) for item in body.split(", "))
    cases = int(re.search(r"#define HWID_CASES (\d+)", text).group(1))
    assert cases
    for index in range(cases):
        packed = hwid_mod.HwidVector.from_packed(array(f"HW{index}_PACKED"))
        assert packed.hash() == array(f"HW{index}_HASH")


def test_grants_and_releases_are_held_to_the_drift_budget(dep):
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=1)
    key, cred = dep.device(lic)
    dep.clock.now += HOUR
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard   # grace windows warm

    # Same CPU model, MachineGuid and MAC copied, its own board and drive:
    # scores 77, but 45 of the weight changed since the binding's origin.
    borrowed = other("mb_uuid", "drive_serial")
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, borrowed, key)
    assert code_of(exc) == (403, "hwid_drift_exceeded")
    with pytest.raises(ShardClientError) as exc:
        dep.client.release(build_id, cred, borrowed, key, FakeStub().hello)
    assert code_of(exc) == (403, "hwid_drift_exceeded")
    flags = _anomalies(dep, "hwid_drift")                       # once per binding and window
    assert len(flags) == 1 and json.loads(flags[0]["detail"])["changed_weight"] == 45
    assert [r["operation"] for r in _ops(dep, outcome="hwid_drift_exceeded")] == [
        "grant", "release"]

    # Same CPU model and nothing else: below the rechallenge band.
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred,
                         other("mb_uuid", "os_sid", "drive_serial", "mac_primary"), key)
    assert code_of(exc) == (403, "hwid_mismatch")

    # Drift within the budget still gets its shard, with a rechallenge advised.
    grant = dep.client.grant(build_id, cred, other("mac_primary"), key)
    assert grant.shard == shard and grant.rechallenge_advised


# ---------------------------------------------------------------------------
# RT-32: authentication failures are audited and counted
# ---------------------------------------------------------------------------
def test_grant_authentication_failures_are_audited_and_counted(dep):
    dep.service.settings.anomaly["failure_burst_max"] = 3
    build_id, _shard = dep.publish()
    lic = dep.license(max_devices=2)
    key, cred = dep.device(lic)

    # Someone holding the victim's envelope, but not its device key, sprays grants.
    attacker = ShardClient(wsgi_transport(dep.app, ip="192.0.2.66"), clock_ms=dep.clock)
    for _ in range(4):
        with pytest.raises(ShardClientError) as exc:
            attacker.grant(build_id, cred, vector(), Ed25519PrivateKey.generate())
        assert code_of(exc) == (401, "device_signature_invalid")
    rows = _ops(dep, operation="grant", outcome="device_signature_invalid")
    assert len(rows) == 4 and {r["license_id"] for r in rows} == {lic}
    assert sorted(r["kind"] for r in _anomalies(dep)) == ["failure_burst", "failure_burst_ip"]

    # Envelopes the server did not sign count against the address only: the
    # license they name is not authenticated.
    forger = ShardClient(wsgi_transport(dep.app, ip="192.0.2.77"), clock_ms=dep.clock)
    flipped = bytearray(cred.envelope)
    flipped[40] ^= 1
    with pytest.raises(ShardClientError) as exc:
        forger.release(build_id, dataclasses.replace(cred, envelope=bytes(flipped)), vector(),
                       key, FakeStub().hello)
    assert code_of(exc) == (401, "signature_invalid")
    [row] = _ops(dep, operation="release", outcome="signature_invalid")
    assert row["license_id"] is None and row["source_ip_hash"] is not None

    captured = {}
    send = wsgi_transport(dep.app, ip="192.0.2.77")

    def recording(method, path, headers, body, identity=None):
        captured["body"] = json.loads(body)
        return send(method, path, headers, body, identity)
    ShardClient(recording, clock_ms=dep.clock).grant(build_id, cred, vector(), key)
    garbage = dict(captured["body"], envelope=base64.b64encode(b"not an envelope").decode())
    status, _h, raw = send("POST", "/api/shard/v3/grant", {"X-Shard-Protocol": "3.0.0"},
                           json.dumps(garbage).encode())
    assert (status, json.loads(raw)["code"]) == (400, "signature_invalid")
    [row] = _ops(dep, operation="grant", outcome="signature_invalid")
    assert row["license_id"] is None

    # The per-device rate limit; the recorded grant above used this hour's one
    # request. (The per-address limit is what bounds these audit rows.)
    dep.service.settings.rate_limits["grant:binding"] = 1
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (429, "rate_limit_exceeded")
    assert [r["license_id"] for r in _ops(dep, operation="grant",
                                          outcome="rate_limit_exceeded")] == [lic]

    # A certificate issued to another device.
    dep.service.settings.client_cert_mode = "required"
    _other_key, second = dep.device(lic, other("cpu_id"))
    mixed = dataclasses.replace(cred, client_certificate=second.client_certificate)
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, mixed, vector(), key)
    assert code_of(exc) == (401, "client_certificate_mismatch")
    assert _ops(dep, operation="grant", outcome="client_certificate_mismatch")


# ---------------------------------------------------------------------------
# RT-24: every release refusal is audited; an off-curve key is a 400
# ---------------------------------------------------------------------------
def _signed_release(dep, cred, key, build_id: str, **request_fields) -> tuple[int, str | None]:
    """POST a device-signed release whose KR2 request fields can be overridden."""
    stub = FakeStub()
    fields = dict(build_id=bytes.fromhex(build_id), license_id=cred.license_id,
                  device_id=kr2_device_id(raw_public(key)), challenge=stub.challenge,
                  client_ephemeral_key=kr2_crypto.public_key_sec1(stub.key),
                  requested_at=dep.clock.now // 1000)
    fields.update(request_fields)
    request_raw = kr2_protocol.encode_request(kr2_protocol.KeyReleaseRequest(**fields))
    timestamp, nonce = dep.clock.now, secrets.token_bytes(32)
    transcript = release_transcript(
        build_id=build_id, envelope_sha256=env_mod.parse(cred.envelope).sha256,
        hwid_vector_sha256=vector().hash(),
        kr2_request_sha256=hashlib.sha256(request_raw).digest(),
        timestamp_ms=timestamp, nonce=nonce)
    b64 = lambda data: base64.b64encode(data).decode()          # noqa: E731
    body = {"build_id": build_id, "envelope": b64(cred.envelope),
            "hwid_vector": vector().to_json(), "kr2_request": b64(request_raw),
            "timestamp_ms": timestamp, "nonce": b64(nonce),
            "signature": b64(key.sign(transcript))}
    status, _h, raw = wsgi_transport(dep.app)(
        "POST", "/api/shard/v3/release", {"X-Shard-Protocol": "3.0.0"},
        json.dumps(body).encode())
    return status, json.loads(raw).get("code")


def test_release_refusals_are_audited_and_an_off_curve_key_is_a_400(dep, monkeypatch):
    dep.service.settings.anomaly["failure_burst_max"] = 3
    build_id, _shard = dep.publish(mode="kr2")
    lic = dep.license()
    key, cred = dep.device(lic)
    assert _signed_release(dep, cred, key, build_id) == (200, None)

    opened = []
    real_open = dep.service.vault.open
    monkeypatch.setattr(dep.service.vault, "open",
                        lambda *args: opened.append(args) or real_open(*args))
    stranger = raw_public(Ed25519PrivateKey.generate())
    cases = [
        ({"client_ephemeral_key": b"\x04" + bytes(64)}, (400, "malformed_request")),
        ({"license_id": str(uuid.uuid4())}, (400, "malformed_request")),
        ({"device_id": kr2_device_id(stranger)}, (400, "malformed_request")),
        ({"requested_at": dep.clock.now // 1000 - 3600}, (403, "clock_skew")),
    ]
    for overrides, expected in cases:
        assert _signed_release(dep, cred, key, build_id, **overrides) == expected, overrides
    assert not opened                                   # refused before the vault is opened
    rows = _ops(dep, operation="release")
    assert [r["outcome"] for r in rows] == ["pass"] + [code for _o, (_s, code) in cases]
    assert {r["license_id"] for r in rows} == {lic}
    assert [r["kind"] for r in _anomalies(dep)] == ["failure_burst", "failure_burst_ip"]
