"""Shard server: what a device binding is bound to, and how a device leaves it.

Regression tests for the red-team findings on device identity and seats
(RT-9, RT-10, RT-17, RT-25, RT-26, RT-27, RT-33, RT-37 and RT-51):

* a binding keeps the P-256 TLS key it registered, so a copy of the Ed25519
  seed cannot get a certificate of its own or use an Ed25519-form one;
* re-issuing a bound device needs proof of its device key;
* small-order and non-canonical Ed25519 keys are refused;
* a revoked device keeps its slot until the operator releases it, and cannot
  come back with the license UUID or the activation code it enrolled with;
* the per-license issue bucket is charged only once a credential checks out;
* a later soft cutoff never weakens a hard one or restarts a grace period;
* an activation code's recorded expiry holds even against the activation key;
* a device can give up its own binding (and slot) with a device-signed request;
* a superseded envelope sends a still-bound device to refresh, not into a lockout.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import os
import secrets
import sys
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from shard_server import activation as activation_mod  # noqa: E402
from shard_server.__main__ import main as cli_main  # noqa: E402
from shard_server.client import (  # noqa: E402
    ShardClient,
    ShardClientError,
    raw_public,
    tls_public_sec1,
)
from shard_server.keys import _ED_P, check_ed25519_public  # noqa: E402
from shard_server.protocol import (  # noqa: E402
    deregister_transcript,
    issue_transcript,
    tls_binding_transcript,
)

from test_shard_server import DAY, Deployment, code_of, vector, wsgi_transport  # noqa: E402


@pytest.fixture
def dep(tmp_path):
    return Deployment(tmp_path)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def client(dep, *, ip: str = "203.0.113.7", tls_key=None) -> ShardClient:
    return ShardClient(wsgi_transport(dep.app, ip=ip), clock_ms=dep.clock, tls_key=tls_key)


def post(dep, path: str, body: dict, *, ip: str = "203.0.113.7",
         cert: bytes | None = None) -> tuple[int, dict]:
    status, _h, raw = wsgi_transport(dep.app, ip=ip)(
        "POST", path, {"X-Shard-Protocol": "3.0.0"}, json.dumps(body).encode(),
        (cert, None) if cert is not None else None)
    return status, json.loads(raw)


def issue_body(license_id: str, device: Ed25519PrivateKey, *, hw=None, tls_key=None,
               sign: bool = False, signer=None) -> dict:
    """A raw issue request, optionally with the TLS binding and/or the request signature."""
    nonce = secrets.token_bytes(32)
    hw = hw or vector()
    body = {"license_id": license_id, "hwid_vector": hw.to_json(),
            "client_pubkey": b64(raw_public(device)), "client_build_id": b64(bytes(32)),
            "nonce": b64(nonce)}
    tls_raw = tls_public_sec1(tls_key) if tls_key is not None else None
    if tls_raw is not None:
        body["tls_pubkey"] = b64(tls_raw)
        body["tls_signature"] = b64(device.sign(tls_binding_transcript(
            operation="issue", client_pubkey=raw_public(device), tls_pubkey=tls_raw,
            nonce=nonce)))
    if sign:
        body["signature"] = b64((signer or device).sign(issue_transcript(
            license_id=license_id, client_pubkey=raw_public(device),
            hwid_vector_sha256=hw.hash(), client_build_id=bytes(32), nonce=nonce,
            tls_pubkey=tls_raw)))
    return body


def binding_row(dep, license_id: str, device: Ed25519PrivateKey):
    with dep.service.db.read() as conn:
        return conn.execute("SELECT * FROM bindings WHERE license_id = ? AND device_pubkey = ?",
                            (license_id, raw_public(device))).fetchone()


def p256_cert_for(dep, license_id: str, device: Ed25519PrivateKey, tls_key=None) -> bytes:
    """A genuine device-CA certificate for ``device`` (as one minted before the
    binding recorded its TLS key would be)."""
    tls_key = tls_key or ec.generate_private_key(ec.SECP256R1())
    return dep.service.device_ca.issue(raw_public(device), license_id, dep.clock.now,
                                       tls_pubkey=tls_public_sec1(tls_key))


# ---------------------------------------------------------------------------
# RT-9 / RT-17: the binding is bound to its TLS key, not only to the seed
# ---------------------------------------------------------------------------
def test_a_copy_of_the_device_seed_cannot_bind_its_own_tls_key(dep):
    dep.service.settings.client_cert_mode = "required"
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=1, activation_required=True)
    device = Ed25519PrivateKey.generate()
    tls_a = ec.generate_private_key(ec.SECP256R1())
    a = client(dep, ip="198.51.100.10", tls_key=tls_a)
    cred_a = a.issue(dep.service.mint_activation_code(lic), vector(), device)

    # Machine B has the seed, the license UUID and A's HWID hashes; not A's TLS key.
    seed_copy = Ed25519PrivateKey.from_private_bytes(device.private_bytes_raw())
    b = client(dep, ip="192.0.2.77", tls_key=ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(ShardClientError) as exc:
        b.issue(lic, vector(), seed_copy)
    assert code_of(exc) == (403, "tls_key_mismatch")
    # Nor can it fall back to a certificate on the Ed25519 key itself.
    with pytest.raises(ShardClientError) as exc:
        client(dep, ip="192.0.2.78").issue(lic, vector(), seed_copy)
    assert code_of(exc) == (403, "tls_key_mismatch")

    # Device-CA certificates for the same device key on anything but A's TLS key
    # (an Ed25519-form one, or a P-256 one on another key) carry no request.
    for other in (dep.service.device_ca.issue(raw_public(device), lic, dep.clock.now),
                  p256_cert_for(dep, lic, device)):
        stolen = dataclasses.replace(cred_a, client_certificate=other)
        for call in (lambda: b.grant(build_id, stolen, vector(), seed_copy),
                     lambda: b.verify(stolen, vector(), seed_copy),
                     lambda: b.telemetry(stolen, seed_copy, {"launch_outcome": "ok"})):
            with pytest.raises(ShardClientError) as exc:
                call()
            assert code_of(exc) == (401, "client_certificate_mismatch")
    # A is untouched: same TLS key, same envelope, still granted.
    assert a.grant(build_id, cred_a, vector(), device).shard == shard
    assert bytes(binding_row(dep, lic, device)["tls_pubkey"]) == tls_public_sec1(tls_a)
    with dep.service.db.read() as conn:
        assert conn.execute("SELECT COUNT(*) FROM bindings").fetchone()[0] == 1


def test_moving_the_tls_key_needs_the_current_certificate_or_a_migration_token(dep):
    dep.service.settings.client_cert_mode = "required"
    build_id, shard = dep.publish()
    lic = dep.license()
    device = Ed25519PrivateKey.generate()
    tls_a, tls_b = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    cred = client(dep, tls_key=tls_a).issue(lic, vector(), device)

    # Re-issuing on the same TLS key needs no certificate (the native broker
    # re-issues that way once its rechallenge token has expired).
    status, payload = post(dep, "/api/shard/v3/issue", issue_body(lic, device, tls_key=tls_a))
    assert status == 200, payload
    # A new TLS key over no certificate, or over a certificate on another key: refused.
    for cert in (None, p256_cert_for(dep, lic, device)):
        status, payload = post(dep, "/api/shard/v3/issue",
                               issue_body(lic, device, tls_key=tls_b), cert=cert)
        assert (status, payload.get("code")) == (403, "tls_key_mismatch"), payload
    assert bytes(binding_row(dep, lic, device)["tls_pubkey"]) == tls_public_sec1(tls_a)
    # Over the current certificate (whose handshake the current TLS key signed): moved.
    status, payload = post(dep, "/api/shard/v3/issue", issue_body(lic, device, tls_key=tls_b),
                           cert=cred.client_certificate)
    assert status == 200, payload
    assert bytes(binding_row(dep, lic, device)["tls_pubkey"]) == tls_public_sec1(tls_b)
    moved = ShardClient._credential(lic, payload)
    assert client(dep, tls_key=tls_b).grant(build_id, moved, vector(), device).shard == shard
    with pytest.raises(ShardClientError) as exc:            # the old key's certificate is out
        client(dep, tls_key=tls_a).grant(
            build_id, dataclasses.replace(moved, client_certificate=cred.client_certificate),
            vector(), device)
    assert code_of(exc) == (401, "client_certificate_mismatch")

    # Rechallenge follows the same rule.
    with pytest.raises(ShardClientError) as exc:
        ShardClient(wsgi_transport(dep.app, present_certs=False), clock_ms=dep.clock,
                    tls_key=tls_a).rechallenge(moved, vector(), device)
    assert code_of(exc) == (403, "tls_key_mismatch")

    # Without the old TLS key, a support-issued migration token moves the device.
    token = dep.service.create_migration_token(lic)
    new_device, tls_c = Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1())
    migrated = client(dep, tls_key=tls_c).migrate(token, vector(), new_device)
    assert bytes(binding_row(dep, lic, new_device)["tls_pubkey"]) == tls_public_sec1(tls_c)
    assert client(dep, tls_key=tls_c).grant(build_id, migrated, vector(),
                                            new_device).shard == shard


# ---------------------------------------------------------------------------
# RT-27: re-issue needs proof of the device key
# ---------------------------------------------------------------------------
def test_reissuing_a_bound_device_needs_proof_of_its_key(dep):
    dep.service.settings.client_cert_mode = "required"
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=2)
    device = Ed25519PrivateKey.generate()
    cred = dep.client.issue(lic, vector(), device)

    # A third party knows the license, the public device key and the HWID hashes.
    for body in (issue_body(lic, device),
                 issue_body(lic, device, sign=True, signer=Ed25519PrivateKey.generate())):
        status, payload = post(dep, "/api/shard/v3/issue", body, ip="192.0.2.66")
        assert (status, payload.get("code")) == (401, "device_signature_invalid"), payload
    # Nothing was re-minted: the device's envelope and token still work.
    assert dep.client.grant(build_id, cred, vector(), device).shard == shard
    assert dep.client.rechallenge(cred, vector()).license_id == lic
    # The device itself proves its key with `signature` (the reference client
    # always sends it) ...
    assert post(dep, "/api/shard/v3/issue", issue_body(lic, device, sign=True))[0] == 200
    assert dep.client.issue(lic, vector(), device).license_id == lic
    # ... or, like the native broker, with tls_signature over its TLS key.
    native, tls_key = Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1())
    hw = vector(cpu_id=b"\x07" * 32)
    for _ in range(2):                                   # register, then re-issue
        status, payload = post(dep, "/api/shard/v3/issue",
                               issue_body(lic, native, hw=hw, tls_key=tls_key))
        assert status == 200, payload


def test_a_new_device_may_still_register_without_the_request_signature(dep):
    lic = dep.license()
    status, payload = post(dep, "/api/shard/v3/issue",
                           issue_body(lic, Ed25519PrivateKey.generate()))
    assert status == 200, payload


# ---------------------------------------------------------------------------
# RT-51: small-order and non-canonical device keys
# ---------------------------------------------------------------------------
SMALL_ORDER = [bytes(32), b"\x01" + bytes(31),
               bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
               bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
               (_ED_P - 1).to_bytes(32, "little")]
NON_CANONICAL = [(_ED_P).to_bytes(32, "little"), (_ED_P + 1).to_bytes(32, "little"),
                 bytes([0x01] + [0] * 30 + [0x80])]          # x = 0 with the sign bit set


def test_small_order_and_non_canonical_device_keys_are_refused(dep):
    for _ in range(50):
        key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        assert check_ed25519_public(key) == key
    bad_keys = SMALL_ORDER + [bytes([k[0]]) + k[1:31] + bytes([k[31] | 0x80])
                              for k in SMALL_ORDER] + NON_CANONICAL
    lic = dep.license(max_devices=255)
    token = dep.service.create_migration_token(lic)
    for raw in bad_keys:
        with pytest.raises(ValueError):
            check_ed25519_public(raw)
        body = issue_body(lic, Ed25519PrivateKey.generate())
        body["client_pubkey"] = b64(raw)
        status, payload = post(dep, "/api/shard/v3/issue", body)
        assert (status, payload.get("code")) == (400, "malformed_request"), raw.hex()
        status, payload = post(dep, "/api/shard/v3/migrate", {
            "migration_token": token, "new_hwid_vector": vector().to_json(),
            "client_pubkey": b64(raw), "nonce": b64(secrets.token_bytes(32))})
        assert (status, payload.get("code")) == (400, "malformed_request"), raw.hex()
    with dep.service.db.read() as conn:
        assert conn.execute("SELECT COUNT(*) FROM bindings").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# RT-10: a revoked device stays out
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("with_codes", [False, True])
def test_a_revoked_device_cannot_re_enrol(dep, with_codes):
    build_id, _ = dep.publish()
    lic = dep.license(max_devices=2, activation_required=with_codes)

    def enrolment() -> str:
        return dep.service.mint_activation_code(lic) if with_codes else lic
    dep.client.issue(enrolment(), vector(cpu_id=b"\x0b" * 32), Ed25519PrivateKey.generate())
    dropped_code = enrolment()
    dropped = Ed25519PrivateKey.generate()
    cred = dep.client.issue(dropped_code, vector(), dropped)

    required_now = dep.service.revoke_device(lic, raw_public(dropped))
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), dropped)
    assert code_of(exc) == (403, "license_revoked")
    with pytest.raises(ShardClientError) as exc:            # its own key: no invitation
        dep.client.issue(lic, vector(), dropped)
    assert code_of(exc) == (403, "license_revoked")
    assert "register" not in exc.value.message
    # A fresh key, the same hardware, with the license UUID or its old code.
    for credential in (lic, dropped_code):
        with pytest.raises(ShardClientError) as exc:
            dep.client.issue(credential, vector(), Ed25519PrivateKey.generate())
        assert code_of(exc) in ((403, "activation_code_required"),
                                (403, "activation_code_used"))
    assert required_now is (not with_codes)                 # revoke turned codes on
    with dep.service.db.read() as conn:
        held = conn.execute("SELECT status, slot_held FROM bindings WHERE device_pubkey = ?",
                            (raw_public(dropped),)).fetchone()
    assert (held["status"], held["slot_held"]) == ("revoked", 1)

    # Giving the seat to a replacement: a new code, then release the slot.
    replacement_code = dep.service.mint_activation_code(lic)
    with pytest.raises(ShardClientError) as exc:            # the slot is still held
        dep.client.issue(replacement_code, vector(cpu_id=b"\x0c" * 32),
                         Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "device_limit_reached")
    dep.service.release_device_slot(lic, raw_public(dropped))
    with pytest.raises(KeyError):
        dep.service.release_device_slot(lic, raw_public(dropped))
    replacement = Ed25519PrivateKey.generate()
    dep.client.issue(replacement_code, vector(cpu_id=b"\x0c" * 32), replacement)
    # The code enrolled that one device; it re-issues with it, nobody else can.
    dep.client.issue(replacement_code, vector(cpu_id=b"\x0c" * 32), replacement)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(replacement_code, vector(cpu_id=b"\x0d" * 32),
                         Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "activation_code_used")


def test_device_revoke_and_release_on_the_command_line(tmp_path, capsys):
    data = str(tmp_path / "cli")
    assert cli_main(["--data", data, "init"]) == 0
    assert cli_main(["--data", data, "product", "add", "orion"]) == 0
    capsys.readouterr()
    assert cli_main(["--data", data, "license", "create", "--product", "orion"]) == 0
    lic = capsys.readouterr().out.strip()
    from shard_server.app import ShardApp
    from shard_server.runtime import open_service
    service = open_service(data)
    key = Ed25519PrivateKey.generate()
    ShardClient(wsgi_transport(ShardApp(service))).issue(lic, vector(), key)
    assert cli_main(["--data", data, "device", "revoke", lic, raw_public(key).hex()]) == 0
    out = capsys.readouterr().out
    assert "device release" in out and "activation code" in out
    assert cli_main(["--data", data, "device", "release", lic, raw_public(key).hex()]) == 0
    with service.db.read() as conn:
        assert tuple(conn.execute("SELECT slot_held, status FROM bindings").fetchone()) == (
            0, "revoked")
        assert conn.execute("SELECT activation_required FROM licenses").fetchone()[0] == 1


def test_per_device_activation_codes(dep):
    lic = dep.license(max_devices=3, activation_required=True)
    code = dep.service.mint_activation_code(lic)
    first = Ed25519PrivateKey.generate()
    dep.client.issue(code, vector(), first)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(code, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "activation_code_used")
    second_code = dep.service.mint_activation_code(lic)
    dep.client.issue(second_code, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())
    with pytest.raises(ShardClientError) as exc:            # the first device, another's code
        dep.client.issue(second_code, vector(), first)
    assert code_of(exc) == (403, "activation_code_used")
    dep.client.issue(code, vector(), first)                 # its own code still re-issues


# ---------------------------------------------------------------------------
# RT-25: issue buckets are charged once a credential checks out
# ---------------------------------------------------------------------------
def test_requests_that_only_name_a_license_cannot_drain_its_issue_bucket(dep):
    build_id, _ = dep.publish()
    lic = dep.license(max_devices=3, activation_required=True)
    code = dep.service.mint_activation_code(lic)
    victim = Ed25519PrivateKey.generate()
    cred = dep.client.issue(code, vector(), victim)
    dep.clock.now += 31 * DAY                         # envelope and token both expired

    junk = Ed25519PrivateKey.generate()
    forger = activation_mod.ActivationKey(junk, junk.public_key())
    limit = dep.service.settings.rate_limits["issue:license"]
    for n in range(limit + 2):
        forged = issue_body(lic, Ed25519PrivateKey.generate())
        forged["activation_code"] = forger.mint(lic, secrets.randbits(32))
        del forged["license_id"]
        for body in (forged, issue_body(lic, Ed25519PrivateKey.generate())):   # + bare UUID
            status, payload = post(dep, "/api/shard/v3/issue", body, ip=f"192.0.2.{n + 1}")
            assert (status, payload.get("code")) in ((400, "activation_code_invalid"),
                                                     (403, "activation_code_required")), payload

    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), victim)
    assert code_of(exc) == (401, "envelope_expired")
    renewed = dep.client.issue(lic, vector(), victim)             # renewal by re-issue
    assert dep.client.grant(build_id, renewed, vector(), victim).score == 100
    dep.client.issue(dep.service.mint_activation_code(lic), vector(cpu_id=b"\x0c" * 32),
                     Ed25519PrivateKey.generate())

    # Re-issues are charged to the device's own bucket, and only with its key.
    for n in range(dep.service.settings.rate_limits["issue:binding"] + 2):
        status, payload = post(dep, "/api/shard/v3/issue", issue_body(lic, victim),
                               ip=f"198.18.0.{n + 1}")
        assert (status, payload.get("code")) == (401, "device_signature_invalid"), payload
    assert dep.client.issue(lic, vector(), victim).license_id == lic


def test_reissues_of_one_device_have_their_own_bucket(dep):
    dep.service.settings.rate_limits["issue:binding"] = 2
    dep.service.settings.rate_limits["issue:license"] = 2
    lic = dep.license(max_devices=3)
    device = Ed25519PrivateKey.generate()
    dep.client.issue(lic, vector(), device)
    for _ in range(2):
        dep.client.issue(lic, vector(), device)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(lic, vector(), device)
    assert code_of(exc) == (429, "rate_limit_exceeded")
    dep.client.issue(lic, vector(cpu_id=b"\x07" * 32), Ed25519PrivateKey.generate())


# ---------------------------------------------------------------------------
# RT-26: cutoffs only ever get stronger
# ---------------------------------------------------------------------------
def test_a_later_soft_cutoff_never_weakens_a_hard_revocation(dep):
    build_id, _ = dep.publish()
    lic = dep.license(tier=3)
    key, cred = dep.device(lic)
    dep.service.set_license_status(lic, "revoked", tier="hard", reason="abuse")
    with pytest.raises(ValueError):
        dep.service.update_license(lic, tier=1, downgrade=True)
    dep.service.set_license_status(lic, "revoked", tier="soft", reason="refund")
    entry = dep.client.crl(lic)
    assert (entry["cutoff_tier"], entry["reason"]) == ("hard", "abuse")
    for _ in range(2):
        with pytest.raises(ShardClientError) as exc:
            dep.client.grant(build_id, cred, vector(), key)
        assert code_of(exc) == (403, "license_revoked")
        dep.clock.now += 6 * DAY


def test_a_soft_grace_period_is_not_restarted(dep):
    build_id, _ = dep.publish()
    lic = dep.license(tier=3)
    key, cred = dep.device(lic)
    dep.service.set_license_status(lic, "revoked", tier="soft", reason="refund")
    published = dep.client.crl(lic)["published_at"]
    assert dep.client.grant(build_id, cred, vector(), key)            # in the grace week
    dep.clock.now += 8 * DAY
    dep.service.set_license_status(lic, "revoked", tier="soft", reason="refund")
    assert dep.client.crl(lic)["published_at"] == published
    with pytest.raises(ShardClientError) as exc:
        dep.client.grant(build_id, cred, vector(), key)
    assert code_of(exc) == (403, "license_revoked")
    # A soft cutoff can still be escalated to hard.
    dep.service.set_license_status(lic, "revoked", tier="hard", reason="abuse")
    assert dep.client.crl(lic)["cutoff_tier"] == "hard"


# ---------------------------------------------------------------------------
# RT-33: the recorded expiry of an activation code holds
# ---------------------------------------------------------------------------
def test_an_activation_code_cannot_outlive_its_recorded_expiry(dep):
    lic = dep.license(max_devices=3, activation_required=True)
    code = dep.service.mint_activation_code(lic, expires_ms=dep.clock.now + DAY)
    serial = activation_mod.parse(code)[0].code_id
    dep.clock.now += 2 * DAY
    with open(os.path.join(dep.data, "keys", "activation-signing.key"), "rb") as handle:
        stolen = serialization.load_pem_private_key(handle.read(), None)
    reminted = activation_mod.ActivationKey(stolen, stolen.public_key()).mint(lic, serial, None)
    with pytest.raises(ShardClientError) as exc:
        dep.client.issue(reminted, vector(), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "activation_code_expired")


# ---------------------------------------------------------------------------
# RT-37: a device can give up its own binding
# ---------------------------------------------------------------------------
def deregister_body(dep, cred, device, *, signer=None) -> dict:
    from shard_server.envelope import parse
    nonce, timestamp = secrets.token_bytes(32), dep.clock.now
    return {"envelope": b64(cred.envelope), "timestamp_ms": timestamp, "nonce": b64(nonce),
            "signature": b64((signer or device).sign(deregister_transcript(
                envelope_sha256=parse(cred.envelope).sha256, timestamp_ms=timestamp,
                nonce=nonce)))}


def test_a_device_can_deregister_and_free_its_slot(dep):
    dep.service.settings.client_cert_mode = "required"
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=1)
    device, tls_key = Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1())
    a = client(dep, tls_key=tls_key)
    cred = a.issue(lic, vector(), device)
    with pytest.raises(ShardClientError) as exc:            # the slot burn, before forgetting
        dep.client.issue(lic, vector(), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "device_limit_reached")

    # Not by someone else's key, without the device's certificate, or over a
    # certificate on another TLS key.
    assert post(dep, "/api/shard/v3/deregister",
                deregister_body(dep, cred, device, signer=Ed25519PrivateKey.generate()),
                cert=cred.client_certificate)[1]["code"] == "device_signature_invalid"
    assert post(dep, "/api/shard/v3/deregister",
                deregister_body(dep, cred, device))[1]["code"] == "client_certificate_required"
    assert post(dep, "/api/shard/v3/deregister", deregister_body(dep, cred, device),
                cert=p256_cert_for(dep, lic, device))[1]["code"] == "client_certificate_mismatch"
    assert a.grant(build_id, cred, vector(), device).shard == shard

    dep.clock.now += 40 * DAY                    # an expired time shard may still deregister
    a.deregister(cred, device)
    with pytest.raises(ShardClientError) as exc:
        a.deregister(cred, device)
    assert code_of(exc) == (403, "license_revoked")
    with pytest.raises(ShardClientError) as exc:
        a.grant(build_id, cred, vector(), device)
    assert code_of(exc) == (403, "license_revoked")
    # Same machine, new device key: the slot is free again, with no operator.
    again = Ed25519PrivateKey.generate()
    fresh = client(dep, tls_key=tls_key).issue(lic, vector(), again)
    assert client(dep, tls_key=tls_key).grant(build_id, fresh, vector(), again).shard == shard
    assert dep.client.crl(lic)["revoked_device_keys"] == [b64(raw_public(device))]


def test_a_superseded_envelope_sends_the_device_to_refresh_not_to_a_lockout(dep):
    """RT-37, the lockout: another holder of the device seed re-issues on the
    device's own public TLS key (it cannot bind one of its own, RT-9). Without
    a certificate the server cannot tell that from the native broker's own
    re-issue, so it mints, superseding the device's envelope and rechallenge
    token. The device's next grant must be the refreshable envelope_expired,
    which both brokers answer with rechallenge and then re-issue, not a
    terminal license_revoked."""
    dep.service.settings.client_cert_mode = "required"
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=1)
    device, tls_key = Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1())
    # Registered the way the native broker registers: tls_pubkey + tls_signature,
    # no certificate on issue.
    status, payload = post(dep, "/api/shard/v3/issue", issue_body(lic, device, tls_key=tls_key))
    assert status == 200, payload
    cred = ShardClient._credential(lic, payload)
    a = client(dep, tls_key=tls_key)
    assert a.grant(build_id, cred, vector(), device).shard == shard

    # The seed holder knows the device's public TLS key (it is in the certificate).
    seed_copy = Ed25519PrivateKey.from_private_bytes(device.private_bytes_raw())
    status, payload = post(dep, "/api/shard/v3/issue",
                           issue_body(lic, seed_copy, tls_key=tls_key), ip="192.0.2.77")
    assert status == 200, payload

    with pytest.raises(ShardClientError) as exc:
        a.grant(build_id, cred, vector(), device)
    assert code_of(exc) == (401, "envelope_expired") and "superseded" in str(exc.value)
    assert a.verify(cred, vector(), device)["outcome"] == "rechallenge"
    # The superseded envelope still carries nothing else.
    with pytest.raises(ShardClientError) as exc:
        a.telemetry(cred, device, {"launch_outcome": "ok"})
    assert code_of(exc) == (403, "license_revoked")
    with pytest.raises(ShardClientError) as exc:
        a.deregister(cred, device)
    assert code_of(exc) == (403, "license_revoked")

    # The brokers' refresh: the token went to the re-issuer, so rechallenge is
    # refused and the device re-issues (as the native broker does: no certificate).
    with pytest.raises(ShardClientError) as exc:
        a.rechallenge(cred, vector(), device)
    assert code_of(exc) == (401, "rechallenge_token_invalid")
    status, payload = post(dep, "/api/shard/v3/issue", issue_body(lic, device, tls_key=tls_key))
    assert status == 200, payload
    fresh = ShardClient._credential(lic, payload)
    assert a.grant(build_id, fresh, vector(), device).shard == shard
    assert bytes(binding_row(dep, lic, device)["tls_pubkey"]) == tls_public_sec1(tls_key)

    # A device that was revoked, not superseded, is still refused for good.
    assert dep.service.revoke_device(lic, raw_public(device))
    with pytest.raises(ShardClientError) as exc:
        a.grant(build_id, fresh, vector(), device)
    assert code_of(exc) == (403, "license_revoked")


def test_the_reference_broker_gives_up_its_old_registration(dep, tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "tools"))
    import shard_broker
    monkeypatch.setattr(shard_broker, "_dpapi", lambda data, protect: data)
    monkeypatch.setattr(shard_broker, "read_hwid", lambda: vector())
    monkeypatch.setattr(shard_broker.ShardClient, "connect", lambda *a, **k: client(dep))
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=1, activation_required=True)
    code = dep.service.mint_activation_code(lic)
    state = str(tmp_path / "state")
    # The broker reads and seals the pin's PEM text at register; the connection
    # itself is replaced above, so any CA certificate serves.
    from test_reference_broker import _ca_pem
    pin = tmp_path / "ca.pem"
    pin.write_text(_ca_pem("Pinned CA"), encoding="ascii")
    pin = str(pin)
    shard_broker.register("https://shard.test", pin, code, state)
    first = shard_broker.load_state(state)
    # Registering again on the same one-seat license, with the same code: the
    # old key gives up its binding (and the code) first, so this is not a burn.
    shard_broker.register("https://shard.test", pin, code, state)
    second = shard_broker.load_state(state)
    assert second["device_key"] != first["device_key"]
    with dep.service.db.read() as conn:
        rows = [tuple(r) for r in conn.execute(
            "SELECT status, slot_held FROM bindings ORDER BY binding_id")]
    assert rows == [("revoked", 0), ("active", 0)]
    assert client(dep).grant(build_id, shard_broker._credential(second), vector(),
                             shard_broker._key(second)).shard == shard


def test_schema_v3_databases_gain_the_binding_columns(dep):
    with dep.service.db.read() as conn:
        bindings = {r["name"] for r in conn.execute("PRAGMA table_info(bindings)")}
        codes = {r["name"] for r in conn.execute("PRAGMA table_info(activation_codes)")}
    assert {"tls_pubkey", "slot_held"} <= bindings and "binding_id" in codes


# ---------------------------------------------------------------------------
# Red-team R3-S-2: deregister + register is a move, not a free seat
# ---------------------------------------------------------------------------
def machine(i: int):
    return vector(cpu_id=bytes([0x40 + i]) * 32, mb_uuid=bytes([0x50 + i]) * 16,
                  os_sid=bytes([0x60 + i]) * 32, drive_serial=bytes([0x70 + i]) * 32,
                  mac_primary=bytes([0x80 + i]) * 32)


def _enrol_and_leave(dep, lic: str, hw) -> None:
    device = Ed25519PrivateKey.generate()
    a = client(dep, tls_key=ec.generate_private_key(ec.SECP256R1()))
    cred = a.issue(lic, hw, device)
    a.deregister(cred, device)


def test_deregister_then_register_on_other_hardware_spends_a_migration(dep):
    lic = dep.license(max_devices=1)
    budget = dep.service.settings.migrations_per_year
    _enrol_and_leave(dep, lic, machine(0))              # first device: no move
    for i in range(1, budget + 1):                       # each new machine is a move
        _enrol_and_leave(dep, lic, machine(i))
    with pytest.raises(ShardClientError) as exc:
        client(dep).issue(lic, machine(budget + 1), Ed25519PrivateKey.generate())
    assert code_of(exc) == (403, "migration_rate_exceeded")
    # A year later the budget is back.
    dep.clock.now += 366 * DAY
    client(dep).issue(lic, machine(budget + 1), Ed25519PrivateKey.generate())


def test_re_registering_on_the_same_hardware_is_free(dep):
    lic = dep.license(max_devices=1)
    for _ in range(dep.service.settings.migrations_per_year + 3):
        _enrol_and_leave(dep, lic, machine(0))           # a broker's register over itself
    client(dep).issue(lic, machine(0), Ed25519PrivateKey.generate())


def test_moves_and_migration_tokens_share_one_budget(dep):
    lic = dep.license(max_devices=1)
    _enrol_and_leave(dep, lic, machine(0))
    for i in range(1, dep.service.settings.migrations_per_year + 1):
        _enrol_and_leave(dep, lic, machine(i))
    with dep.service.db.read() as conn:
        assert dep.service._migrations_used(conn, lic, dep.clock.now) == \
            dep.service.settings.migrations_per_year


# ---------------------------------------------------------------------------
# Red-team R3-S-6 / -7: requests that only name a license write nothing under it
# ---------------------------------------------------------------------------
def _audit_rows(dep, license_id: str):
    with dep.service.db.read() as conn:
        return conn.execute("SELECT * FROM audit WHERE license_id = ?", (license_id,)).fetchall()


def test_an_unsigned_envelope_does_not_charge_or_audit_the_license_it_names(dep):
    victim, attacker = dep.license(), dep.license()
    _key, cred = dep.device(attacker)
    forged = bytearray(cred.envelope)
    forged[20:36] = uuid.UUID(victim).bytes                 # envelope_license_id offset
    before = len(_audit_rows(dep, victim))
    status, body = post(dep, "/api/shard/v3/verify", {
        "envelope": b64(bytes(forged)), "hwid_vector_hash": b64(vector().hash()),
        "client_time": dep.clock.now})
    assert status == 200 and body["outcome"] == "malformed"
    assert len(_audit_rows(dep, victim)) == before
    with dep.service.db.read() as conn:
        buckets = conn.execute("SELECT * FROM rate_windows WHERE bucket LIKE ?",
                               (f"%{victim}%",)).fetchall()
    assert buckets == []


def test_refused_issue_for_an_unproven_license_is_not_audited_under_it(dep):
    victim = dep.license(max_devices=1)
    dep.device(victim)                                       # its one slot is taken
    before = len(_audit_rows(dep, victim))
    status, body = post(dep, "/api/shard/v3/issue",
                        issue_body(victim, Ed25519PrivateKey.generate()))
    assert (status, body["code"]) == (403, "device_limit_reached")
    assert len(_audit_rows(dep, victim)) == before
    with dep.service.db.read() as conn:
        row = conn.execute("SELECT * FROM audit WHERE outcome = 'device_limit_reached' "
                           "ORDER BY rowid DESC").fetchone()
    assert row["license_id"] is None and victim in row["detail"]
