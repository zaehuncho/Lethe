"""Shard server: P-256 device TLS keys bound to the Ed25519 device key.

A native broker keeps its keys in the TPM, which (like Schannel) has no
Ed25519. It therefore binds a separate P-256 TLS key: ``issue``/``migrate``
and ``rechallenge`` carry ``tls_pubkey`` signed by the device key, and the
device CA issues a P-256 client certificate that
names the Ed25519 device key in a private extension.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import os
import secrets
import sys
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from shard_server.app import ShardApp, serve  # noqa: E402
from shard_server.client import (  # noqa: E402
    ShardClient,
    ShardClientError,
    raw_public,
    tls_public_sec1,
)
from shard_server.protocol import DEVICE_KEY_EXTENSION_OID, tls_binding_transcript  # noqa: E402
from shard_server.runtime import open_service  # noqa: E402
from shard_server.__main__ import main as cli_main  # noqa: E402

import test_shard_server as base  # noqa: E402
from test_shard_server import Deployment, code_of, vector, wsgi_transport  # noqa: E402


@pytest.fixture
def dep(tmp_path):
    deployment = Deployment(tmp_path)
    deployment.service.settings.client_cert_mode = "required"
    return deployment


def tls_client(dep, tls_key) -> ShardClient:
    return ShardClient(wsgi_transport(dep.app), clock_ms=dep.clock, tls_key=tls_key)


def post(dep, path: str, body: dict) -> tuple[int, dict]:
    status, _h, raw = wsgi_transport(dep.app)(
        "POST", path, {"X-Shard-Protocol": "3.0.0"}, json.dumps(body).encode())
    return status, json.loads(raw)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_issue_with_a_tls_key_gets_a_p256_certificate_naming_the_device(dep):
    build_id, shard = dep.publish()
    tls_key = ec.generate_private_key(ec.SECP256R1())
    client = tls_client(dep, tls_key)
    device = Ed25519PrivateKey.generate()
    cred = client.issue(dep.license(), vector(), device)

    cert = x509.load_der_x509_certificate(cred.client_certificate)
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert tls_public_sec1(cert.public_key()) == tls_public_sec1(tls_key)
    extension = cert.extensions.get_extension_for_oid(
        x509.ObjectIdentifier(DEVICE_KEY_EXTENSION_OID))
    assert not extension.critical
    assert extension.value.value == b"\x04\x20" + raw_public(device)
    assert dep.service.device_ca.device_key_of(cred.client_certificate, dep.clock.now) == \
        raw_public(device)

    # The P-256 certificate stands in for the device on every mTLS endpoint.
    assert client.grant(build_id, cred, vector(), device).shard == shard
    assert client.verify(cred, vector(), device)["outcome"] == "pass"
    client.telemetry(cred, device, {"launch_outcome": "ok"})

    # Rechallenge (signed by the device key) re-issues on the same TLS key.
    fresh = client.rechallenge(cred, vector(), device)
    assert dep.service.device_ca.device_key_of(fresh.client_certificate, dep.clock.now) == \
        raw_public(device)
    assert client.grant(build_id, fresh, vector(), device).shard == shard


def test_a_tls_key_certificate_does_not_carry_another_devices_requests(dep):
    build_id, _ = dep.publish()
    lic = dep.license(max_devices=2)
    a_tls, b_tls = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    a_key, b_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    a = tls_client(dep, a_tls).issue(lic, vector(), a_key)
    b = tls_client(dep, b_tls).issue(lic, vector(cpu_id=b"\x07" * 32), b_key)
    mixed = dataclasses.replace(a, client_certificate=b.client_certificate)
    with pytest.raises(ShardClientError) as exc:
        tls_client(dep, b_tls).grant(build_id, mixed, vector(), a_key)
    assert code_of(exc) == (401, "client_certificate_mismatch")


def test_issue_and_migrate_require_the_device_signature_over_the_tls_key(dep):
    lic = dep.license()
    device = Ed25519PrivateKey.generate()
    tls_raw = tls_public_sec1(ec.generate_private_key(ec.SECP256R1()))

    def issue_body(**extra):
        return {"license_id": lic, "hwid_vector": vector().to_json(),
                "client_pubkey": b64(raw_public(device)), "client_build_id": b64(bytes(32)),
                "nonce": b64(nonce), **extra}

    def signature(signer, operation="issue", key=tls_raw, for_nonce=None):
        return b64(signer.sign(tls_binding_transcript(
            operation=operation, client_pubkey=raw_public(device), tls_pubkey=key,
            nonce=for_nonce or nonce)))

    nonce = secrets.token_bytes(32)
    # A TLS key without a signature, or a signature without a key.
    assert post(dep, "/api/shard/v3/issue", issue_body(tls_pubkey=b64(tls_raw)))[0] == 400
    assert post(dep, "/api/shard/v3/issue",
                issue_body(tls_signature=signature(device)))[0] == 400
    # Signed by someone else, for another operation, or for another nonce.
    for bad in (signature(Ed25519PrivateKey.generate()), signature(device, "migrate"),
                signature(device, for_nonce=secrets.token_bytes(32))):
        status, payload = post(dep, "/api/shard/v3/issue",
                               issue_body(tls_pubkey=b64(tls_raw), tls_signature=bad))
        assert (status, payload["code"]) == (401, "device_signature_invalid")
    # Not a P-256 point: compressed, wrong length, off the curve.
    for bad_key in (b"\x02" + tls_raw[1:33], tls_raw[:64], b"\x04" + bytes(64)):
        status, payload = post(dep, "/api/shard/v3/issue", issue_body(
            tls_pubkey=b64(bad_key), tls_signature=signature(device, key=bad_key)))
        assert (status, payload["code"]) == (400, "malformed_request")
    # Unknown extra fields are still refused.
    assert post(dep, "/api/shard/v3/issue", issue_body(tls_cert="x"))[0] == 400
    # The correctly signed request succeeds.
    status, payload = post(dep, "/api/shard/v3/issue", issue_body(
        tls_pubkey=b64(tls_raw), tls_signature=signature(device)))
    assert status == 200, payload

    # Migrate: same rule, under its own operation name.
    token = dep.service.create_migration_token(lic)
    new_device = Ed25519PrivateKey.generate()
    nonce = secrets.token_bytes(32)
    migrate_body = {"migration_token": token, "new_hwid_vector": vector().to_json(),
                    "client_pubkey": b64(raw_public(new_device)), "nonce": b64(nonce),
                    "tls_pubkey": b64(tls_raw)}
    wrong = b64(new_device.sign(tls_binding_transcript(
        operation="issue", client_pubkey=raw_public(new_device), tls_pubkey=tls_raw,
        nonce=nonce)))
    status, payload = post(dep, "/api/shard/v3/migrate", {**migrate_body, "tls_signature": wrong})
    assert (status, payload["code"]) == (401, "device_signature_invalid")
    tls_key = ec.generate_private_key(ec.SECP256R1())
    migrated = tls_client(dep, tls_key).migrate(token, vector(), new_device)
    assert dep.service.device_ca.device_key_of(migrated.client_certificate, dep.clock.now) == \
        raw_public(new_device)


def test_rechallenge_can_switch_the_certificate_to_a_tls_key(dep):
    lic = dep.license()
    device = Ed25519PrivateKey.generate()
    cred = dep.client.issue(lic, vector(), device)          # Ed25519 certificate
    assert isinstance(x509.load_der_x509_certificate(cred.client_certificate).public_key(),
                      type(device.public_key()))
    tls_key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ValueError):
        tls_client(dep, tls_key).rechallenge(cred, vector())     # nothing to sign with
    fresh = tls_client(dep, tls_key).rechallenge(cred, vector(), device)
    cert = x509.load_der_x509_certificate(fresh.client_certificate)
    assert tls_public_sec1(cert.public_key()) == tls_public_sec1(tls_key)
    tls_raw = tls_public_sec1(tls_key)

    def rechallenge_body(nonce, **extra):
        return {"rechallenge_token": b64(fresh.rechallenge_token),
                "hwid_vector": vector().to_json(), "nonce": b64(nonce), **extra}

    def signature(signer, nonce, operation="rechallenge", key=tls_raw):
        return b64(signer.sign(tls_binding_transcript(
            operation=operation, client_pubkey=raw_public(device), tls_pubkey=key,
            nonce=nonce)))

    # A malformed TLS key on rechallenge is refused before the token is spent.
    nonce = secrets.token_bytes(32)
    bad_key = b"\x04" + bytes(64)
    status, payload = post(dep, "/api/shard/v3/rechallenge", rechallenge_body(
        nonce, tls_pubkey=b64(bad_key), tls_signature=signature(device, nonce, key=bad_key)))
    assert (status, payload["code"]) == (400, "malformed_request")
    # The token alone does not get a certificate on a key of the caller's
    # choosing: an unsigned TLS key is malformed, and one signed by anything
    # but the bound device key (or for another operation or nonce) is refused.
    assert post(dep, "/api/shard/v3/rechallenge",
                rechallenge_body(nonce, tls_pubkey=b64(tls_raw)))[0] == 400
    for bad in (signature(Ed25519PrivateKey.generate(), nonce),
                signature(device, nonce, operation="issue"),
                signature(device, secrets.token_bytes(32))):
        status, payload = post(dep, "/api/shard/v3/rechallenge", rechallenge_body(
            nonce, tls_pubkey=b64(tls_raw), tls_signature=bad))
        assert (status, payload["code"]) == (401, "device_signature_invalid"), payload
    # None of those spent the token.
    assert tls_client(dep, tls_key).rechallenge(fresh, vector(), device).client_certificate


def test_device_ca_rejects_p256_certificates_without_a_valid_device_extension(dep, tmp_path):
    import datetime
    from cryptography.x509.oid import NameOID
    ca = dep.service.device_ca
    now = dep.clock.now
    tls_key = ec.generate_private_key(ec.SECP256R1())

    from cryptography.hazmat.primitives import hashes, serialization

    def forge(extension_value: bytes | None, curve=ec.SECP256R1(), *, by_root=False,
              subject_key=None):
        key = ec.generate_private_key(curve) if not isinstance(curve, ec.SECP256R1) else tls_key
        moment = datetime.datetime.fromtimestamp(now / 1000, datetime.timezone.utc)
        issuer = ca.cert if by_root else ca.p256_cert
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
                   .issuer_name(issuer.subject)
                   .public_key(subject_key or key.public_key())
                   .serial_number(1).not_valid_before(moment - datetime.timedelta(minutes=1))
                   .not_valid_after(moment + datetime.timedelta(days=1)))
        if extension_value is not None:
            builder = builder.add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier(DEVICE_KEY_EXTENSION_OID), extension_value), critical=False)
        signed = (builder.sign(ca._key, None) if by_root
                  else builder.sign(ca._p256_key, hashes.SHA256()))
        return signed.public_bytes(serialization.Encoding.DER)

    device_key = Ed25519PrivateKey.generate()
    device = raw_public(device_key)
    assert ca.device_key_of(forge(b"\x04\x20" + device), now) == device
    # Each form only from its own issuer: a P-256 certificate from the Ed25519
    # root, or an Ed25519 certificate from the P-256 issuer, is refused.
    assert ca.device_key_of(forge(b"\x04\x20" + device, by_root=True), now) is None
    assert ca.device_key_of(forge(None, subject_key=device_key.public_key()), now) is None
    assert ca.device_key_of(forge(None, subject_key=device_key.public_key(), by_root=True),
                            now) == device
    # The trust bundle holds the Ed25519 root first, then the P-256 issuer.
    bundle = x509.load_pem_x509_certificates(open(ca.cert_path, "rb").read())
    assert [c.subject for c in bundle] == [ca.cert.subject, ca.p256_cert.subject]
    assert ca.device_key_of(forge(None), now) is None                     # no extension
    assert ca.device_key_of(forge(device), now) is None                   # not an OCTET STRING
    assert ca.device_key_of(forge(b"\x04\x1f" + device[:31]), now) is None
    assert ca.device_key_of(forge(b"\x04\x20" + device, ec.SECP384R1()), now) is None
    # The same certificate from another device CA is not accepted.
    from shard_server.keys import DeviceCA
    rogue = DeviceCA.open_or_create(str(tmp_path / "rk"), str(tmp_path / "rt"), create=True)
    assert ca.device_key_of(rogue.issue(device, "x", now, tls_pubkey=tls_public_sec1(tls_key)),
                            now) is None


def test_device_ca_adds_the_p256_issuer_to_an_existing_deployment(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from shard_server.keys import DeviceCA
    keys, tls = str(tmp_path / "k"), str(tmp_path / "t")
    first = DeviceCA.open_or_create(keys, tls, create=True)
    root_pem = first.cert.public_bytes(serialization.Encoding.PEM)
    # A deployment from before the P-256 issuer: root only.
    (tmp_path / "k" / DeviceCA.P256_KEY_NAME).unlink()
    (tmp_path / "t" / DeviceCA.CERT_NAME).write_bytes(root_pem)
    upgraded = DeviceCA.open_or_create(keys, tls)
    assert upgraded.cert.public_bytes(serialization.Encoding.PEM) == root_pem
    assert upgraded.p256_cert is not None
    bundle = (tmp_path / "t" / DeviceCA.CERT_NAME).read_bytes()
    assert bundle.startswith(root_pem) and bundle.count(b"BEGIN CERTIFICATE") == 2
    # Reopening is stable: same issuer, bundle unchanged.
    again = DeviceCA.open_or_create(keys, tls)
    assert again.p256_cert == upgraded.p256_cert
    assert (tmp_path / "t" / DeviceCA.CERT_NAME).read_bytes() == bundle


def test_p256_device_certificate_over_real_mutual_tls(tmp_path):
    """OpenSSL accepts the ECDSA-signed P-256 client certificate in the handshake."""
    data = str(tmp_path / "deploy")
    assert cli_main(["--data", data, "init", "--hostname", "localhost"]) == 0
    service = open_service(data)
    server = serve(ShardApp(service), "127.0.0.1", 0,
                   tls_cert=service.settings.tls_cert, tls_key=service.settings.tls_key,
                   device_ca=service.settings.device_ca_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"https://localhost:{server.server_address[1]}"
        ca = str(tmp_path / "deploy" / "tls" / "ca.pem")
        service.add_product("orion")
        lic = service.create_license("orion")
        tls_key = ec.generate_private_key(ec.SECP256R1())
        client = ShardClient.connect(url, pin_pem=ca, tls_key=tls_key)
        device = Ed25519PrivateKey.generate()
        cred = client.issue(lic, vector(), device)
        assert client.verify(cred, vector(), device)["outcome"] == "pass"
        client.telemetry(cred, device, {"launch_outcome": "ok"})
        # The device key alone cannot use the P-256 certificate.
        with pytest.raises(Exception):
            ShardClient.connect(url, pin_pem=ca).verify(cred, vector(), device)
    finally:
        server.shutdown()
        server.server_close()


del base
