"""KMS/HSM signing and key wrapping for the shard server (threat model T3).

Every backend adapter in ``shard_server/kms.py`` runs here against an
in-memory fake of its provider SDK (``tests/kms_fakes.py``), so these tests
need none of boto3, google-cloud-kms or python-pkcs11. The opt-in test at the
bottom drives a real PKCS#11 token (SoftHSM2) when one is configured.
"""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from shard_server import envelope as env_mod
from shard_server import kms
from shard_server.__main__ import main as cli_main
from shard_server.client import ShardClientError
from shard_server.runtime import PlaintextKeyError, open_service
from tests import kms_fakes
from tests.test_shard_server import Deployment, FakeStub, code_of, vector

WRAP = "wrap-1"


def _toml(**kms_settings) -> str:
    lines = ["[kms]"] + [f'{key} = "{value}"' for key, value in kms_settings.items()]
    return "\n".join(lines) + "\n"


class Provider:
    """One fake provider: its key store, and its backend wired into kms.CLIENT_FACTORIES."""

    def __init__(self, name: str, monkeypatch, *, eddsa: bool = True,
                 bare_ec_point: bool = False) -> None:
        self.name = name
        self.store = kms_fakes.KeyStore()
        self.extra = {}
        if name == "aws":
            client = kms_fakes.FakeAwsKms(self.store)
            monkeypatch.setitem(kms.CLIENT_FACTORIES, "aws", lambda s: client)
            self.refs = {"envelope": "arn:aws:kms:eu-west-1:111122223333:key/env-1",
                         "envelope2": "arn:aws:kms:eu-west-1:111122223333:key/env-2",
                         "release": "arn:aws:kms:eu-west-1:111122223333:key/release",
                         "device_ca": "arn:aws:kms:eu-west-1:111122223333:key/device-ca",
                         "wrap": "arn:aws:kms:eu-west-1:111122223333:key/wrap-1",
                         "wrap2": "arn:aws:kms:eu-west-1:111122223333:key/wrap-2"}
        elif name == "gcp":
            client = kms_fakes.FakeGcpKms(self.store)
            monkeypatch.setitem(kms.CLIENT_FACTORIES, "gcp", lambda s: client)
            ring = "projects/p/locations/europe-west1/keyRings/lethe/cryptoKeys/"
            self.refs = {"envelope": ring + "envelope/cryptoKeyVersions/1",
                         "envelope2": ring + "envelope/cryptoKeyVersions/2",
                         "release": ring + "release/cryptoKeyVersions/1",
                         "device_ca": ring + "device-ca/cryptoKeyVersions/1",
                         "wrap": ring + "wrap", "wrap2": ring + "wrap-2"}
        else:
            self.token = kms_fakes.FakePkcs11Token(self.store, eddsa=eddsa,
                                                   bare_ec_point=bare_ec_point)
            module = kms_fakes.fake_pkcs11_module(self.token)
            monkeypatch.setitem(kms.CLIENT_FACTORIES, "pkcs11", lambda s: module)
            monkeypatch.setenv("LETHE_PKCS11_PIN", "1234")
            self.refs = {"envelope": "lethe-envelope-1", "envelope2": "lethe-envelope-2",
                         "release": "lethe-release", "device_ca": "lethe-device-ca",
                         "wrap": "lethe-wrap-1", "wrap2": "lethe-wrap-2"}
            self.extra = {"pkcs11_module": "/fake/libsofthsm2.so", "pkcs11_token_label": "lethe"}
        self.store.add_ed25519(self.refs["envelope"])
        self.store.add_ed25519(self.refs["envelope2"])
        self.store.add_p256(self.refs["release"])
        self.store.add_ed25519(self.refs["device_ca"])
        self.store.add_aes(self.refs["wrap"])
        self.store.add_aes(self.refs["wrap2"])

    def toml(self, **modes) -> str:
        settings = {"backend": self.name, **self.extra}
        settings.update(modes)
        return _toml(**settings)

    def full(self) -> str:
        """Everything in the KMS: the posture the README recommends."""
        return self.toml(wrap_key=self.refs["wrap"], secrets="wrapped",
                         envelope="kms", envelope_key=self.refs["envelope"],
                         release="kms", release_key=self.refs["release"],
                         device_ca="kms", device_ca_key=self.refs["device_ca"])


class KmsDeployment(Deployment):
    def __init__(self, tmp_path, config_text: str) -> None:
        data = tmp_path / "data"
        data.mkdir()
        (data / "shard-server.toml").write_text(config_text, encoding="utf-8")
        super().__init__(tmp_path)


def _private_key_files(data_dir: str) -> list[str]:
    """Every file in the deployment that holds plaintext key material."""
    found = []
    for root, _dirs, files in os.walk(data_dir):
        for name in files:
            path = os.path.join(root, name)
            with open(path, "rb") as handle:
                content = handle.read()
            if b"PRIVATE KEY-----" in content or name in ("data.key", "ip_salt.key"):
                found.append(os.path.relpath(path, data_dir))
    return sorted(found)


def _raw(public) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ---------------------------------------------------------------------------
# Unit level
# ---------------------------------------------------------------------------
def test_crc32c_matches_the_castagnoli_check_value():
    assert kms.crc32c(b"123456789") == 0xE3069283
    assert kms.crc32c(b"") == 0


def test_kms_settings_are_validated():
    assert kms.KmsSettings.from_dict({}).backend == "local"
    for bad, message in (
            ({"backend": "azure"}, "backend"),
            ({"bogus": "1"}, "unknown"),
            ({"envelope": "kms"}, "need a backend"),
            ({"backend": "aws", "secrets": "kms"}, "secrets"),
            ({"backend": "aws", "secrets": "wrapped"}, "wrap_key"),
            ({"backend": "aws", "release": "kms"}, "release_key"),
            ({"backend": "pkcs11"}, "pkcs11_module")):
        with pytest.raises(ValueError, match=message):
            kms.KmsSettings.from_dict(bad)


def test_config_rejects_a_bad_kms_table_at_load(tmp_path):
    from shard_server import config
    (tmp_path / "shard-server.toml").write_text(_toml(backend="aws", envelope="hsm"))
    with pytest.raises(ValueError, match="envelope"):
        config.load(str(tmp_path))


@pytest.mark.parametrize("name", ["aws", "gcp", "pkcs11"])
def test_backend_sign_wrap_and_public_key_round_trip(name, monkeypatch):
    provider = Provider(name, monkeypatch)
    backend = kms.open_backend(kms.KmsSettings.from_dict(
        {"backend": name, **provider.extra}))
    message = b"lethe" * 50
    ed = backend.public_key(provider.refs["envelope"])
    assert isinstance(ed, Ed25519PublicKey)
    ed.verify(backend.sign(provider.refs["envelope"], message, kms.ED25519), message)
    p256 = backend.public_key(provider.refs["release"])
    p256.verify(backend.sign(provider.refs["release"], message, kms.ECDSA_P256), message,
                ec.ECDSA(hashes.SHA256()))

    blob = kms.wrap(backend, provider.refs["wrap"], "data-key", b"k" * 32)
    assert b"k" * 32 not in blob
    assert kms.unwrap(backend, blob, "data-key") == b"k" * 32
    # A blob is bound to its role: the data key cannot be passed off as the IP salt.
    with pytest.raises(kms.KmsError):
        kms.unwrap(backend, blob, "ip-salt")
    record = json.loads(blob)
    record["purpose"] = "ip-salt"                      # relabel: the KMS context still binds it
    with pytest.raises(kms.KmsError):
        kms.unwrap(backend, json.dumps(record).encode(), "ip-salt")
    record["purpose"], record["backend"] = "data-key", "other"
    with pytest.raises(kms.KmsError, match="backend"):
        kms.unwrap(backend, json.dumps(record).encode(), "data-key")


def test_remote_p256_key_signs_like_a_local_key_but_never_exports(monkeypatch):
    provider = Provider("aws", monkeypatch)
    backend = kms.open_backend(kms.KmsSettings.from_dict({"backend": "aws"}))
    key = kms.remote_signer(backend, provider.refs["release"])
    assert isinstance(key, ec.EllipticCurvePrivateKey) and key.key_size == 256
    signature = key.sign(b"transcript", ec.ECDSA(hashes.SHA256()))
    key.public_key().verify(signature, b"transcript", ec.ECDSA(hashes.SHA256()))
    for call in (key.private_numbers, lambda: key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()),
            lambda: key.exchange(ec.ECDH(), key.public_key()),
            lambda: key.sign(b"x", ec.ECDSA(hashes.SHA384()))):
        with pytest.raises(kms.KmsUnsupported):
            call()
    # A KMS that answers with some other key's signature is caught before use.
    provider.store.lie = True
    with pytest.raises(kms.KmsError, match="does not verify"):
        key.sign(b"transcript", ec.ECDSA(hashes.SHA256()))


def test_pkcs11_reads_bare_and_der_ec_points(monkeypatch):
    for bare in (False, True):
        provider = Provider("pkcs11", monkeypatch, bare_ec_point=bare)
        backend = kms.open_backend(kms.KmsSettings.from_dict({"backend": "pkcs11",
                                                               **provider.extra}))
        assert kms.same_public_key(backend.public_key(provider.refs["envelope"]),
                                   provider.store.public(provider.refs["envelope"]))
        assert kms.same_public_key(backend.public_key(provider.refs["release"]),
                                   provider.store.public(provider.refs["release"]))


def test_pkcs11_wrong_pin_fails_closed(monkeypatch):
    provider = Provider("pkcs11", monkeypatch)
    monkeypatch.setenv("LETHE_PKCS11_PIN", "0000")
    backend = kms.open_backend(kms.KmsSettings.from_dict({"backend": "pkcs11",
                                                           **provider.extra}))
    with pytest.raises(kms.KmsError, match="PIN"):
        backend.public_key(provider.refs["envelope"])


@pytest.mark.skipif(importlib.util.find_spec("boto3") is not None,
                    reason="boto3 is installed; this checks the missing-extra message")
def test_missing_sdk_names_the_extra_to_install():
    with pytest.raises(kms.KmsError, match="pip install"):
        kms.open_backend(kms.KmsSettings.from_dict({"backend": "aws"}))


# ---------------------------------------------------------------------------
# Whole deployments
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["aws", "gcp", "pkcs11"])
def test_a_kms_deployment_keeps_no_key_material_on_disk(name, tmp_path, monkeypatch):
    provider = Provider(name, monkeypatch)
    dep = KmsDeployment(tmp_path, provider.full())
    assert _private_key_files(dep.data) == []
    assert os.path.exists(os.path.join(dep.data, "secrets", "data.key.wrapped"))

    # The keys in use are the provider's.
    service = dep.service
    assert kms.same_public_key(service.signer.public_keys()[1],
                               provider.store.public(provider.refs["envelope"]))
    assert kms.same_public_key(service.release_signer.private_key.public_key(),
                               provider.store.public(provider.refs["release"]))
    assert kms.same_public_key(service.device_ca.cert.public_key(),
                               provider.store.public(provider.refs["device_ca"]))

    # The whole protocol works: publish, issue (KMS-signed envelope and device
    # certificate), grant, launch-bound release (KMS-signed KR2), mutual TLS.
    build_id, shard = dep.publish()
    lic = dep.license()
    key, cred = dep.device(lic)
    envelope = env_mod.parse(cred.envelope)
    assert envelope.kms_key_id == 1
    provider.store.public(provider.refs["envelope"]).verify(envelope.signature,
                                                            envelope.signed_bytes)
    assert service.device_ca.device_key_of(cred.client_certificate, dep.clock.now) == \
        _raw(key.public_key())
    service.settings.client_cert_mode = "required"
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    bound_id, bound_shard = dep.publish(mode="kr2")
    stub = FakeStub()
    frame = dep.client.release(bound_id, cred, vector(), key, stub.hello)
    assert stub.open(frame, provider.store.public(provider.refs["release"]),
                     dep.clock.now // 1000) == bound_shard
    operations = {op for op, _ref in provider.store.calls}
    assert len(operations) >= 4           # signs, public keys, decrypts are all provider calls

    # Disabling the wrapping key in the provider makes the deployment unopenable.
    provider.store.disabled.add(provider.refs["wrap"])
    with pytest.raises(kms.KmsError):
        open_service(dep.data, clock_ms=dep.clock)


def test_hsm_without_eddsa_uses_wrapped_envelope_keys_and_a_p256_device_ca(
        tmp_path, monkeypatch):
    """A PKCS#11 token without CKM_EDDSA (or Cloud KMS at the HSM level): the
    envelope keyring falls back to wrapped Ed25519, the device CA to P-256."""
    provider = Provider("pkcs11", monkeypatch, eddsa=False)
    provider.store.add_p256("lethe-device-ca-p256")
    data = tmp_path / "probe"
    data.mkdir()
    (data / "shard-server.toml").write_text(provider.toml(
        envelope="kms", envelope_key=provider.refs["envelope"]))
    from shard_server.runtime import initialize
    with pytest.raises(kms.KmsError, match="CKR_MECHANISM_INVALID"):
        initialize(str(data))

    dep = KmsDeployment(tmp_path, provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped", envelope="wrapped",
        release="kms", release_key=provider.refs["release"],
        device_ca="kms", device_ca_key="lethe-device-ca-p256"))
    assert _private_key_files(dep.data) == []
    ca_public = dep.service.device_ca.cert.public_key()
    assert isinstance(ca_public, ec.EllipticCurvePublicKey)
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    assert dep.service.device_ca.device_key_of(cred.client_certificate, dep.clock.now) == \
        _raw(key.public_key())
    dep.service.settings.client_cert_mode = "required"
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    # The envelope key rotates as another wrapped key.
    assert dep.service.signer.rotate() == 2
    assert os.path.exists(os.path.join(dep.data, "keys", "signing-2.key.wrapped"))


def test_rotating_to_a_non_ed25519_kms_key_is_refused(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.full())
    with pytest.raises(kms.KmsUnsupported, match="wrapped"):
        dep.service.signer.rotate(kms_ref=provider.refs["release"])        # a P-256 key
    with pytest.raises(ValueError, match="--kms-key"):
        dep.service.signer.rotate()


def test_kms_outage_stops_new_envelopes_but_not_grants(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped",
        envelope="kms", envelope_key=provider.refs["envelope"]))
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license(max_devices=2))
    provider.store.fail_sign = True
    with pytest.raises(ShardClientError) as exc:
        dep.device(dep.service.create_license("orion"))
    assert code_of(exc)[0] == 500
    status, health = dep.service.health()
    assert status == 200 and health["status"] == "healthy" and health["kms_status"] == "degraded"
    # Envelopes are verified locally against the cached public key.
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    provider.store.fail_sign = False
    dep.device(dep.service.create_license("orion"))
    assert dep.service.health()[1]["kms_status"] == "healthy"


def test_migrating_a_local_deployment_into_the_kms(tmp_path, monkeypatch, capsys):
    """Local files -> [kms]: rotate to a KMS envelope key, wrap the data key and
    release key (same keys, so no repacking), move the device CA into the KMS."""
    provider = Provider("aws", monkeypatch)
    dep = Deployment(tmp_path)
    build_id, shard = dep.publish()
    lic = dep.license(max_devices=3)
    key, cred = dep.device(lic)
    release_before = dep.service.release_signer.public_pem()
    data = dep.data

    with open(os.path.join(data, "shard-server.toml"), "a", encoding="utf-8") as handle:
        handle.write("\n" + provider.toml(
            wrap_key=provider.refs["wrap"], secrets="wrapped",
            envelope="kms", release="wrapped",
            device_ca="kms", device_ca_key=provider.refs["device_ca"]))
    os.replace(os.path.join(data, "tls", "device-ca.pem"),
               os.path.join(tmp_path, "old-device-ca.pem"))
    with pytest.raises(PlaintextKeyError, match="keys rewrap"):
        open_service(data, clock_ms=dep.clock)

    def cli(*args) -> str:
        assert cli_main(["--data", data, *args]) == 0
        return capsys.readouterr().out

    out = cli("keys", "rotate", "--kms-key", provider.refs["envelope"])
    assert "active signing key is now 2" in out
    cli("keys", "rewrap")
    with pytest.raises(PlaintextKeyError):                   # plaintext copies still there
        open_service(data, clock_ms=dep.clock)
    listing = json.loads(cli("keys", "list"))
    assert listing["kms"]["envelope"] == "kms" and listing["plaintext_leftovers"]
    assert [k["kind"] for k in listing["envelope_keys"]] == ["public", "kms"]
    out = cli("keys", "rewrap", "--remove-plaintext")
    assert "removed" in out
    assert [p for p in _private_key_files(data) if "device-ca" not in p] == []
    # The old local device CA key is not deleted for you: it is not migrated.
    assert _private_key_files(data) == [os.path.join("keys", "device-ca.key")]
    os.replace(os.path.join(data, "keys", "device-ca.key"), tmp_path / "old-device-ca.key")

    service = open_service(data, clock_ms=dep.clock)
    assert service.release_signer.public_pem() == release_before        # no repack needed
    dep.service = service
    from shard_server.app import ShardApp
    from shard_server.client import ShardClient
    from tests.test_shard_server import wsgi_transport
    dep.app = ShardApp(service)
    dep.client = ShardClient(wsgi_transport(dep.app), clock_ms=dep.clock)
    # The old envelope (key 1, now verify-only) still verifies; the shard
    # stored under the old plaintext data key still opens.
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    fresh = dep.client.rechallenge(cred, vector(), key)
    assert env_mod.parse(fresh.envelope).kms_key_id == 2
    assert service.device_ca.device_key_of(fresh.client_certificate, dep.clock.now)
    # A rotated-out key cannot sign any more: its private half is gone.
    assert not any(name.startswith("signing-1") for name in os.listdir(
        os.path.join(data, "keys")))


@pytest.mark.parametrize("name", ["aws", "gcp", "pkcs11"])
def test_keys_rewrap_moves_everything_to_a_new_wrapping_key(name, tmp_path, monkeypatch,
                                                            capsys):
    provider = Provider(name, monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped", envelope="wrapped",
        release="wrapped", device_ca="wrapped"))
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    assert _private_key_files(dep.data) == []

    assert cli_main(["--data", dep.data, "keys", "rewrap", "--to", provider.refs["wrap2"]]) == 0
    out = capsys.readouterr().out
    assert "set [kms] wrap_key" in out
    blobs = [os.path.join(root, f) for root, _d, files in os.walk(dep.data)
             for f in files if f.endswith(".wrapped")]
    # data key, ip salt, envelope key, release key, device CA and its P-256
    # issuer, activation key
    assert len(blobs) == 7
    for path in blobs:
        with open(path, "rb") as handle:
            assert kms.wrapped_key_ref(handle.read()) == provider.refs["wrap2"]
    # Idempotent: a second run changes nothing.
    assert cli_main(["--data", dep.data, "keys", "rewrap", "--to", provider.refs["wrap2"]]) == 0
    assert "rewrapped" not in capsys.readouterr().out
    # --force re-encrypts in place (new key material after a provider-side rotation).
    assert cli_main(["--data", dep.data, "keys", "rewrap", "--to", provider.refs["wrap2"],
                     "--force"]) == 0
    assert capsys.readouterr().out.count("rewrapped") == 7

    # With the old wrapping key gone, the deployment still opens and serves.
    provider.store.disabled.add(provider.refs["wrap"])
    service = open_service(dep.data, clock_ms=dep.clock)
    from shard_server.app import ShardApp
    from shard_server.client import ShardClient
    from tests.test_shard_server import wsgi_transport
    client = ShardClient(wsgi_transport(ShardApp(service)), clock_ms=dep.clock)
    assert client.grant(build_id, cred, vector(), key).shard == shard


@pytest.mark.parametrize("name,ca_kind", [("aws", "ed25519"), ("pkcs11", "p256")])
def test_kms_device_ca_certificates_pass_a_real_tls_handshake(name, ca_kind, tmp_path,
                                                              monkeypatch):
    """Certificates whose signature came from the KMS (spliced into the TBS) are
    accepted by OpenSSL as the device CA and as device client certificates."""
    import dataclasses
    import threading

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from shard_server.app import ShardApp, serve
    from shard_server.client import ShardClient, raw_public
    provider = Provider(name, monkeypatch)
    ca_ref = provider.refs["device_ca"]
    if ca_kind == "p256":
        ca_ref += "-p256"
        provider.store.add_p256(ca_ref)
    data = tmp_path / "deploy"
    data.mkdir()
    (data / "shard-server.toml").write_text(provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped", envelope="kms",
        envelope_key=provider.refs["envelope"], release="kms",
        release_key=provider.refs["release"], device_ca="kms", device_ca_key=ca_ref))
    assert cli_main(["--data", str(data), "init", "--hostname", "localhost"]) == 0
    service = open_service(str(data))
    assert service.settings.client_cert_mode == "required"
    server = serve(ShardApp(service), "127.0.0.1", 0, tls_cert=service.settings.tls_cert,
                   tls_key=service.settings.tls_key, device_ca=service.settings.device_ca_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = ShardClient.connect(f"https://localhost:{server.server_address[1]}",
                                     pin_pem=str(data / "tls" / "ca.pem"))
        service.add_product("orion")
        lic = service.create_license("orion")
        key = Ed25519PrivateKey.generate()
        cred = client.issue(lic, vector(), key)
        assert service.device_ca.device_key_of(cred.client_certificate,
                                               int(time.time() * 1000)) == raw_public(key)
        # verify needs mutual TLS ("required"): the KMS-made certificate gets through.
        assert client.verify(cred, vector(), key)["outcome"] == "pass"
        with pytest.raises(ShardClientError) as exc:
            client.verify(dataclasses.replace(cred, client_certificate=b""), vector(), key)
        assert code_of(exc) == (401, "client_certificate_required")
    finally:
        server.shutdown()
        server.server_close()


def test_a_failed_kms_init_can_be_rerun(tmp_path, monkeypatch):
    """init that the HSM refuses (here: no CKM_EDDSA) leaves no half-made
    deployment behind, so the operator can fix [kms] and run init again."""
    provider = Provider("pkcs11", monkeypatch, eddsa=False)
    data = tmp_path / "data"
    data.mkdir()
    (data / "shard-server.toml").write_text(provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped",
        envelope="kms", envelope_key=provider.refs["envelope"]))
    from shard_server.runtime import initialize
    with pytest.raises(kms.KmsError, match="CKR_MECHANISM_INVALID"):
        initialize(str(data))
    assert not (data / "keys").exists()
    assert not list((data / "secrets").iterdir())
    (data / "shard-server.toml").write_text(provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped", envelope="wrapped"))
    initialize(str(data))
    assert open_service(str(data)).signer.active_key_id == 1


def test_remove_plaintext_never_deletes_a_key_the_wrapped_copy_does_not_hold(
        tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(
        wrap_key=provider.refs["wrap"], envelope="wrapped", release="wrapped"))
    keys_dir = os.path.join(dep.data, "keys")
    stray = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    release_path = os.path.join(keys_dir, "release-signing.key")
    with open(release_path, "wb") as handle:
        handle.write(stray)
    with pytest.raises(kms.KmsError, match="not removed"):
        cli_main(["--data", dep.data, "keys", "rewrap", "--remove-plaintext"])
    assert os.path.exists(release_path)
    os.remove(release_path)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    envelope_path = os.path.join(keys_dir, "signing-1.pem")
    with open(envelope_path, "wb") as handle:
        handle.write(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    with pytest.raises(kms.KmsError, match="not removed"):
        cli_main(["--data", dep.data, "keys", "rewrap", "--remove-plaintext"])
    assert os.path.exists(envelope_path)


def test_wrapped_secrets_refuse_an_environment_override(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(wrap_key=provider.refs["wrap"],
                                                 secrets="wrapped"))
    monkeypatch.setenv("LETHE_SHARD_DATA_KEY", secrets.token_hex(32))
    with pytest.raises(ValueError, match="unset it"):
        open_service(dep.data, clock_ms=dep.clock)


# ---------------------------------------------------------------------------
# Opt-in: a real PKCS#11 token (SoftHSM2)
# ---------------------------------------------------------------------------
SOFTHSM_MODULE = os.environ.get("LETHE_SOFTHSM2_MODULE", "")


@pytest.mark.skipif(not SOFTHSM_MODULE or importlib.util.find_spec("pkcs11") is None,
                    reason="set LETHE_SOFTHSM2_MODULE (path of libsofthsm2) with an "
                           "initialized token, and install python-pkcs11, to run")
def test_softhsm2_end_to_end(tmp_path, monkeypatch):
    """Needs: ``softhsm2-util --init-token --free --label lethe-test --pin 1234
    --so-pin 5678`` (override with LETHE_SOFTHSM2_TOKEN / LETHE_SOFTHSM2_PIN)."""
    import pkcs11
    label = os.environ.get("LETHE_SOFTHSM2_TOKEN", "lethe-test")
    pin = os.environ.get("LETHE_SOFTHSM2_PIN", "1234")
    suffix = secrets.token_hex(4)
    refs = {name: f"lethe-{name}-{suffix}" for name in ("wrap", "release", "envelope")}
    token = pkcs11.lib(SOFTHSM_MODULE).get_token(token_label=label)
    with token.open(user_pin=pin, rw=True) as session:
        session.generate_key(pkcs11.KeyType.AES, 256, label=refs["wrap"], store=True)
        p256 = session.create_domain_parameters(
            pkcs11.KeyType.EC, {pkcs11.Attribute.EC_PARAMS: bytes.fromhex("06082a8648ce3d030107")},
            local=True)
        p256.generate_keypair(store=True, label=refs["release"])
        eddsa = pkcs11.Mechanism.EDDSA in set(token.slot.get_mechanisms())
        if eddsa:
            ed = session.create_domain_parameters(
                pkcs11.KeyType.EC_EDWARDS,
                {pkcs11.Attribute.EC_PARAMS: bytes.fromhex("06032b6570")}, local=True)
            ed.generate_keypair(mechanism=pkcs11.Mechanism.EC_EDWARDS_KEY_PAIR_GEN,
                                store=True, label=refs["envelope"])
    monkeypatch.setenv("LETHE_PKCS11_PIN", pin)
    modes = {"backend": "pkcs11", "pkcs11_module": SOFTHSM_MODULE.replace("\\", "/"),
             "pkcs11_token_label": label, "wrap_key": refs["wrap"], "secrets": "wrapped",
             "release": "kms", "release_key": refs["release"], "device_ca": "wrapped"}
    modes.update({"envelope": "kms", "envelope_key": refs["envelope"]} if eddsa
                 else {"envelope": "wrapped"})
    dep = KmsDeployment(tmp_path, _toml(**modes))
    assert _private_key_files(dep.data) == []
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    bound_id, bound_shard = dep.publish(mode="kr2")
    stub = FakeStub()
    frame = dep.client.release(bound_id, cred, vector(), key, stub.hello)
    assert stub.open(frame, dep.service.release_signer.private_key.public_key(),
                     dep.clock.now // 1000) == bound_shard
