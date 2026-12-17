"""Shard server key operations: data-key rotation, missing role keys, owner-only
files, and the cost of an unauthenticated CRL request.

Regression tests for red-team findings RT-13 (data.key could never be
rotated, and a KMS migration kept it), RT-34 (a missing role key was silently
regenerated), RT-15 (on Windows every key inherited the data directory's ACL)
and RT-14 (every CRL GET cost one, possibly KMS, signature).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import uuid

import pytest
from cryptography.exceptions import InvalidTag

from shard_server import config, kms
from shard_server.__main__ import main as cli_main
from shard_server.app import ShardApp
from shard_server.client import ShardClient, ShardClientError
from shard_server.keys import MissingKeyError, ShardVault, data_key_id
from shard_server.protocol import UNKNOWN_LICENSE, crl_message
from shard_server.runtime import (
    DataKeyMismatchError,
    ExposedSecretError,
    PlaintextKeyError,
    open_service,
    secret_paths,
)
from tests.test_shard_kms import KmsDeployment, Provider, _private_key_files
from tests.test_shard_server import (
    DAY,
    HOUR,
    Deployment,
    code_of,
    vector,
    wsgi_transport,
)

WINDOWS = os.name == "nt"


def _reopen(dep) -> None:
    """Restart: a fresh service, app and client over the same data directory."""
    dep.service = open_service(dep.data, clock_ms=dep.clock)
    dep.app = ShardApp(dep.service)
    dep.client = ShardClient(wsgi_transport(dep.app), clock_ms=dep.clock,
                             envelope_keys=dep.service.signer.public_keys())


def _sealed(data_dir: str) -> dict[str, bytes]:
    conn = sqlite3.connect(os.path.join(data_dir, "shard.db"))
    try:
        return dict(conn.execute("SELECT build_id, shard_sealed FROM builds"))
    finally:
        conn.close()


def _recorded_key_id(data_dir: str) -> str | None:
    conn = sqlite3.connect(os.path.join(data_dir, "shard.db"))
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'data_key_id'").fetchone()
    finally:
        conn.close()
    return row[0] if row else None


def _data_key(dep) -> bytes:
    """The data key on disk (unwrapped through the deployment's KMS when wrapped)."""
    secrets_dir = os.path.join(dep.data, "secrets")
    wrapped = os.path.join(secrets_dir, "data.key.wrapped")
    if os.path.exists(wrapped):
        settings = config.load(dep.data)
        backend = kms.open_backend(kms.KmsSettings.from_dict(settings.kms))
        return kms.read_wrapped(wrapped, backend, "data-key")
    with open(os.path.join(secrets_dir, "data.key"), "rb") as handle:
        return handle.read()


def _cli(data_dir: str, *args: str) -> int:
    return cli_main(["--data", data_dir, *args])


def _deployment(kind: str, tmp_path, monkeypatch):
    if kind == "local":
        return Deployment(tmp_path)
    provider = Provider("aws", monkeypatch)
    if kind == "wrapped":
        return KmsDeployment(tmp_path, provider.toml(
            wrap_key=provider.refs["wrap"], secrets="wrapped", envelope="wrapped",
            release="wrapped", device_ca="wrapped"))
    return KmsDeployment(tmp_path, provider.full())                # everything in the KMS


# ---------------------------------------------------------------------------
# RT-13: data-key rotation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["local", "wrapped", "kms"])
def test_rotate_data_key_reseals_every_stored_shard(kind, tmp_path, monkeypatch, capsys):
    dep = _deployment(kind, tmp_path, monkeypatch)
    builds = [dep.publish() for _ in range(3)]
    key, cred = dep.device(dep.license())
    old_key = _data_key(dep)
    before = _sealed(dep.data)
    assert _recorded_key_id(dep.data) == data_key_id(old_key)          # init records it
    running = dep.service                                               # keeps the old key

    assert _cli(dep.data, "keys", "rotate-data-key") == 0
    assert "3 stored shard(s) re-sealed" in capsys.readouterr().out
    new_key = _data_key(dep)
    assert new_key != old_key and len(new_key) == 32
    assert _recorded_key_id(dep.data) == data_key_id(new_key)
    assert not any(name.endswith(".next") for name in os.listdir(
        os.path.join(dep.data, "secrets")))
    after = _sealed(dep.data)
    assert set(after) == set(before)
    for build_id, blob in after.items():
        assert blob != before[build_id]
        with pytest.raises(InvalidTag):                  # the old key opens nothing stored
            ShardVault(old_key).open(build_id, blob)
        assert ShardVault(new_key).open(build_id, blob) == \
            ShardVault(old_key).open(build_id, before[build_id])

    # A worker still holding the old key must not seal a shard nobody could open.
    with pytest.raises(ShardClientError) as exc:
        dep.publish()
    assert code_of(exc)[0] == 500
    assert set(_sealed(dep.data)) == set(before)
    del running

    _reopen(dep)
    for build_id, shard in builds:
        assert dep.client.grant(build_id, cred, vector(), key).shard == shard
    build_id, shard = dep.publish()
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard


def test_rotate_data_key_finishes_or_discards_an_interrupted_run(tmp_path, monkeypatch, capsys):
    import shard_server.runtime as runtime
    dep = Deployment(tmp_path)
    build_id, shard = dep.publish()
    key, cred = dep.device(dep.license())
    data_key = os.path.join(dep.data, "secrets", "data.key")
    old = open(data_key, "rb").read()

    # Killed after the re-seal committed, before the new key file was swapped in.
    real_replace = os.replace

    def crash(src, dst):
        if str(dst).endswith("data.key"):
            raise KeyboardInterrupt
        return real_replace(src, dst)
    monkeypatch.setattr(runtime.os, "replace", crash)
    with pytest.raises(KeyboardInterrupt):
        runtime.rotate_data_key(dep.data)
    monkeypatch.setattr(runtime.os, "replace", real_replace)
    assert open(data_key, "rb").read() == old
    assert os.path.exists(data_key + ".next")
    with pytest.raises(DataKeyMismatchError, match="run it again"):
        open_service(dep.data, clock_ms=dep.clock)

    assert _cli(dep.data, "keys", "rotate-data-key") == 0
    assert "finished an interrupted data-key rotation" in capsys.readouterr().out
    assert open(data_key, "rb").read() != old and not os.path.exists(data_key + ".next")
    _reopen(dep)
    assert dep.client.grant(build_id, cred, vector(), key).shard == shard

    # A run that fails before its commit changes nothing (here: a shard that
    # does not open under the current key).
    current = open(data_key, "rb").read()
    conn = sqlite3.connect(os.path.join(dep.data, "shard.db"))
    conn.execute("INSERT INTO builds (build_id, product_id, publisher_id, shard_sealed, "
                 "reason, published_ms, expires_ms, revoked) SELECT ?, product_id, "
                 "publisher_id, ?, reason, published_ms, expires_ms, revoked FROM builds "
                 "LIMIT 1",
                 ("ab" * 32, ShardVault(secrets.token_bytes(32)).seal("ab" * 32, b"x" * 32)))
    conn.commit()
    conn.close()
    with pytest.raises(DataKeyMismatchError, match="nothing was changed"):
        runtime.rotate_data_key(dep.data)
    assert open(data_key, "rb").read() == current
    assert not os.path.exists(data_key + ".next")
    assert _recorded_key_id(dep.data) == data_key_id(current)


def test_rotate_data_key_refuses_a_data_key_from_the_environment(tmp_path, monkeypatch):
    dep = Deployment(tmp_path)
    monkeypatch.setenv("LETHE_SHARD_DATA_KEY", _data_key(dep).hex())
    with pytest.raises(ValueError, match="secret manager"):
        _cli(dep.data, "keys", "rotate-data-key")


def test_a_kms_migration_replaces_the_data_key(tmp_path, monkeypatch, capsys):
    """README "Migrating an existing deployment": a copy of the pre-migration
    data.key (the step-1 backup) opens nothing the migrated server stores."""
    provider = Provider("aws", monkeypatch)
    dep = Deployment(tmp_path)
    build1, shard1 = dep.publish()
    key, cred = dep.device(dep.license())
    backup_key = _data_key(dep)                                    # step 1: backup
    with open(os.path.join(dep.data, "shard-server.toml"), "a", encoding="utf-8") as handle:
        handle.write("\n" + provider.toml(wrap_key=provider.refs["wrap"], secrets="wrapped",
                                          envelope="kms", release="wrapped",
                                          device_ca="wrapped"))
    assert _cli(dep.data, "keys", "rotate", "--kms-key", provider.refs["envelope"]) == 0
    assert _cli(dep.data, "keys", "rewrap") == 0
    assert "NEW data key; 1 stored shard(s) re-sealed" in capsys.readouterr().out
    with pytest.raises(PlaintextKeyError):              # the replaced data.key is still there
        open_service(dep.data, clock_ms=dep.clock)
    assert _cli(dep.data, "keys", "rewrap", "--remove-plaintext") == 0
    assert "(the replaced data key)" in capsys.readouterr().out
    assert sorted(os.listdir(os.path.join(dep.data, "secrets"))) == \
        ["data.key.wrapped", "ip_salt.key.wrapped"]
    assert _private_key_files(dep.data) == []

    _reopen(dep)
    assert dep.client.grant(build1, cred, vector(), key).shard == shard1
    dep.clock.now += 120 * DAY
    build2, _ = dep.publish()
    for build_id, blob in _sealed(dep.data).items():
        with pytest.raises(InvalidTag):
            ShardVault(backup_key).open(build_id, blob)
    assert data_key_id(_data_key(dep)) == _recorded_key_id(dep.data) != data_key_id(backup_key)
    assert build2


def test_init_under_kms_makes_a_fresh_wrapped_data_key(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    data = tmp_path / "data"
    (data / "secrets").mkdir(parents=True)
    stale = secrets.token_bytes(32)                     # e.g. left from an older deployment
    (data / "secrets" / "data.key").write_bytes(stale)
    (data / "shard-server.toml").write_text(provider.full(), encoding="utf-8")
    from shard_server.runtime import initialize
    initialize(str(data))
    backend = kms.open_backend(kms.KmsSettings.from_dict(config.load(str(data)).kms))
    fresh = kms.read_wrapped(str(data / "secrets" / "data.key.wrapped"), backend, "data-key")
    assert fresh != stale
    assert _recorded_key_id(str(data)) == data_key_id(fresh)
    with pytest.raises(PlaintextKeyError):              # the stale plaintext is not accepted
        open_service(str(data))


def test_a_wrong_data_key_is_refused_at_start(tmp_path, monkeypatch):
    dep = Deployment(tmp_path)
    dep.publish()
    monkeypatch.setenv("LETHE_SHARD_DATA_KEY", secrets.token_hex(32))
    with pytest.raises(DataKeyMismatchError, match="not the one the stored shards"):
        open_service(dep.data, clock_ms=dep.clock)


# ---------------------------------------------------------------------------
# RT-34: a missing role key is an error, never silently replaced
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("missing,role", [
    ("keys/release-signing.key", "release"),
    ("keys/activation-signing.key", "activation"),
    ("keys/device-ca.key", "device-ca"),
    ("keys/device-ca-p256.key", "device-ca"),
])
def test_a_missing_role_key_is_an_error_not_a_new_key(missing, role, tmp_path, capsys):
    dep = Deployment(tmp_path)
    release_before = dep.service.release_signer.public_pem()
    path = os.path.join(dep.data, *missing.split("/"))
    shutil.move(path, tmp_path / "offline")
    tls_before = open(os.path.join(dep.data, "tls", "device-ca.pem"), "rb").read()

    for strict in (True, False):
        with pytest.raises(MissingKeyError, match=f"keys create {role}"):
            open_service(dep.data, clock_ms=dep.clock, strict=strict)
    for command in (["serve"], ["keys", "export-release"], ["keys", "list"],
                    ["license", "list"], ["audit", "verify"]):
        with pytest.raises(MissingKeyError):
            _cli(dep.data, *command)
    assert not os.path.exists(path)                                     # nothing was made
    assert open(os.path.join(dep.data, "tls", "device-ca.pem"), "rb").read() == tls_before
    capsys.readouterr()

    # Restoring the file is the fix; nothing changed meanwhile.
    shutil.move(tmp_path / "offline", path)
    assert open_service(dep.data, clock_ms=dep.clock).release_signer.public_pem() == \
        release_before
    with pytest.raises(FileExistsError):                # keys create never replaces a key
        _cli(dep.data, "keys", "create", role)

    # Or, when it is really lost, an explicit `keys create`.
    os.remove(path)
    assert _cli(dep.data, "keys", "create", role) == 0
    assert os.path.exists(path)
    service = open_service(dep.data, clock_ms=dep.clock)
    if role == "release":
        assert service.release_signer.public_pem() != release_before


def test_a_missing_device_ca_certificate_keeps_its_key(tmp_path):
    dep = Deployment(tmp_path)
    cert = os.path.join(dep.data, "tls", "device-ca.pem")
    key = os.path.join(dep.data, "keys", "device-ca.key")
    key_bytes = open(key, "rb").read()
    os.remove(cert)
    with pytest.raises(MissingKeyError, match="device-ca.pem is missing"):
        open_service(dep.data, clock_ms=dep.clock)
    assert open(key, "rb").read() == key_bytes                     # not deleted, not replaced
    with pytest.raises(FileExistsError, match="move the key aside"):
        _cli(dep.data, "keys", "create", "device-ca")
    os.remove(key)
    assert _cli(dep.data, "keys", "create", "device-ca") == 0
    assert open_service(dep.data, clock_ms=dep.clock).device_ca is not None


def test_a_missing_wrapped_role_key_is_an_error(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(
        wrap_key=provider.refs["wrap"], secrets="wrapped", release="wrapped"))
    path = os.path.join(dep.data, "keys", "release-signing.key.wrapped")
    os.remove(path)
    with pytest.raises(MissingKeyError, match="keys create release"):
        open_service(dep.data, clock_ms=dep.clock)
    assert not os.path.exists(path)
    assert _cli(dep.data, "keys", "create", "release") == 0
    assert os.path.exists(path)
    assert os.path.join("keys", "release-signing.key") not in _private_key_files(dep.data)
    open_service(dep.data, clock_ms=dep.clock)


# ---------------------------------------------------------------------------
# RT-15: owner-only keys, secrets and database
# ---------------------------------------------------------------------------
_BROAD = ("Everyone", "BUILTIN\\Users", "Authenticated Users")


def _icacls(path) -> str:
    return subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout


def _open_folder(path) -> None:
    """A folder like C:\\: every local user inherits read, and modify."""
    path.mkdir(parents=True)
    out = subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:(OI)(CI)(RX)",
                          "*S-1-5-11:(OI)(CI)(M)"], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr


@pytest.mark.skipif(not WINDOWS, reason="Windows DACLs")
def test_windows_keys_secrets_and_database_are_owner_only(tmp_path):
    parent = tmp_path / "open"
    _open_folder(parent)
    assert "Everyone" in _icacls(parent)
    data = parent / "deploy"
    assert _cli(str(data), "init", "--hostname", "localhost") == 0
    assert _cli(str(data), "metrics-token") == 0
    service = open_service(str(data))
    service.add_product("orion")                           # the database has been written
    settings = config.load(str(data))
    sensitive = secret_paths(settings)
    names = {os.path.relpath(p, data) for p in sensitive}
    assert {os.path.join("secrets", "data.key"), os.path.join("secrets", "ip_salt.key"),
            os.path.join("keys", "release-signing.key"), os.path.join("tls", "ca.key"),
            os.path.join("tls", "server.key"), "shard.db"} <= names
    for root, dirs, files in os.walk(data):
        for name in dirs + files:
            listing = _icacls(os.path.join(root, name))
            assert not any(who in listing for who in _BROAD), listing
    for path in [data, data / "keys", data / "secrets", data / "tls",
                 data / "secrets" / "data.key", data / "shard.db"]:
        listing = _icacls(path)
        assert "(I)" not in listing, listing                     # explicit and protected
        assert "NT AUTHORITY\\SYSTEM:" in listing and "BUILTIN\\Administrators:" in listing


@pytest.mark.skipif(not WINDOWS, reason="Windows DACLs")
@pytest.mark.parametrize("target", [os.path.join("secrets", "data.key"),
                                    os.path.join("keys", "signing-1.pem"), "shard.db"])
def test_windows_start_is_refused_while_a_secret_is_open_to_every_user(target, tmp_path,
                                                                      capsys):
    dep = Deployment(tmp_path)
    path = os.path.join(dep.data, target)
    out = subprocess.run(["icacls", path, "/grant", "*S-1-5-32-545:(R)"], capture_output=True,
                         text=True)
    assert out.returncode == 0
    with pytest.raises(ExposedSecretError, match="BUILTIN\\\\Users"):
        open_service(dep.data, clock_ms=dep.clock)
    with pytest.raises(ExposedSecretError, match="keys protect"):
        _cli(dep.data, "license", "list")
    assert _cli(dep.data, "keys", "protect") == 0
    assert "BUILTIN\\Users" not in _icacls(path)
    open_service(dep.data, clock_ms=dep.clock)


@pytest.mark.skipif(WINDOWS, reason="POSIX modes")
def test_posix_data_directory_is_0700_and_secrets_0600(tmp_path):
    import stat
    data = tmp_path / "deploy"
    assert _cli(str(data), "init", "--hostname", "localhost") == 0
    open_service(str(data)).add_product("orion")

    def mode(path) -> int:
        return stat.S_IMODE(os.stat(path).st_mode)
    assert mode(data) == 0o700
    for name in ("keys", "secrets", "tls"):
        assert mode(data / name) == 0o700
    for path in secret_paths(config.load(str(data))):
        assert mode(path) & 0o077 == 0, path
    assert mode(data / "shard.db") == 0o600


# ---------------------------------------------------------------------------
# RT-14: CRL signatures are bounded, and IPv6 is limited per /64
# ---------------------------------------------------------------------------
def _crl(dep, license_id: str, ip: str = "203.0.113.7"):
    status, _h, body = wsgi_transport(dep.app, ip=ip)(
        "GET", f"/api/shard/v3/crl/{license_id}", {"X-Shard-Protocol": "3.0.0"}, None)
    return status, json.loads(body) if body else None


def test_crl_signs_once_per_license_state_and_bucket(dep_with_sign_counter):
    dep, signs = dep_with_sign_counter
    lic = dep.license()
    dep.device(lic)
    start = len(signs)
    first = [_crl(dep, lic) for _ in range(10)]
    assert len(signs) - start == 1                                 # signed once, then reused
    assert all(entry == first[0] for entry in first)
    assert dep.client.crl(lic) is None and len(signs) - start == 1

    dep.service.set_license_status(lic, "revoked", reason="abuse")  # a new state
    _status, revoked = _crl(dep, lic)
    assert revoked["cutoff_tier"] == "hard" and len(signs) - start == 2
    _crl(dep, lic)
    assert len(signs) - start == 2
    dep.clock.now += HOUR                                          # the next bucket
    _crl(dep, lic)
    assert len(signs) - start == 3

    # Unknown IDs share one signed entry per bucket: random UUIDs cost nothing.
    start = len(signs)
    answers = [_crl(dep, str(uuid.uuid4()), ip=f"198.51.100.{i}") for i in range(25)]
    assert len(signs) - start == 1
    for status, entry in answers:
        assert status == 200 and entry == answers[0][1]
        assert entry["license_id"] == UNKNOWN_LICENSE and entry["reason"] == "unknown_license"
        assert dep.service.signer.verify(entry["kms_key_id"],
                                         base64.b64decode(entry["signature"]),
                                         crl_message(entry))
    with pytest.raises(ShardClientError, match="does not know this license"):
        dep.client.crl(str(uuid.uuid4()))


def test_crl_requests_do_not_drain_the_kms_sign_quota(tmp_path, monkeypatch):
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.full())
    lic = dep.license()

    def kms_signs() -> int:
        return sum(1 for op, _ref in provider.store.calls if op == "kms:Sign")
    assert kms_signs() > 0
    start = kms_signs()
    for i in range(50):
        _crl(dep, str(uuid.uuid4()), ip=f"2001:db8:{i:x}::1")
        _crl(dep, lic, ip=f"2001:db8:{i:x}::2")
    assert kms_signs() - start == 2                        # the shared entry, and the license


def test_ipv6_clients_are_rate_limited_per_64(dep):
    dep.service.settings.rate_limits["crl:ip"] = 3
    lic = dep.license()
    for host in (1, 2, 3):
        assert _crl(dep, lic, ip=f"2001:db8:1:2::{host}")[0] == 200
    status, body = _crl(dep, lic, ip="2001:db8:1:2:ffff:ffff:ffff:fffe")   # same /64
    assert status == 429 and body["code"] == "rate_limit_exceeded"
    assert _crl(dep, lic, ip="2001:db8:1:3::1")[0] == 200                 # another /64
    for _ in range(3):
        assert _crl(dep, lic, ip="192.0.2.1")[0] == 200
    assert _crl(dep, lic, ip="::ffff:192.0.2.1")[0] == 429                # mapped = same IPv4
    assert _crl(dep, lic, ip="192.0.2.2")[0] == 200                       # IPv4 per address


@pytest.fixture
def dep(tmp_path):
    return Deployment(tmp_path)


@pytest.fixture
def dep_with_sign_counter(tmp_path, monkeypatch):
    deployment = Deployment(tmp_path)
    signs = []
    real_sign = deployment.service.signer.sign

    def counting(message):
        signs.append(message)
        return real_sign(message)
    monkeypatch.setattr(deployment.service.signer, "sign", counting)
    return deployment, signs
