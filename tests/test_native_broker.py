"""The native broker (broker/, lethe_broker.exe) against the real shard server.

Skipped unless the broker is built (``broker/build_broker.ps1``, or point
LETHE_NATIVE_BROKER at the EXE). The launch test also needs the native stub
and a sample EXE (LETHE_NATIVE_STUB_PATH, LETHE_NATIVE_SAMPLE_EXE), exactly as
``test_native_pack_publish_grant_and_launch`` does.

Every registration is deleted again with ``forget``, which also deletes the
broker's TPM (or software KSP) keys.
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packer import orchestrator
from shard_server.__main__ import main as cli_main
from shard_server.app import ShardApp, serve
from shard_server.client import raw_public
from shard_server.hwid import HwidVector
from shard_server.runtime import open_service

ROOT = Path(__file__).resolve().parents[1]
DAY_MS = 86_400_000
BROKER = os.environ.get("LETHE_NATIVE_BROKER") or str(
    ROOT / "broker" / "build" / "Release" / "lethe_broker.exe")

pytestmark = [
    pytest.mark.skipif(os.name != "nt", reason="the native broker is Windows-only"),
    pytest.mark.skipif(not os.path.isfile(BROKER), reason="native broker not built "
                       "(broker/build_broker.ps1 or LETHE_NATIVE_BROKER)"),
]


def broker(state: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run([BROKER, "--state", str(state), *args], capture_output=True,
                          timeout=timeout)


class Server:
    """serve() with the deployment's private CA and an adjustable clock."""

    def __init__(self, tmp_path: Path) -> None:
        self.data = str(tmp_path / "deploy")
        cli_main(["--data", self.data, "init", "--hostname", "localhost"])
        self.offset_ms = 0
        self.service = open_service(
            self.data, clock_ms=lambda: int(time.time() * 1000) + self.offset_ms)
        assert self.service.settings.client_cert_mode == "required"
        self.httpd = serve(ShardApp(self.service), "127.0.0.1", 0,
                           tls_cert=self.service.settings.tls_cert,
                           tls_key=self.service.settings.tls_key,
                           device_ca=self.service.settings.device_ca_path)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = f"https://localhost:{self.port}"
        self.ca = str(Path(self.data) / "tls" / "ca.pem")

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server(tmp_path):
    s = Server(tmp_path)
    yield s
    s.close()


def test_native_hwid_matches_python_reader():
    """Same five components, same hashing, read natively (WMI + registry)."""
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import shard_broker
    finally:
        sys.path.remove(str(ROOT / "tools"))
    native = broker(Path("unused"), "hwid")
    assert native.returncode == 0, native.stderr
    assert json.loads(native.stdout) == shard_broker.read_hwid().to_json()


def test_native_register_status_forget_and_pinning(server, tmp_path):
    server.service.add_product("orion")
    lic = server.service.create_license("orion")
    state = tmp_path / "state"
    done = broker(state, "register", "--server", server.url, "--pin-pem", server.ca,
                  "--license", str(lic))
    assert done.returncode == 0, done.stderr
    status = json.loads(broker(state, "status").stdout)
    assert status["license_id"] == str(lic) and status["has_client_certificate"]
    assert status["key_storage"] in ("tpm", "software")
    assert len(bytes.fromhex(status["tls_pubkey"])) == 65
    # No secret in the clear on disk: the state is a DPAPI blob.
    blob = (state / "broker-native-state.bin").read_bytes()
    assert b"license_id" not in blob and status["device_pubkey"].encode() not in blob
    try:
        # The device certificate the server issued is P-256, bound to the device key.
        with sqlite3.connect(str(Path(server.data) / "shard.db")) as conn:
            assert conn.execute("SELECT COUNT(*) FROM bindings").fetchone()[0] == 1

        # A different pinned CA: the TLS check refuses before any body is sent.
        other = tmp_path / "other"
        cli_main(["--data", str(other), "init", "--hostname", "localhost"])
        refused = broker(tmp_path / "s2", "register", "--server", server.url, "--pin-pem",
                         str(other / "tls" / "ca.pem"), "--license", str(lic))
        assert refused.returncode == 2 and b"pinned" in refused.stderr, refused.stderr
        # The right CA, the wrong name: the SSL policy check refuses it.
        refused = broker(tmp_path / "s3", "register", "--server",
                         f"https://127.0.0.1:{server.port}", "--pin-pem", server.ca,
                         "--license", str(lic))
        assert refused.returncode == 2, refused.stderr
        # Plain HTTP is not accepted at all.
        refused = broker(tmp_path / "s4", "register", "--server",
                         f"http://localhost:{server.port}", "--pin-pem", server.ca,
                         "--license", str(lic))
        assert refused.returncode == 2 and b"https" in refused.stderr
        with sqlite3.connect(str(Path(server.data) / "shard.db")) as conn:
            assert conn.execute("SELECT COUNT(*) FROM bindings").fetchone()[0] == 1
        assert set(provider_key_names(status["key_storage"])) >= {
            status["seal_key_name"], status["tls_key_name"]}

        # Migration onto "new hardware": new TPM keys, the old device revoked.
        token = server.service.create_migration_token(str(lic))
        moved = tmp_path / "moved"
        done = broker(moved, "migrate", "--server", server.url, "--pin-pem", server.ca,
                      "--token", token)
        assert done.returncode == 0, done.stderr
        try:
            moved_status = json.loads(broker(moved, "status").stdout)
            assert moved_status["license_id"] == str(lic)
            assert moved_status["device_pubkey"] != status["device_pubkey"]
            # Its certificate opens a mutual-TLS grant: an unpublished build is
            # refused by the application, not by the handshake.
            vsg = static_launch_config(tmp_path / "python.vsg.json")
            ran = broker(moved, "--vsg", vsg, "run", sys.executable)
            assert ran.returncode == 2 and b"build_not_found" in ran.stderr, ran.stderr
            # The old device is revoked.
            ran = broker(state, "--vsg", vsg, "run", sys.executable)
            assert ran.returncode == 2 and b"license_revoked" in ran.stderr, ran.stderr
            # A used token is refused.
            again = broker(tmp_path / "again", "migrate", "--server", server.url, "--pin-pem",
                           server.ca, "--token", token)
            assert again.returncode == 2 and b"migration_token_used" in again.stderr
        finally:
            assert broker(moved, "forget").returncode == 0
    finally:
        assert broker(state, "forget").returncode == 0
    assert not (state / "broker-native-state.bin").exists()
    # forget deletes the keys from the TPM / KSP, not just the state file.
    left = provider_key_names(status["key_storage"])
    assert status["seal_key_name"] not in left and status["tls_key_name"] not in left


def static_launch_config(path: Path, **overrides) -> str:
    doc = {"v": 1, "mode": "static", "vsg3": "56534733", "hello": "56534834",
           "grant": "56534734", "kr2_salt_domain": "11" * 20, "kr2_info_domain": "22" * 34}
    doc.update(overrides)
    path.write_text(json.dumps(doc), encoding="ascii")
    return str(path)


def test_native_broker_refuses_without_a_sound_launch_config(tmp_path):
    """RT-16, RT-38, RT-52: refused before any state, key or server is touched."""
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ")
    state = tmp_path / "no-state"

    def refused(*args: str) -> bytes:
        ran = broker(state, *args)
        assert ran.returncode == 2, ran
        return ran.stderr

    # No sidecar: the broker cannot tell launch-bound from static, so no guess.
    assert b"app.exe.vsg.json is missing" in refused("run", str(exe))
    assert b"does not exist" in refused("--vsg", str(tmp_path / "none.json"), "run", str(exe))
    # A repeated name (first-wins here, last-wins in Python) and an inexact mode.
    dup = tmp_path / "dup.json"
    dup.write_text('{"mode":"static",' + Path(static_launch_config(
        tmp_path / "base.json", mode="kr2")).read_text()[1:], encoding="ascii")
    assert b"malformed" in refused("--vsg", str(dup), "run", str(exe))
    nul = static_launch_config(tmp_path / "nul.json")
    Path(nul).write_text(Path(nul).read_text().replace('"static"', r'"static\u0000"'))
    assert b"malformed" in refused("--vsg", nul, "run", str(exe))
    # Larger than 64 KiB: refused before it is read.
    big = tmp_path / "big.json"
    text = Path(static_launch_config(big)).read_text()
    big.write_text(text + " " * (64 * 1024 + 1 - len(text)), encoding="ascii")
    assert b"larger than 65536" in refused("--vsg", str(big), "run", str(exe))
    # A program path longer than MAX_PATH is refused, not truncated.
    long_name = "\\".join(["d" * 50] * 6) + "\\x.exe"
    assert b"longer than" in refused("run", long_name)
    assert not state.exists()


def test_native_broker_sends_nothing_to_an_unpinned_peer(tmp_path):
    """RT-54: a TLS peer that fails the pin check gets no request line or headers."""
    other = tmp_path / "other"
    cli_main(["--data", str(other), "init", "--hostname", "localhost"])
    pinned = tmp_path / "pinned"
    cli_main(["--data", str(pinned), "init", "--hostname", "localhost"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(other / "tls" / "server.pem"), str(other / "tls" / "server.key"))
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    seen: list[dict] = []

    def serve() -> None:
        while True:
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            entry = {"handshake": False, "received": b"", "done": threading.Event()}
            seen.append(entry)
            raw.settimeout(10)
            try:
                with context.wrap_socket(raw, server_side=True) as conn:
                    entry["handshake"] = True
                    while b"\r\n\r\n" not in entry["received"]:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        entry["received"] += chunk
                    if entry["received"]:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            except (OSError, ssl.SSLError):
                pass
            finally:
                raw.close()
                entry["done"].set()

    threading.Thread(target=serve, daemon=True).start()
    try:
        ran = broker(tmp_path / "state", "register", "--server", f"https://localhost:{port}",
                     "--pin-pem", str(pinned / "tls" / "ca.pem"), "--license",
                     "6f1c2b3a-4d5e-4f60-8192-a3b4c5d6e7f8", "--software-keys")
    finally:
        listener.close()
    assert ran.returncode == 2 and b"pinned CA" in ran.stderr, ran.stderr
    assert seen and all(entry["done"].wait(10) for entry in seen)
    assert seen[0]["handshake"], seen
    assert all(entry["received"] == b"" for entry in seen), seen


def test_native_broker_recovers_when_its_envelope_is_superseded(server, tmp_path):
    """RT-37, the lockout: another holder of the device seed re-issues on this
    device's own TLS key, superseding the broker's envelope and rechallenge
    token. The next run must refresh (rechallenge is refused, so it re-issues
    with its own keys) and get through, not stop at license_revoked."""
    service = server.service
    service.add_product("orion")
    lic = str(service.create_license("orion"))
    state = tmp_path / "state"
    done = broker(state, "register", "--server", server.url, "--pin-pem", server.ca,
                  "--license", lic)
    assert done.returncode == 0, done.stderr
    try:
        # What the seed holder's successful re-issue does on the server (the
        # seed itself is sealed by the broker's TPM or KSP key, so mint directly).
        with service.db.write() as conn:
            row = conn.execute("SELECT * FROM licenses WHERE license_id = ?", (lic,)).fetchone()
            binding = conn.execute("SELECT * FROM bindings WHERE license_id = ?",
                                   (lic,)).fetchone()
            assert binding["tls_pubkey"] is not None
            service._mint(conn, row, binding, bytes(binding["device_pubkey"]),
                          HwidVector.from_packed(binding["hwid_vector"]), service._now(), 100,
                          tls_pubkey=bytes(binding["tls_pubkey"]))
        # Nothing is published for this EXE, so a grant that got past the
        # envelope checks ends at build_not_found.
        ran = broker(state, "--vsg", static_launch_config(tmp_path / "app.vsg.json"),
                     "run", sys.executable)
        assert ran.returncode == 2 and b"build_not_found" in ran.stderr, ran.stderr
        assert audit(server, lic, "grant") == ["envelope_expired", "build_not_found"]
        assert audit(server, lic, "issue") == ["pass", "pass"]
    finally:
        assert broker(state, "forget").returncode == 0


def audit(server: Server, license_id: str, operation: str) -> list[str]:
    """Outcomes of one operation for one license, oldest first."""
    with sqlite3.connect(str(Path(server.data) / "shard.db")) as conn:
        rows = conn.execute("SELECT outcome FROM audit WHERE license_id = ? AND operation = ? "
                            "ORDER BY timestamp_ms, rowid", (license_id, operation)).fetchall()
    return [row[0] for row in rows]


def provider_key_names(storage: str) -> list[str]:
    provider = {"tpm": "Microsoft Platform Crypto Provider",
                "software": "Microsoft Software Key Storage Provider"}[storage]
    listing = subprocess.run(["certutil", "-user", "-csp", provider, "-key"],
                             capture_output=True, text=True, timeout=120).stdout
    return [line.strip() for line in listing.splitlines()
            if line.strip().startswith("LetheShardBroker-")]


@pytest.mark.skipif(not (os.environ.get("LETHE_NATIVE_STUB_PATH")
                         and os.environ.get("LETHE_NATIVE_SAMPLE_EXE")),
                    reason="LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE are required")
def test_native_broker_launches_static_and_launch_bound_builds(server, tmp_path, monkeypatch):
    stub, sample = os.environ["LETHE_NATIVE_STUB_PATH"], os.environ["LETHE_NATIVE_SAMPLE_EXE"]
    service = server.service
    release = Ed25519PrivateKey.generate()
    pem = tmp_path / "release.pem"
    pem.write_bytes(release.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    service.add_product("sample")
    service.add_publisher("sample", raw_public(release), "release")
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")
    static = tmp_path / "sample.sharded.exe"
    result = orchestrator.pack_file(sample, orchestrator.PackOptions(
        output_path=str(static), stub_path=stub, server_shard=True, shard_url=server.url,
        shard_publish_signing_key_pem=str(pem), shard_reason="native broker e2e",
        allow_unpinned_host=True, shard_pin_pem=server.ca))
    assert result.ok, result.error
    release_pem = tmp_path / "release-pub.pem"
    release_pem.write_bytes(service.release_signer.public_pem())
    bound = tmp_path / "sample.bound.exe"
    result = orchestrator.pack_file(sample, orchestrator.PackOptions(
        output_path=str(bound), stub_path=stub, server_shard=True, shard_url=server.url,
        shard_publish_signing_key_pem=str(pem), shard_reason="native broker e2e kr2",
        allow_unpinned_host=True, shard_pin_pem=server.ca,
        shard_release_pubkey_pem=str(release_pem)))
    assert result.ok, result.error
    expected = subprocess.run([sample], capture_output=True, timeout=30)

    lic = service.create_license("sample")
    state = tmp_path / "state"
    # Registered "31 days ago", with a rechallenge token that is still valid:
    # the first run meets envelope_expired and must rechallenge.
    service.settings.rechallenge_token_hours = 24 * 40
    server.offset_ms = -31 * DAY_MS
    done = broker(state, "register", "--server", server.url, "--pin-pem", server.ca,
                  "--license", str(lic), "--telemetry")
    assert done.returncode == 0, done.stderr
    server.offset_ms = 0
    try:
        ran = broker(state, "run", str(static))
        assert (ran.returncode, ran.stdout) == (expected.returncode, expected.stdout), ran.stderr
        ran = broker(state, "run", str(bound))
        assert (ran.returncode, ran.stdout) == (expected.returncode, expected.stdout), ran.stderr
        # The refresh really happened: the expired envelope was rechallenged.
        assert audit(server, str(lic), "rechallenge") == ["pass"]
        assert audit(server, str(lic), "release") == ["pass"]

        # Registered long ago with a token that has expired too: rechallenge is
        # refused and the broker re-issues with the same device key.
        assert broker(state, "forget").returncode == 0
        summary = service.telemetry_summary(license_id=str(lic), since_ms=0)
        assert summary["reports"] == 2, summary
        lic2 = service.create_license("sample")
        service.settings.rechallenge_token_hours = 12
        server.offset_ms = -31 * DAY_MS
        done = broker(state, "register", "--server", server.url, "--pin-pem", server.ca,
                      "--license", str(lic2), "--telemetry")
        assert done.returncode == 0, done.stderr
        server.offset_ms = 0
        ran = broker(state, "run", str(bound))
        assert (ran.returncode, ran.stdout) == (expected.returncode, expected.stdout), ran.stderr
        assert service.telemetry_summary(license_id=str(lic2), since_ms=0)["reports"] == 1
        # (an expired-token refusal is audited before the license is known)
        assert audit(server, str(lic2), "rechallenge") == []
        assert audit(server, str(lic2), "issue") == ["pass", "pass"]
        # The packed EXE refuses to run without the broker.
        bare = subprocess.run([str(bound)], input=b"", capture_output=True, timeout=30)
        assert bare.returncode != expected.returncode or bare.stdout != expected.stdout
    finally:
        broker(state, "forget")


@pytest.mark.skipif(not (os.environ.get("LETHE_NATIVE_STUB_PATH")
                         and os.environ.get("LETHE_NATIVE_SAMPLE_EXE")),
                    reason="LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE are required")
def test_native_broker_starts_the_file_it_measured(server, tmp_path, monkeypatch):
    """RT-35: the EXE cannot be swapped while the grant is in flight. RT-38: a
    static build run with a "kr2" launch config is stopped, not left hanging."""
    stub, sample = os.environ["LETHE_NATIVE_STUB_PATH"], os.environ["LETHE_NATIVE_SAMPLE_EXE"]
    service = server.service
    publisher = Ed25519PrivateKey.generate()
    pem = tmp_path / "publisher.pem"
    pem.write_bytes(publisher.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    service.add_product("sample")
    service.add_publisher("sample", raw_public(publisher), "release")
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")
    static = tmp_path / "sample.sharded.exe"
    result = orchestrator.pack_file(sample, orchestrator.PackOptions(
        output_path=str(static), stub_path=stub, server_shard=True, shard_url=server.url,
        shard_publish_signing_key_pem=str(pem), shard_reason="native broker swap",
        allow_unpinned_host=True, shard_pin_pem=server.ca))
    assert result.ok, result.error
    expected = subprocess.run([sample], capture_output=True, timeout=30)
    lic = service.create_license("sample")
    state = tmp_path / "state"
    done = broker(state, "register", "--server", server.url, "--pin-pem", server.ca,
                  "--license", str(lic), "--software-keys")
    assert done.returncode == 0, done.stderr
    try:
        real_grant = service.grant
        attempts: dict[str, str] = {}

        def grant(body, ctx):
            # Someone who can write the install folder tries to swap the program
            # while its grant is in flight.
            for name, attempt in (("rename", lambda: os.replace(static, f"{static}.genuine")),
                                  ("rewrite", lambda: open(static, "r+b").close()),
                                  ("delete", lambda: os.remove(static))):
                try:
                    attempt()
                    attempts[name] = "allowed"
                except OSError:
                    attempts[name] = "refused"
            return real_grant(body, ctx)

        monkeypatch.setattr(service, "grant", grant)
        ran = broker(state, "run", str(static))
        monkeypatch.setattr(service, "grant", real_grant)
        assert attempts == {"rename": "refused", "rewrite": "refused", "delete": "refused"}
        assert (ran.returncode, ran.stdout) == (expected.returncode, expected.stdout), ran.stderr
        # Released once the program has started.
        os.replace(static, f"{static}.moved")
        os.replace(f"{static}.moved", static)

        # The stub of a static build waits for a VSG3 frame; told the build is
        # launch-bound, the broker waits for a hello. Neither may wait forever.
        wrong = tmp_path / "wrong.vsg.json"
        doc = json.loads((tmp_path / "sample.sharded.exe.vsg.json").read_text())
        doc["mode"] = "kr2"
        wrong.write_text(json.dumps(doc), encoding="ascii")
        started = time.monotonic()
        ran = broker(state, "--vsg", str(wrong), "run", str(static), timeout=180)
        assert ran.returncode == 2 and b"no launch hello" in ran.stderr, ran.stderr
        assert time.monotonic() - started < 120
    finally:
        broker(state, "forget")
