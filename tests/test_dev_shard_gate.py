"""The development shard gate, the packer's real upload client, and the broker.

The contract tests always run: they drive ``orchestrator._upload_shard`` over
real TLS against the loopback gate. The final test is the native end-to-end
proof (pack -> signed upload -> grant -> VSG3 launch) and needs
``LETHE_NATIVE_STUB_PATH`` and ``LETHE_NATIVE_SAMPLE_EXE``.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dev_shard_broker  # noqa: E402
import dev_shard_gate  # noqa: E402
from packer import orchestrator  # noqa: E402

BUILD_ID = "ab" * 32
SHARD = bytes(range(32))


def _write_key(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return key


@pytest.fixture()
def gate(tmp_path):
    key_pem = tmp_path / "release_key.pem"
    key = _write_key(key_pem)
    instance = dev_shard_gate.DevShardGate(key.public_key())
    server = dev_shard_gate.serve(instance, state_dir=str(tmp_path / "gate"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"https://localhost:{server.server_address[1]}"
    try:
        yield instance, url, server.cert_path, str(key_pem)
    finally:
        server.shutdown()
        server.server_close()


def _upload(url, pin, key_pem, *, shard=SHARD, build_id=BUILD_ID, ttl_hours=0):
    return orchestrator._upload_shard(
        shard, build_id=build_id, url=url, signing_key_pem=key_pem,
        reason="dev gate test", mode="static", ttl_hours=ttl_hours,
        allow_unpinned_host=True, pin_pem=pin)


def test_real_upload_client_is_accepted_and_shard_is_granted(gate) -> None:
    _instance, url, pin, key_pem = gate
    reply = _upload(url, pin, key_pem)
    assert reply["ok"] is True and reply["build_id"] == BUILD_ID
    assert dev_shard_broker.fetch_shard(url, BUILD_ID, pin) == SHARD


def test_upload_signed_by_another_key_is_rejected(gate, tmp_path) -> None:
    _instance, url, pin, _key_pem = gate
    other = tmp_path / "other.pem"
    _write_key(other)
    with pytest.raises(RuntimeError, match="HTTP 403.*signature"):
        _upload(url, pin, str(other))
    with pytest.raises(RuntimeError, match="HTTP 404"):
        dev_shard_broker.fetch_shard(url, BUILD_ID, pin)


def test_upload_without_the_pinned_certificate_fails(gate) -> None:
    _instance, url, _pin, key_pem = gate
    with pytest.raises(RuntimeError, match="failed before a valid response"):
        _upload(url, None, key_pem)   # public CA bundle does not trust the gate


def _signed_body(key_pem: str, **overrides) -> dict:
    fields = dict(build_id=BUILD_ID, shard=SHARD, ttl_hours=0,
                  reason="direct", signing_key_pem=key_pem, mode="static")
    fields.update(overrides)
    return orchestrator._build_v3_publish_body(**fields)


def test_gate_rejects_replay_tampering_stale_and_conflicting_requests(gate) -> None:
    instance, _url, _pin, key_pem = gate
    body = _signed_body(key_pem)
    assert instance.store(dict(body))["ok"] is True

    with pytest.raises(dev_shard_gate.GateError, match="nonce") as replay:
        instance.store(dict(body))
    assert replay.value.status == 409

    tampered = _signed_body(key_pem)
    tampered["shard"] = "ff" * 32
    with pytest.raises(dev_shard_gate.GateError, match="signature"):
        instance.store(tampered)

    with pytest.raises(dev_shard_gate.GateError, match="different shard"):
        instance.store(_signed_body(key_pem, shard=bytes(32)))

    extra = _signed_body(key_pem)
    extra["license_id"] = "legacy-v2-field"
    with pytest.raises(dev_shard_gate.GateError, match="V3 store contract"):
        instance.store(extra)

    stale = dev_shard_gate.DevShardGate(
        instance._public_key, clock=lambda: 10_000_000_000.0)
    with pytest.raises(dev_shard_gate.GateError, match="timestamp"):
        stale.store(_signed_body(key_pem))


def test_gate_records_the_signed_mode_and_never_grants_a_launch_bound_shard(gate) -> None:
    instance, _url, _pin, key_pem = gate
    no_mode = _signed_body(key_pem)
    del no_mode["mode"]
    with pytest.raises(dev_shard_gate.GateError, match="mode") as refused:
        instance.store(no_mode)
    assert refused.value.status == 400

    bound_id = "cd" * 32
    kr2 = _signed_body(key_pem, build_id=bound_id, mode="kr2",
                       kr2_salt_domain=bytes(20), kr2_info_domain=bytes(34))
    downgraded = {k: v for k, v in kr2.items() if not k.startswith("kr2_")}
    downgraded["mode"] = "static"
    with pytest.raises(dev_shard_gate.GateError, match="signature"):
        instance.store(downgraded)                  # the mode is signed
    assert instance.store(dict(kr2))["ok"] is True
    with pytest.raises(dev_shard_gate.GateError, match="launch-bound") as refused:
        instance.dev_grant({"build_id": bound_id})
    assert refused.value.status == 403


def test_expired_shard_is_not_granted(tmp_path) -> None:
    key_pem = tmp_path / "key.pem"
    key = _write_key(key_pem)
    now = [float(__import__("time").time())]
    instance = dev_shard_gate.DevShardGate(key.public_key(), clock=lambda: now[0])
    instance.store(_signed_body(str(key_pem), ttl_hours=1))
    assert instance.dev_grant({"build_id": BUILD_ID})["shard"] == SHARD.hex()
    now[0] += 3601
    with pytest.raises(dev_shard_gate.GateError, match="expired") as expired:
        instance.dev_grant({"build_id": BUILD_ID})
    assert expired.value.status == 410


def test_broker_frame_matches_the_stub_wire_format() -> None:
    frame = dev_shard_broker.vsg3_frame(SHARD)
    assert frame == b"VSG3" + b"\x03\x00" + b"\x20\x00" + SHARD and len(frame) == 40
    loader = (ROOT / "stub" / "src" / "pe_loader.c").read_text(encoding="utf-8")
    assert '"VSG3"' in loader or "'V'" in loader


def _native(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw or not Path(raw).is_file():
        pytest.skip(f"{name} is required for the native shard end-to-end proof")
    return Path(raw).resolve()


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_pack_upload_grant_and_launch_end_to_end(gate, tmp_path, monkeypatch) -> None:
    _instance, url, pin, key_pem = gate
    stub, sample = _native("LETHE_NATIVE_STUB_PATH"), _native("LETHE_NATIVE_SAMPLE_EXE")
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")
    packed = tmp_path / "sample.sharded.exe"

    result = orchestrator.pack_file(str(sample), orchestrator.PackOptions(
        output_path=str(packed), stub_path=str(stub), server_shard=True,
        shard_url=url, shard_publish_signing_key_pem=key_pem,
        shard_reason="native e2e", allow_unpinned_host=True, shard_pin_pem=pin))
    assert result.ok, result.error
    # The launch config is published next to the EXE; nothing is left from staging.
    assert (tmp_path / "sample.sharded.exe.vsg.json").is_file()
    assert not list(tmp_path.glob("*.pending*"))

    expected = subprocess.run([str(sample)], capture_output=True, timeout=30)
    # Without the gate's shard the program must not run.
    bare = subprocess.run([str(packed)], input=b"", capture_output=True, timeout=30)
    assert bare.returncode == 1 and bare.stdout == b""

    brokered = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "dev_shard_broker.py"), str(packed),
         "--gate", url, "--pin-pem", pin], capture_output=True, timeout=60)
    assert brokered.returncode == expected.returncode, brokered.stderr
    assert brokered.stdout == expected.stdout
