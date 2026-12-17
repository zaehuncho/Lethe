"""The Python brokers (tools/shard_broker.py, tools/dev_shard_broker.py):
what they refuse to run, what they keep of the shard, and what they trust."""
from __future__ import annotations

import datetime
import json
import os
import ssl
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from shard_server import client as client_mod  # noqa: E402

import dev_shard_broker  # noqa: E402
import shard_broker  # noqa: E402

SIDECAR = {"v": 1, "mode": "static", "vsg3": "01020304", "hello": "05060708",
           "grant": "090a0b0c", "kr2_salt_domain": "11" * 20, "kr2_info_domain": "22" * 34}


def _ca_pem(name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _no_server(*_args, **_kwargs):
    raise AssertionError("the broker contacted the server")


# ---------------------------------------------------------------------------
# RT-16: no launch config, no launch
# ---------------------------------------------------------------------------
def test_reference_broker_refuses_a_build_without_a_launch_config(tmp_path, monkeypatch):
    """Without <exe>.vsg.json the broker cannot tell a launch-bound build from a
    static one; it must not guess "static" and ask /grant for the shard."""
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ" + b"\0" * 64)
    monkeypatch.setattr(shard_broker, "load_state", _no_server)
    monkeypatch.setattr(shard_broker.ShardClient, "connect", _no_server)
    with pytest.raises(ValueError, match=r"app\.exe\.vsg\.json is missing"):
        shard_broker.run(str(exe), str(tmp_path / "state"))
    assert shard_broker.main(["--state", str(tmp_path / "state"), "run", str(exe)]) == 2
    # A named launch config must exist too.
    with pytest.raises(ValueError, match="does not exist"):
        shard_broker.run(str(exe), str(tmp_path / "state"), vsg=str(tmp_path / "none.json"))


def test_dev_broker_refuses_a_build_without_a_launch_config(tmp_path, monkeypatch):
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ")
    monkeypatch.setattr(dev_shard_broker, "fetch_shard", _no_server)
    with pytest.raises(ValueError, match=r"app\.exe\.vsg\.json is missing"):
        dev_shard_broker.launch(str(exe), "https://localhost:1", str(tmp_path / "pin.pem"))


# ---------------------------------------------------------------------------
# RT-18: the frame is wiped before the broker waits for the program
# ---------------------------------------------------------------------------
def test_reference_broker_wipes_the_frame_before_waiting(monkeypatch):
    frame = shard_broker.vsg3_frame(bytes(range(1, 33)), b"\xde\xad\xbe\xef")
    assert isinstance(frame, bytearray)
    sent, seen_at_wait = [], []

    class Child:
        def __init__(self, argv, **kwargs):
            assert kwargs["bufsize"] == 0              # one write, no buffered copy
            self.stdin = self
            self.returncode = None

        def write(self, data):
            sent.append(bytes(data))
            return len(data)

        def close(self):
            pass

        def wait(self):
            seen_at_wait.append(bytes(frame))
            self.returncode = 7
            return 7

        def poll(self):
            return self.returncode

    monkeypatch.setattr(shard_broker.subprocess, "Popen", Child)
    assert shard_broker._launch_static(["app.exe"], frame, None) == 7
    assert b"".join(sent) == b"\xde\xad\xbe\xef\x03\x00\x20\x00" + bytes(range(1, 33))
    assert seen_at_wait == [bytes(40)]


def test_reference_broker_hands_the_whole_frame_to_the_program():
    frame = shard_broker.vsg3_frame(bytes(range(32)), b"VSG3")
    code = shard_broker._launch_static(
        [sys.executable, "-c",
         "import sys; d = sys.stdin.buffer.read(); "
         "sys.exit(40 if d == b'VSG3\\x03\\x00\\x20\\x00' + bytes(range(32)) else 1)"],
        frame, None)
    assert code == 40 and frame == bytes(40)


# ---------------------------------------------------------------------------
# RT-53: the pinned CA is the text sealed at registration, not a file path
# ---------------------------------------------------------------------------
class _Client:
    def __init__(self, connects: list, server: str, pin: str) -> None:
        connects.append(pin)

    def issue(self, license_id, vector, key):
        return client_mod.Credential(license_id, b"env", b"tok", 1, b"")

    def grant(self, *args):
        return SimpleNamespace(shard=bytes(32), score=0, rechallenge_advised=False)


def _offline(monkeypatch, connects: list, states: dict, launched: list) -> None:
    monkeypatch.setattr(shard_broker.ShardClient, "connect",
                        lambda server, pin=None, **kw: _Client(connects, server, pin))
    monkeypatch.setattr(shard_broker, "save_state",
                        lambda d, state: states.__setitem__(d, json.loads(json.dumps(state))))
    def load_state(d):
        if d not in states:
            raise FileNotFoundError(d)   # as the real load_state, for a missing state
        return json.loads(json.dumps(states[d]))
    monkeypatch.setattr(shard_broker, "load_state", load_state)
    monkeypatch.setattr(shard_broker, "read_hwid", lambda: SimpleNamespace())
    monkeypatch.setattr(shard_broker, "_pe_content_id", lambda _p: "ab" * 32)
    monkeypatch.setattr(shard_broker, "_launch_static",
                        lambda argv, frame, cwd: launched.append(bytes(frame)) or 0)


def test_reference_broker_trusts_the_pem_it_registered_with(tmp_path, monkeypatch):
    connects, states, launched = [], {}, []
    _offline(monkeypatch, connects, states, launched)
    pin = tmp_path / "ca.pem"
    original, swapped = _ca_pem("Pinned CA"), _ca_pem("Someone else")
    pin.write_text(original, encoding="ascii")
    state = str(tmp_path / "state")
    shard_broker.register("https://shard.example", str(pin), "lic", state)
    assert connects == [original]
    assert states[state]["pin_pem_data"] == original

    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ")
    (tmp_path / "app.exe.vsg.json").write_text(json.dumps(SIDECAR), encoding="ascii")
    pin.write_text(swapped, encoding="ascii")          # whoever can write the file
    assert shard_broker.run(str(exe), state) == 0
    assert connects[-1] == original and len(launched) == 1


def test_reference_broker_seals_an_older_states_pin_once(tmp_path, monkeypatch):
    """A state written before the PEM text was kept holds only the path: it is
    read on the next run, sealed into the state, and never read again."""
    connects, states, launched = [], {}, []
    _offline(monkeypatch, connects, states, launched)
    pin = tmp_path / "ca.pem"
    original = _ca_pem("Pinned CA")
    pin.write_text(original, encoding="ascii")
    state = str(tmp_path / "state")
    states[state] = {"server": "https://shard.example", "pin_pem": str(pin),
                     "telemetry": False, "device_key": "01" * 32, "license_id": "lic",
                     "envelope": "", "rechallenge_token": "", "issued_at": 1,
                     "client_certificate": ""}
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ")
    (tmp_path / "app.exe.vsg.json").write_text(json.dumps(SIDECAR), encoding="ascii")
    assert shard_broker.run(str(exe), state) == 0
    assert states[state]["pin_pem_data"] == original
    pin.write_text(_ca_pem("Someone else"), encoding="ascii")
    assert shard_broker.run(str(exe), state) == 0
    assert connects == [original, original]


def test_client_trusts_pem_text_as_the_pin():
    pem = _ca_pem("Pinned CA")
    context = client_mod._tls_context(pem, None)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert [dict(item[0] for item in c["subject"])["commonName"]
            for c in context.get_ca_certs()] == ["Pinned CA"]


def test_reference_broker_refuses_a_pin_without_a_certificate(tmp_path, monkeypatch, capsys):
    empty = tmp_path / "empty.pem"
    empty.write_text("not a certificate\n", encoding="ascii")
    monkeypatch.setattr(shard_broker.ShardClient, "connect", _no_server)
    assert shard_broker.main(["--state", str(tmp_path / "s"), "register", "--server",
                              "https://shard.example", "--pin-pem", str(empty),
                              "--license", "lic"]) == 2
    assert "holds no certificate" in capsys.readouterr().err
    assert not os.path.exists(tmp_path / "s")


@pytest.mark.skipif(os.name != "nt", reason="the reference broker seals with DPAPI")
def test_reference_broker_state_keeps_the_pin_sealed(tmp_path):
    state = {"server": "https://x", "pin_pem": "C:\\ca.pem",
             "pin_pem_data": _ca_pem("Pinned CA")}
    shard_broker.save_state(str(tmp_path), state)
    assert b"BEGIN CERTIFICATE" not in (tmp_path / shard_broker.STATE_FILE).read_bytes()
    assert shard_broker.load_state(str(tmp_path)) == state
