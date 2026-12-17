"""The per-pack launch config (<exe>.vsg.json) that brokers read."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from packer import assemble, container, launch_config  # noqa: E402
from packer import variance as variance_mod  # noqa: E402

import dev_shard_broker  # noqa: E402
import shard_broker  # noqa: E402


def _write(path: Path, doc) -> None:
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="ascii")


def _doc(**overrides) -> dict:
    doc = {"v": 1, "mode": "static", "vsg3": "01020304", "hello": "05060708",
           "grant": "090a0b0c", "kr2_salt_domain": "11" * 20, "kr2_info_domain": "22" * 34}
    doc.update(overrides)
    return doc


def test_round_trips_what_the_packer_writes(tmp_path) -> None:
    variance = variance_mod.Variance.generate(b"\x07" * 32)
    out = tmp_path / "app.exe"
    for flags, mode in ((container.FLAG_SERVER_SHARD_PIPE, "static"),
                        (container.FLAG_SERVER_SHARD_KR2, "kr2")):
        assemble._write_launch_config(str(out), flags, variance)
        config = launch_config.load(str(out))
        assert config == launch_config.LaunchConfig(
            mode=mode, vsg3_magic=variance.vsg3_magic, hello_magic=variance.kr2_hello_magic,
            grant_magic=variance.kr2_grant_magic, kr2_salt_domain=variance.kr2_salt_domain,
            kr2_info_domain=variance.kr2_info_domain)
        assert config.launch_bound is (mode == "kr2")


def test_absent_means_a_pre_variance_build(tmp_path) -> None:
    assert launch_config.load(str(tmp_path / "app.exe")) is None


def test_an_explicit_path_must_exist(tmp_path) -> None:
    with pytest.raises(launch_config.LaunchConfigError, match="does not exist"):
        launch_config.load(str(tmp_path / "app.exe"), str(tmp_path / "elsewhere.json"))


def test_an_explicit_path_overrides_the_sidecar(tmp_path) -> None:
    _write(tmp_path / "app.exe.vsg.json", _doc(mode="static"))
    _write(tmp_path / "other.json", _doc(mode="kr2"))
    assert launch_config.load(str(tmp_path / "app.exe"), str(tmp_path / "other.json")).launch_bound


@pytest.mark.parametrize("doc", [
    "not json", "[]", "{" * 5000,
    _doc(mode="dynamic"), _doc(mode=None),
    _doc(vsg3="010203"), _doc(vsg3="0102030405"), _doc(vsg3="01 02 03 04"),
    _doc(vsg3="zz020304"), _doc(vsg3=1234), _doc(hello=None),
    _doc(kr2_salt_domain="11" * 19), _doc(kr2_info_domain="22" * 35),
    {k: v for k, v in _doc().items() if k != "grant"},
])
def test_a_malformed_config_fails_closed(tmp_path, doc) -> None:
    _write(tmp_path / "app.exe.vsg.json", doc)
    with pytest.raises(launch_config.LaunchConfigError):
        launch_config.load(str(tmp_path / "app.exe"))


@pytest.mark.parametrize("text", [
    '{"mode":"static","mode":"kr2",' + json.dumps(_doc())[1:],
    json.dumps(_doc(mode="kr2"))[:-1] + ',"vsg3":"0a0b0c0d"}',
    json.dumps(_doc())[:-1] + ',"mo\\u0064e":"kr2"}',
])
def test_a_repeated_name_fails_closed(tmp_path, text) -> None:
    """The native loader takes the first of two names and json.loads the last
    (RT-38): neither may pick a mode the other does not see."""
    _write(tmp_path / "app.exe.vsg.json", text)
    with pytest.raises(launch_config.LaunchConfigError, match="more than once"):
        launch_config.load(str(tmp_path / "app.exe"))


def test_an_oversized_config_is_refused(tmp_path) -> None:
    _write(tmp_path / "app.exe.vsg.json", " " * (launch_config.MAX_SIZE + 1))
    with pytest.raises(launch_config.LaunchConfigError, match="too large"):
        launch_config.load(str(tmp_path / "app.exe"))


def test_brokers_build_the_frame_with_the_builds_magic() -> None:
    shard = bytes(range(32))
    for broker in (shard_broker, dev_shard_broker):
        assert broker.vsg3_frame(shard)[:4] == b"VSG3"               # pre-variance default
        assert broker.vsg3_frame(shard, b"\xde\xad\xbe\xef")[:4] == b"\xde\xad\xbe\xef"


def test_dev_broker_refuses_a_launch_bound_build(tmp_path) -> None:
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ")
    _write(tmp_path / "app.exe.vsg.json", _doc(mode="kr2"))
    with pytest.raises(ValueError, match="launch-bound"):
        dev_shard_broker.launch(str(exe), "https://localhost:1", str(tmp_path / "pin.pem"))


def test_reference_broker_trusts_the_config_over_the_image_scan(tmp_path, monkeypatch) -> None:
    """A varied launch-bound build has no LKR2ANCH literal to scan for; the
    reference broker must go by its launch config."""
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ" + os.urandom(64))
    _write(tmp_path / "app.exe.vsg.json", _doc(mode="kr2"))
    calls = {}

    class Client:
        def release(self, *args):
            calls["release"] = args
            return b"frame"

    monkeypatch.setattr(shard_broker, "load_state", lambda _d: {
        "server": "https://x", "pin_pem": "p",
        "pin_pem_data": "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
        "device_key": "00" * 32, "license_id": "l",
        "envelope": "", "rechallenge_token": "", "client_certificate": ""})
    monkeypatch.setattr(shard_broker.ShardClient, "connect", lambda *a, **k: Client())
    monkeypatch.setattr(shard_broker, "read_hwid", lambda: SimpleNamespace())
    monkeypatch.setattr(shard_broker, "_pe_content_id", lambda _p: "ab" * 32)
    monkeypatch.setattr(shard_broker, "_credential", lambda _s: None)

    def fake_run_launch_bound(argv, fetch, **_kw):
        assert fetch(b"hello") == b"frame"
        return 0, b""

    monkeypatch.setattr(shard_broker, "run_launch_bound", fake_run_launch_bound)
    assert shard_broker.run(str(exe), str(tmp_path)) == 0
    launch = calls["release"][-1]
    assert launch.launch_bound and launch.hello_magic == bytes.fromhex("05060708")
