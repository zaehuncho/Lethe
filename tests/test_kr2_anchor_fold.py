"""The launch-bound (KR2) anchor binding is one-way (red-team RT-23, case K3).

A launch-bound build folds HKDF(shard, anchor domain, baked release key) into
its unpack key. The binding used to be ``shard XOR SHA-256(domain || key)``,
which is linear: anyone who knew the shard could patch in their own release key
and hand the stub ``S ^ H(d||P) ^ H(d||P')`` in a release they signed
themselves, and the original packed EXE ran with no server (red-team case K3).

This closes only that route. RT-1 and RT-2 stay open: a shard holder who also
rewrites the stored key term (aes_key_enc, not authenticated) still runs the
build from self-signed releases, and can decrypt it offline.

* The fold is pinned to one vector here and, with the same bytes, in the stub's
  native KAT harness (stub/tests/crypto_kat_test.c), which
  tests/test_stub_crypto_native.py builds and runs against both crypto engines.
* Opt-in native proof (LETHE_NATIVE_STUB_PATH + LETHE_NATIVE_SAMPLE_EXE): a
  genuine release runs the pack; the K3 swap is refused.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import struct
import subprocess
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from packer import (
    assemble, container, keyed_validation, launch_config, payload, pe_analyze, report,
)
from packer import key_release_crypto as kr2c
from packer import key_release_protocol as kr2p
from packer.orchestrator import PackOptions

ROOT = Path(__file__).resolve().parents[1]

PIN_DOMAIN = b"lethe-kr2-anchor\n"
PIN_SHARD = bytes(range(32))
PIN_PUBKEY = b"\x04" + bytes(range(0x40, 0x80))
PIN_FOLD = "5d79a471c3bf1a96a8edd946171cd10979f06f3ccc3b81589cc6601c62c2d6e4"


def _old_linear_mask(domain: bytes, pubkey: bytes) -> bytes:
    """The pre-fix binding, kept only to show the old attack no longer works."""
    return hashlib.sha256(domain + pubkey).digest()


def _xor(*parts: bytes) -> bytes:
    out = bytearray(32)
    for part in parts:
        for index, byte in enumerate(part):
            out[index] ^= byte
    return bytes(out)


def test_fold_matches_the_pinned_vector_and_rfc5869_hkdf() -> None:
    fold = container.kr2_anchor_fold(PIN_DOMAIN, PIN_SHARD, PIN_PUBKEY)
    assert fold.hex() == PIN_FOLD
    assert fold == HKDF(algorithm=hashes.SHA256(), length=32, salt=PIN_DOMAIN,
                        info=PIN_PUBKEY).derive(PIN_SHARD)
    assert PIN_DOMAIN == container.KR2_ANCHOR_DOMAIN


def test_the_native_harness_pins_the_same_vector() -> None:
    """Both sides carry the pin, so neither can change it alone."""
    harness = (ROOT / "stub" / "tests" / "crypto_kat_test.c").read_text(encoding="utf-8")
    assert re.search(r'ANCHOR_FOLD_PIN_HEX\[\] =\s*"' + PIN_FOLD + '"', harness)
    assert 'domain[] = "lethe-kr2-anchor\\n"' in harness
    assert "shard[i] = (uint8_t)i;" in harness
    assert "pubkey[1 + i] = (uint8_t)(0x40 + i);" in harness


def test_fold_rejects_malformed_inputs() -> None:
    with pytest.raises(ValueError):
        container.kr2_anchor_fold(b"", PIN_SHARD, PIN_PUBKEY)
    with pytest.raises(ValueError):
        container.kr2_anchor_fold(PIN_DOMAIN, PIN_SHARD[:31], PIN_PUBKEY)
    with pytest.raises(ValueError):
        container.kr2_anchor_fold(PIN_DOMAIN, PIN_SHARD, b"\x02" + PIN_PUBKEY[1:])


def test_xor_compensation_no_longer_reproduces_the_fold() -> None:
    """K3's arithmetic: the compensated shard under the attacker's key gave the
    stub the original value. With the one-way fold it gives something else, and
    so does every other input change."""
    domain = secrets.token_bytes(17)
    shard = secrets.token_bytes(32)
    real = b"\x04" + secrets.token_bytes(64)
    attacker = b"\x04" + secrets.token_bytes(64)
    target = container.kr2_anchor_fold(domain, shard, real)

    compensated = _xor(shard, _old_linear_mask(domain, real),
                       _old_linear_mask(domain, attacker))
    assert _xor(compensated, _old_linear_mask(domain, attacker)) == \
        _xor(shard, _old_linear_mask(domain, real))          # what the old stub folded
    assert container.kr2_anchor_fold(domain, compensated, attacker) != target
    assert container.kr2_anchor_fold(domain, shard, attacker) != target
    assert container.kr2_anchor_fold(secrets.token_bytes(17), shard, real) != target
    flipped = bytes([shard[0] ^ 1]) + shard[1:]
    assert container.kr2_anchor_fold(domain, flipped, real) != target


def test_packer_and_validator_fold_the_kr2_value_not_the_shard() -> None:
    """assemble.py and keyed_validation.py both go through kr2_anchor_fold."""
    for module in (assemble, keyed_validation):
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert "container.kr2_anchor_fold(" in source
        assert "hashlib.sha256(anchor_domain + release_pubkey)" not in source


# ---------------------------------------------------------------------------
# native proof
# ---------------------------------------------------------------------------
def _configured_fixture(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the native anchor-binding proof")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


def _release_frame(hello: bytes, share: bytes, signing_key,
                   launch: launch_config.LaunchConfig) -> bytes:
    """A well-formed KR2 release for this launch, sealed and signed by us."""
    assert hello[:4] == launch.hello_magic
    assert struct.unpack_from("<HH", hello, 4) == (4, 97)
    client_key, challenge = hello[8:73], hello[73:105]
    now = int(time.time())
    request = kr2p.KeyReleaseRequest(
        build_id=secrets.token_bytes(32), license_id="lic-anchor-test",
        device_id=secrets.token_bytes(32), challenge=challenge,
        client_ephemeral_key=client_key, requested_at=now)
    response = kr2c.seal_release_share(
        request, share, kr2c.generate_p256_private_key(), signing_key,
        launch_id=secrets.token_bytes(16), issued_at=now, expires_at=now + 120,
        salt_domain=launch.kr2_salt_domain, info_domain=launch.kr2_info_domain)
    req = kr2p.encode_request(request)
    resp = kr2p.encode_response(response)
    return (launch.grant_magic + struct.pack("<HHH", 4, len(req), len(resp))
            + req + resp)


def _launch(exe: Path, respond) -> tuple[int, bytes]:
    child = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, cwd=str(exe.parent))
    try:
        hello = b""
        while len(hello) < 105:
            chunk = child.stdout.read(105 - len(hello))
            if not chunk:
                break
            hello += chunk
        frame = respond(hello) if len(hello) == 105 else b""
        out, _err = child.communicate(input=frame, timeout=30)
        return child.returncode, out
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_swapped_release_key_with_compensated_shard_is_refused(tmp_path,
                                                                     monkeypatch):
    stub = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")

    release = kr2c.generate_p256_private_key()
    release_pem = tmp_path / "release-pub.pem"
    release_pem.write_bytes(release.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    packed = tmp_path / "sample.bound.exe"
    options = PackOptions(server_shard=True, stub_path=str(stub),
                          shard_release_pubkey_pem=str(release_pem))
    parsed = pe_analyze.analyze_pe(str(sample))
    artifacts = payload.build_payload(parsed, options)
    assembly = assemble.build_output_pe(parsed, artifacts, str(packed),
                                        input_path=str(sample), options=options,
                                        stub_path=str(stub))
    shard = assembly.server_shard
    real_pub = kr2c.public_key_sec1(release)
    structural = report.validate_packed(str(packed))
    assert structural.ok, structural.reason
    keyed = keyed_validation.validate_staged_output(
        str(packed), artifacts, server_shard=shard, release_pubkey=real_pub,
        expected_stub_text_rva=assembly.stub_text_rva,
        expected_stub_text_size=assembly.stub_text_size, structural=structural)
    assert keyed.ok, keyed.reason
    launch = launch_config.load(str(packed))
    assert launch is not None and launch.launch_bound
    domain = artifacts.variance.kr2_anchor_domain[:-1]

    native = subprocess.run([str(sample)], capture_output=True, timeout=30)
    expected = (native.returncode, native.stdout)

    # Control: a genuine release signed by the baked key runs the pack, so the
    # stub's fold and the packer's fold agree bit for bit.
    assert _launch(packed, lambda h: _release_frame(h, shard, release, launch)) == expected

    # K3: the attacker knows S, swaps the baked key for their own, and signs a
    # release carrying the XOR-compensated shard. Nothing else in the file moves.
    attacker = kr2c.generate_p256_private_key()
    attacker_pub = kr2c.public_key_sec1(attacker)
    image = packed.read_bytes()
    assert image.count(real_pub) == 1
    swapped = tmp_path / "sample.bound.swapped.exe"
    swapped.write_bytes(image.replace(real_pub, attacker_pub))
    compensated = _xor(shard, _old_linear_mask(domain, real_pub),
                       _old_linear_mask(domain, attacker_pub))
    for label, share in (("compensated shard", compensated), ("raw shard", shard)):
        code, out = _launch(swapped,
                            lambda h, s=share: _release_frame(h, s, attacker, launch))
        assert (code, out) != expected, label
        assert code != native.returncode, label
        assert native.stdout not in out, label
    # And the unpatched pack still refuses the attacker's release.
    code, out = _launch(packed, lambda h: _release_frame(h, shard, attacker, launch))
    assert (code, out) != expected
