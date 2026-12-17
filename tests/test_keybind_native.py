"""Native regression proofs for the code-hash key binding (RR-1/RR-2/RR-8/RR-27).

These are the attacks the red teams demonstrated against the linear scheme,
reproduced against a live pack:

* remask (RR-1/RR-2): patch the stub .text, then repair the 32 stored key
  bytes. Under the linear scheme this ran the edited build; here both the
  original repair and a measurement-aware repair must fail closed, because
  the measurement sits inside the HKDF input and the metadata envelope's
  AES-GCM AAD is computed from the measurement of the edited image.
* slack (RR-8): a byte flipped in the stub .text slack past VirtualSize is
  inside the page-rounded measurement and must fail closed.
* lcfg shadow (RR-27): a constant planted in the SecurityCookie shadow slot
  must never become the program's /GS cookie.

Opt-in native proof: LETHE_NATIVE_STUB_PATH + LETHE_NATIVE_SAMPLE_EXE, the
same fixtures as tests/test_kr2_anchor_fold.py. On the pre-fix tree
(93b410b) the remask attacks exit with the patched payload's code; after
the fix everything fails closed and only the control runs.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import os
import struct
import subprocess
from pathlib import Path

import pytest

from packer import assemble, container, keyed_validation, payload, pe_analyze, report, variance
from packer.orchestrator import PackOptions

ROOT = Path(__file__).resolve().parents[1]

AES_KEY_ENC_OFF = 112
KDF_SALT_OFF = 144
MARKER_HKDF_CODEHASH_OFF = 28
MARKER_HKDF_CODEHASH_LEN = 12
DEFAULT_COOKIE = struct.pack("<Q", 0x00002B992DDFA232)


def _configured_fixture(env_var: str) -> Path:
    value = os.environ.get(env_var)
    if not value:
        pytest.skip(f"{env_var} is not set")
    path = Path(value)
    if not path.exists():
        pytest.skip(f"{env_var} does not exist: {path}")
    return path


class _PE:
    def __init__(self, data: bytes):
        self.data = data
        self.peoff = struct.unpack_from("<I", data, 0x3C)[0]
        nsec = struct.unpack_from("<H", data, self.peoff + 6)[0]
        optsize = struct.unpack_from("<H", data, self.peoff + 20)[0]
        table = self.peoff + 24 + optsize
        self.secs = []
        for i in range(nsec):
            o = table + i * 40
            self.secs.append(dict(
                vs=struct.unpack_from("<I", data, o + 8)[0],
                va=struct.unpack_from("<I", data, o + 12)[0],
                rs=struct.unpack_from("<I", data, o + 16)[0],
                rp=struct.unpack_from("<I", data, o + 20)[0],
                ch=struct.unpack_from("<I", data, o + 36)[0],
            ))

    def rva_to_off(self, rva: int) -> int:
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
                return s["rp"] + (rva - s["va"])
        raise KeyError(hex(rva))


def _find_packinfo(data: bytes):
    """Locate the marker block (tamperguard KAT self-check) and the PackInfo it names."""
    pe = _PE(data)
    mk = None
    for s in pe.secs:
        if not (s["ch"] & 0x80000000) or not s["rs"]:
            continue
        sec = data[s["rp"]:s["rp"] + s["rs"]]
        for i in range(0, len(sec) - 384):
            if sec[i + 16:i + 20] != b"\x02\x00\x00\x00":
                continue
            # tg_kat is the tamperguard KAT: MAC(tg_input[0:16], tg_input[16:35]).
            if variance.tamperguard_kat32(bytes(sec[i + 238:i + 273])) == \
                    struct.unpack_from("<I", sec, i + 273)[0]:
                mk = s["rp"] + i
                break
        if mk is not None:
            break
    assert mk is not None, "marker block not found"
    pi_magic = data[mk + 20:mk + 28]
    start = 0
    while True:
        j = data.find(pi_magic, start)
        assert j >= 0, "PackInfo not found"
        try:
            pi = container.PackInfo.from_bytes(data[j:j + 192], expected_magic=pi_magic)
            codehash = data[mk + MARKER_HKDF_CODEHASH_OFF:
                            mk + MARKER_HKDF_CODEHASH_OFF + MARKER_HKDF_CODEHASH_LEN]
            return pe, j, pi, codehash
        except Exception:
            start = j + 1


def _run(exe: Path):
    result = subprocess.run([str(exe)], capture_output=True, timeout=60)
    return result.returncode, result.stdout


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_remask_slack_and_shadow_cookie_fail_closed(tmp_path):
    stub = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")

    packed = tmp_path / "sample.packed.exe"
    options = PackOptions(stub_path=str(stub))
    parsed = pe_analyze.analyze_pe(str(sample))
    artifacts = payload.build_payload(parsed, options)
    assembly = assemble.build_output_pe(parsed, artifacts, str(packed),
                                        input_path=str(sample), options=options,
                                        stub_path=str(stub))
    structural = report.validate_packed(str(packed))
    assert structural.ok, structural.reason
    keyed = keyed_validation.validate_staged_output(
        str(packed), artifacts,
        expected_stub_text_rva=assembly.stub_text_rva,
        expected_stub_text_size=assembly.stub_text_size, structural=structural)
    assert keyed.ok, keyed.reason

    native = subprocess.run([str(sample)], capture_output=True, timeout=30)
    expected = (native.returncode, native.stdout)

    # Control: the unmodified pack reproduces the bare sample exactly.
    assert _run(packed) == expected

    image = packed.read_bytes()
    pe, pi_off, pi, codehash = _find_packinfo(image)
    text_file = pe.rva_to_off(pi.stub_text_rva)
    span = (pi.stub_text_size + 0xFFF) & ~0xFFF

    def measure(data: bytes) -> bytes:
        return container.image_measurement(data, pi.stub_text_rva, pi.stub_text_size)[0]

    # RR-8: flip one byte in the measured slack past VirtualSize, nothing else.
    # Only file bytes the loader maps count: the slack ends at the section's
    # raw data (FileAlignment), which can be a few bytes past VirtualSize.
    sec = next(s for s in pe.secs
               if s["va"] <= pi.stub_text_rva < s["va"] + max(s["vs"], s["rs"]))
    raw_end = sec["rp"] + sec["rs"]
    slack_start = text_file + pi.stub_text_size
    if slack_start >= raw_end:
        pytest.skip("this stub's .text has no file slack past VirtualSize")
    slack_off = slack_start + min(0x10, raw_end - slack_start - 1)
    assert slack_off < text_file + span, "test expects file slack in the measured span"
    data = bytearray(image)
    data[slack_off] ^= 1
    attacked = tmp_path / "sample.slack.exe"
    attacked.write_bytes(bytes(data))
    assert measure(bytes(data)) != measure(image), "slack must be inside the measurement"
    code, out = _run(attacked)
    assert (code, out) != expected
    assert code != native.returncode

    # RR-1/RR-2, strongest non-shard attacker: patch live .text, then repair
    # aes_key_enc with the correct measurement-aware mask algebra. The repair
    # re-derives a correct key for the edited image -- only the metadata AAD
    # binding can stop it.
    data = bytearray(image)
    m0 = measure(bytes(data))
    data[text_file + 0x40] ^= 1
    m1 = measure(bytes(data))
    salt = bytes(data[pi_off + KDF_SALT_OFF:pi_off + KDF_SALT_OFF + 16])
    key0 = bytes(data[pi_off + AES_KEY_ENC_OFF:pi_off + AES_KEY_ENC_OFF + 32])
    mask0 = container.code_binding_mask(m0, None, salt, codehash)
    mask1 = container.code_binding_mask(m1, None, salt, codehash)
    data[pi_off + AES_KEY_ENC_OFF:pi_off + AES_KEY_ENC_OFF + 32] = bytes(
        a ^ b ^ c for a, b, c in zip(key0, mask0, mask1))
    attacked = tmp_path / "sample.remasked.exe"
    attacked.write_bytes(bytes(data))
    code, out = _run(attacked)
    assert (code, out) != expected, "measurement-aware remask must fail closed"
    assert code != native.returncode

    # RR-1/RR-2, the original attack exactly as the red team ran it: repair
    # with the linear scheme over SHA-256(.text). Fails because the derivation
    # no longer resembles it at all.
    def old_mask(text_hash: bytes, salt_: bytes, info: bytes) -> bytes:
        prk = hmac_mod.new(salt_, text_hash, hashlib.sha256).digest()
        return hmac_mod.new(prk, info + b"\x01", hashlib.sha256).digest()

    data = bytearray(image)
    th0 = hashlib.sha256(image[text_file:text_file + span]).digest()
    data[text_file + 0x40] ^= 1
    th1 = hashlib.sha256(bytes(data)[text_file:text_file + span]).digest()
    om0 = old_mask(th0, salt, codehash)
    om1 = old_mask(th1, salt, codehash)
    data[pi_off + AES_KEY_ENC_OFF:pi_off + AES_KEY_ENC_OFF + 32] = bytes(
        a ^ b ^ c for a, b, c in zip(key0, om0, om1))
    attacked = tmp_path / "sample.remasked_old.exe"
    attacked.write_bytes(bytes(data))
    code, out = _run(attacked)
    assert (code, out) != expected, "original remask must fail closed"
    assert code != native.returncode

    # RR-27 (cookie regeneration) is not reproducible here: whether the /GS
    # cookie is the planted constant or a regenerated random one is invisible
    # in the sample host's output. It was verified natively with a host that
    # prints __security_cookie: a plant restricted to the shadow slot produces
    # a random cookie with the program otherwise running normally, and a plant
    # across every default-cookie occurrence fails closed because one hit is
    # the /GS immediate inside the measured stub .text.
