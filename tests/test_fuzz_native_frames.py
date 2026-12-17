"""Native fuzzing of the broker-pipe parsers the stub runs (fuzz/README.md).

Builds ``fuzz/native`` with CMake and the Visual Studio toolchain, then:

* runs the deterministic AddressSanitizer harness over VSG3/VSG4 frames,
  kr2_parse_request/response/grant/transcript, kr2_cng_open_release_share
  and the real anonymous-pipe readers (``LETHE_FUZZ_ITERATIONS`` mutated
  cases, default 200,000);
* checks the C parsers against ``packer/key_release_protocol.py`` on the same
  mutated frames through ctypes: the stub and the server must accept exactly
  the same KR2 bytes.

The libFuzzer variant (``-DLETHE_LIBFUZZER=ON``) is for long runs by hand.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from packer import key_release_protocol as kr2_protocol
from tests import fuzz_support as fz

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests/vectors"


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.is_file():
        return False
    result = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property",
         "installationPath"], capture_output=True, text=True, check=False)
    return result.returncode == 0 and bool(result.stdout.strip())


@pytest.fixture(scope="module")
def native_build(tmp_path_factory) -> Path:
    if os.name != "nt":
        pytest.skip("the stub is Windows-only")
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    build = tmp_path_factory.mktemp("fuzz-native")
    configure = subprocess.run(
        ["cmake", "-S", str(ROOT / "fuzz/native"), "-B", str(build), "-G",
         "Visual Studio 17 2022", "-A", "x64"],
        capture_output=True, text=True, check=False)
    assert configure.returncode == 0, configure.stdout + configure.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True, text=True, check=False)
    assert compiled.returncode == 0, compiled.stdout[-4000:] + compiled.stderr
    return build / "Release"


def test_asan_harness_survives_mutated_broker_frames(native_build):
    count = fz.iterations(200_000)
    run = subprocess.run(
        [str(native_build / "lethe_broker_frames_fuzz.exe"), str(VECTORS), str(count),
         str(fz.seed())],
        capture_output=True, text=True, check=False, timeout=600 + count // 1000)
    output = run.stdout + run.stderr
    assert run.returncode == 0, output[-4000:]
    match = re.search(r"broker frame fuzz: PASS \((\d+) mutated cases.*open=(\d+) "
                      r"vsg3=(\d+) vsg4=(\d+)", output)
    assert match, output
    assert int(match.group(1)) == count
    # The mutator reaches every parser's accept path, the authentic grant opens.
    assert all(int(match.group(i)) > 0 for i in (2, 3, 4)), output


# ---------------------------------------------------------------------------
# C <-> Python differential
# ---------------------------------------------------------------------------
_KINDS = {
    "request": (1, kr2_protocol.decode_request),
    "response": (2, kr2_protocol.decode_response),
    "transcript": (3, kr2_protocol.decode_transcript),
    "grant": (4, kr2_protocol._decode_grant),
}


def _vectors() -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name in ("key_release_v2.txt", "key_release_crypto_v2.txt"):
        for line in (VECTORS / name).read_text(encoding="ascii").splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                out.setdefault(key, bytes.fromhex(value))
    return out


def _python_accepts(decode, data: bytes) -> bool:
    try:
        decode(data)
    except kr2_protocol.ProtocolError:
        return False
    return True


def _python_vsg4(data: bytes) -> bool:
    """The VSG4 contract in stub/src/launch_release.h, as the broker writes it."""
    if len(data) < 10 or data[:4] != b"VSG4":
        return False
    version, req_len, resp_len = struct.unpack_from("<HHH", data, 4)
    return (version == 4 and 10 + req_len + resp_len == len(data)
            and req_len <= kr2_protocol.MAX_REQUEST_SIZE
            and resp_len <= kr2_protocol.MAX_RESPONSE_SIZE)


def test_c_and_python_kr2_parsers_accept_the_same_frames(native_build):
    shim = ctypes.CDLL(str(native_build / "lethe_kr2_parse_shim.dll"))
    parse = shim.lethe_fuzz_parse
    parse.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t)
    parse.restype = ctypes.c_int
    vectors = _vectors()
    grant = kr2_protocol._encode_grant(kr2_protocol.decode_response(vectors["response"]).grant)
    seeds = {"request": vectors["request"], "response": vectors["response"],
             "transcript": vectors["transcript"], "grant": grant}
    splice = list(seeds.values())
    r = fz.rng("kr2-c-python-differential")
    accepted = dict.fromkeys(seeds, 0)
    for index in range(fz.iterations(20_000)):
        name = r.choice(sorted(seeds))
        kind, decode = _KINDS[name]
        data = seeds[name] if index < len(seeds) else fz.mutate_bytes(
            r, seeds[name], splice, max_size=8192)
        c_ok = parse(kind, data, len(data)) == 0
        assert c_ok == _python_accepts(decode, data), (
            f"case {index} (seed {fz.seed()}): C {'accepts' if c_ok else 'rejects'} a "
            f"{name} frame Python does not: {data.hex()}")
        accepted[name] += c_ok
        if name == "request":
            frame = (b"VSG4" + struct.pack("<HHH", 4, len(data), len(seeds["response"]))
                     + data + seeds["response"])
            frame = fz.mutate_bytes(r, frame, max_size=4096) if r.randrange(2) else frame
            assert (parse(5, frame, len(frame)) == 0) == _python_vsg4(frame), frame.hex()
    assert all(accepted.values()), accepted
