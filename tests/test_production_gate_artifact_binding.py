"""The release artifact must come from the stub being judged, and guests may
not report a signature the artifact does not have (red-team R3-PROV-4, -9)."""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from tools import production_gate

ROOT = Path(__file__).resolve().parents[1]
BUILT_STUB = ROOT / "stub" / "build" / "Release" / "lethe_stub_x64.dll"


def _pe(cert_size: int) -> bytes:
    """A minimal PE32+ header with the security directory set as given."""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<II", data, opt + 112 + 4 * 8, 0x300 if cert_size else 0, cert_size)
    return bytes(data)


def test_certificate_table_detection():
    assert production_gate._has_certificate_table(_pe(0x80))
    assert not production_gate._has_certificate_table(_pe(0))
    assert not production_gate._has_certificate_table(b"not a pe")


def _matrix(tmp_path: Path, status: str) -> Path:
    path = tmp_path / "vm_matrix.json"
    path.write_text(json.dumps({"vms": [{"vm_name": "w11-24h2", "authenticode_status": status}]}),
                    encoding="utf-8")
    return path


@pytest.mark.parametrize("signed, status, ok", [
    (False, "NotSigned", True),
    (False, "Valid", False),
    (False, "UnknownError", False),
    (True, "Valid", True),
    (True, "NotSigned", False),
])
def test_guest_signature_claims_must_match_the_artifact(tmp_path, signed, status, ok):
    problem = production_gate.release_artifact_signature_problem(
        _pe(0x80 if signed else 0), _matrix(tmp_path, status))
    assert (problem == "") is ok, problem


def test_duplicate_keys_in_the_vm_matrix_are_refused(tmp_path):
    from packer import stub_manifest
    with pytest.raises(ValueError, match="duplicate JSON key"):
        stub_manifest.loads_strict('{"stub_sha256": "a", "stub_sha256": "b"}')


def test_an_artifact_must_come_from_the_judged_stub(tmp_path):
    if not BUILT_STUB.is_file():
        pytest.skip("no built stub to pack with")
    from tools import identify_lethe
    stub_id = identify_lethe.identify(BUILT_STUB.read_bytes())["stub_build_id"]
    assert stub_id
    # A file that is not a pack has no stub build id.
    assert "no stub build id" in production_gate.release_artifact_stub_problem(b"MZ", BUILT_STUB)
    other = tmp_path / "other.dll"
    other.write_bytes(b"not a stub")
    assert "has no stub build id" in production_gate.release_artifact_stub_problem(
        BUILT_STUB.read_bytes(), other)
