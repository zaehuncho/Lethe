"""--tamper-monitor on a /guard:cf program (red-team R3-M-3).

The monitor's pool once-init reached a stub callback through a CFG-guarded
indirect call before that callback was a valid target, so every CFG program
fast-failed with 0xC0000409 before its own code ran. The other tamper-monitor
proofs build their fixture with /guard:cf-, which is why none caught it.

Opt-in like the other native proofs: LETHE_NATIVE_STUB_PATH (a stub build)
and LETHE_NATIVE_SAMPLE_EXE (tests/sample/sample_exe.c built with /guard:cf,
which exits 42).
"""
from __future__ import annotations

import os
import struct
import subprocess
from pathlib import Path

import pytest

from packer import orchestrator

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")

GUARD_CF = 0x4000


def _fixture(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for this native proof")
    path = Path(raw)
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


def _has_cfg(exe: Path) -> bool:
    data = exe.read_bytes()[:4096]
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    return bool(struct.unpack_from("<H", data, e_lfanew + 24 + 70)[0] & GUARD_CF)


@pytest.mark.parametrize("flags", [
    {"tamper_monitor": True},
    {"tamper_monitor": True, "anti_debug": True},
])
def test_tamper_monitor_runs_a_cfg_program(tmp_path, flags):
    stub = _fixture("LETHE_NATIVE_STUB_PATH")
    sample = _fixture("LETHE_NATIVE_SAMPLE_EXE")
    if not _has_cfg(sample):
        pytest.skip("LETHE_NATIVE_SAMPLE_EXE is not built with /guard:cf")
    out = tmp_path / "sample.tm.exe"
    result = orchestrator.pack_file(str(sample), orchestrator.PackOptions(
        output_path=str(out), is_dll=False, stub_path=str(stub), **flags), lambda _m: None)
    assert result.ok, result.error
    for _ in range(5):
        done = subprocess.run([str(out)], cwd=str(tmp_path), capture_output=True,
                              timeout=60, check=False)
        assert done.returncode == 42, hex(done.returncode & 0xFFFFFFFF)
