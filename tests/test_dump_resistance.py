"""Dump-resistance measurement: plain pack vs memory guard vs memory guard +
automatic eviction, sampled from a separate process at several points in the
fixture's life (tools/dump_probe.py does the reading).

The native matrix is opt-in (``LETHE_RUN_NATIVE_DUMP_PROBE=1``) because it
builds a stub and a fixture with MSVC and runs real processes. Set
``LETHE_DUMP_PROBE_STUB`` to measure a specific stub DLL (e.g. a baseline
build) and ``LETHE_DUMP_PROBE_OUT`` to a path to receive the JSON rows.
"""

from __future__ import annotations

import dataclasses
import json
import os
import struct
import time
from pathlib import Path

import pytest

from cipher import kalypso
from tools import dump_probe

from tests import memguard_native_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
_GATE = "LETHE_RUN_NATIVE_DUMP_PROBE"


def test_probe_chacha_matches_kalypso_reference() -> None:
    key = bytes(range(32))
    nonce = bytes(12)
    assert dump_probe.chacha_block(key, 0, nonce, 12) == kalypso.chacha_block(
        key, 0, nonce, rounds=12)
    assert dump_probe.chacha_block(key, 3, nonce, 20) == kalypso.chacha_block(
        key, 3, nonce, rounds=20)


def test_probe_pe_parser_matches_lief_on_tracked_stub() -> None:
    lief = pytest.importorskip("lief")
    path = ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll"
    image = dump_probe.parse_pe(path.read_bytes())
    parsed = lief.PE.parse(str(path))
    assert image.image_base == parsed.optional_header.imagebase
    assert [(s.name, s.rva, s.virtual_size) for s in image.sections] == [
        (s.name, s.virtual_address, s.virtual_size) for s in parsed.sections]
    names = {(t.dll, t.name) for t in image.imports}
    expected = {(lib.name.lower(), entry.name) for lib in parsed.imports
                for entry in lib.entries if not entry.is_ordinal}
    assert names == expected


def test_match_ratio_threshold_separates_plaintext_from_ciphertext() -> None:
    page = bytes((i * 37) & 0xFF for i in range(4096))
    relocated = bytearray(page)
    for off in range(0, 4096, 64):          # one reloc slot per 64 bytes
        relocated[off:off + 8] = b"\xAA" * 8
    cipher = bytes(b ^ dump_probe.chacha_block(bytes(32), i // 64)[i % 64]
                   for i, b in enumerate(page))
    assert dump_probe._match_ratio(page, bytes(relocated)) >= dump_probe.PLAINTEXT_MATCH
    assert dump_probe._match_ratio(page, cipher) < 0.05


def _capture_secrets(monkeypatch: pytest.MonkeyPatch) -> dict:
    from packer import payload
    seen: dict = {}
    real = payload._derive_section_key

    def spy(master_key: bytes, salt: bytes, rva: int, variance=None) -> bytes:
        out = real(master_key, salt, rva, variance=variance)
        seen["master"] = bytes(master_key)
        seen[f"section_key:{rva:#x}"] = out
        return out

    monkeypatch.setattr(payload, "_derive_section_key", spy)
    return seen


_PHASES = (
    ("startup", None, 0.0),
    ("after-hot-work", ["work 0 24 40 4"], 0.0),
    ("hot-then-idle", None, 10.0),
    ("after-full-work", ["work 0 96 8 4", "xrel 0 600"], 0.0),
    ("full-then-idle", None, 10.0),
)


def _drive(exe: Path, original: dump_probe.PeImage, label: str, secrets: dict,
           env: dict, probe: bool = True) -> tuple[list[dict], list[str]]:
    rows: list[dict] = []
    answers: list[str] = []
    proc = fx.FixtureProcess(exe, env=env)
    try:
        for phase, commands, idle in _PHASES:
            for command in commands or ():
                answers.append(proc.command(command))
            if idle:
                time.sleep(idle)
            if probe:
                needles = {}
                if "master" in secrets:
                    needles["master_key"] = secrets["master"]
                needles.update({k: v for k, v in secrets.items()
                                if k.startswith("section_key:")})
                report = dump_probe.probe(proc.pid, original, label=f"{label}/{phase}",
                                          secrets=needles, force_read=True)
                rows.append(report.row())
        assert proc.quit() == 0
    finally:
        proc.kill()
    return rows, answers


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_dump_resistance_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to run the native dump-resistance probe")
    if not fx.toolchain_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    if fx.live_session_running():
        pytest.skip("a live timing-sensitive session is running on this machine")
    from packer import orchestrator

    source = fx.build_fixture(tmp_path)
    original = dump_probe.parse_pe(source.read_bytes())
    stub_override = os.environ.get("LETHE_DUMP_PROBE_STUB")
    stub = Path(stub_override) if stub_override else fx.build_stub(tmp_path)

    _rows, reference = _drive(source, original, "input", {}, fx.env_with(), probe=False)

    variants = [("plain", {}), ("memguard", {"memory_guard": True})]
    fields = {f.name for f in dataclasses.fields(orchestrator.PackOptions)}
    # A baseline stub predating the eviction flag would reject it at startup.
    if "memory_guard_evict" in fields and os.environ.get("LETHE_DUMP_PROBE_NO_EVICT") != "1":
        variants.append(("memguard+evict",
                         {"memory_guard": True, "memory_guard_evict": True}))
    all_rows: list[dict] = []
    for label, options in variants:
        secrets = _capture_secrets(monkeypatch)
        packed = tmp_path / f"fixture_{label.replace('+', '_')}.exe"
        fx.pack(source, stub, packed, **options)
        rows, answers = _drive(packed, original, label, secrets, fx.env_with())
        assert answers == reference, (label, answers, reference)
        all_rows.extend(rows)
        monkeypatch.undo()

    print("\n" + dump_probe.format_table(all_rows))
    out = os.environ.get("LETHE_DUMP_PROBE_OUT")
    if out:
        Path(out).write_text(json.dumps(all_rows, indent=2), encoding="utf-8")

    by = {r["label"]: r for r in all_rows}
    # A plain pack is fully plaintext once unpacked: that is the documented limit.
    assert by["plain/startup"]["plaintext_pct"] == 100.0
    # Memory guard: before the program touches its code, nothing is plaintext
    # except the entry path.
    assert by["memguard/startup"]["plaintext_pct"] < 10.0
    # Whole pack keys never sit contiguously in readable memory.
    for row in all_rows:
        assert row["secret_hits"].get("master_key", 0) == 0, row
