"""Packing keeps the input's IMAGE_FILE_LARGE_ADDRESS_AWARE bit (RR-35).

The assembler used to set the bit on every output, so a program linked
/LARGEADDRESSAWARE:NO, which may truncate pointers to 31 bits, silently got
addresses above 2 GB once packed.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from packer import assemble, payload, pe_analyze
from packer.orchestrator import PackOptions

LAA = assemble.IMAGE_FILE_LARGE_ADDRESS_AWARE


def _file_characteristics(data: bytes) -> int:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    return struct.unpack_from("<H", data, pe + 4 + 18)[0]


def _with_characteristics(data: bytes, value: int) -> bytes:
    patched = bytearray(data)
    pe = struct.unpack_from("<I", patched, 0x3C)[0]
    struct.pack_into("<H", patched, pe + 4 + 18, value)
    return bytes(patched)


def _minimal_header(characteristics: int) -> bytes:
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", data, 0x40 + 4 + 18, characteristics)
    struct.pack_into("<H", data, 0x40 + 24, assemble.IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    return bytes(data)


@pytest.mark.parametrize("laa", [False, True])
def test_original_header_reports_the_input_laa_bit(tmp_path: Path, laa: bool) -> None:
    source = tmp_path / "input.exe"
    source.write_bytes(_minimal_header(0x0022 if laa else 0x0002))
    header = assemble._read_original_header(str(source), SimpleNamespace())
    assert header.large_address_aware is laa


def test_parsed_characteristics_are_the_fallback_without_a_file() -> None:
    parsed = SimpleNamespace(file_characteristics=0x0002)
    assert assemble._read_original_header(None, parsed).large_address_aware is False
    parsed = SimpleNamespace(file_characteristics=0x0022)
    assert assemble._read_original_header(None, parsed).large_address_aware is True


def _configured_fixture(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the packed-header check")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


@pytest.mark.parametrize("laa", [False, True])
def test_packed_output_copies_the_laa_bit(tmp_path: Path, laa: bool) -> None:
    stub_path = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    original = sample.read_bytes()
    characteristics = _file_characteristics(original)
    characteristics = (characteristics | LAA) if laa else (characteristics & ~LAA)
    source = tmp_path / "input.exe"
    source.write_bytes(_with_characteristics(original, characteristics))
    packed = tmp_path / "packed.exe"
    options = PackOptions(stub_path=str(stub_path))
    parsed = pe_analyze.analyze_pe(str(source))
    artifacts = payload.build_payload(parsed, options)
    assemble.build_output_pe(parsed, artifacts, str(packed), input_path=str(source),
                             options=options, stub_path=str(stub_path))
    assert bool(_file_characteristics(packed.read_bytes()) & LAA) is laa
