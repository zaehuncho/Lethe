"""Overlay detection: data after the last section must never vanish silently."""
from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from packer import orchestrator, pe_analyze

_PE_OFFSET = 0x40
_OPTIONAL_SIZE = 0xF0
_SECTION_RAW_POINTER = 0x400
_SECTION_RAW_SIZE = 0x200
_IMAGE_END = _SECTION_RAW_POINTER + _SECTION_RAW_SIZE


def _image(tail: bytes = b"", certificate: tuple[int, int] = (0, 0),
           symbols: tuple[int, int] = (0, 0)) -> bytes:
    """Smallest header layout extract_overlay reads: one section, 16 dirs."""
    data = bytearray(_IMAGE_END)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, _PE_OFFSET)
    data[_PE_OFFSET:_PE_OFFSET + 4] = b"PE\0\0"
    # PointerToSymbolTable, NumberOfSymbols
    struct.pack_into("<II", data, _PE_OFFSET + 4 + 8, *symbols)
    struct.pack_into("<H", data, _PE_OFFSET + 6, 1)               # sections
    struct.pack_into("<H", data, _PE_OFFSET + 20, _OPTIONAL_SIZE)
    optional = _PE_OFFSET + 24
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 0x3C, 0x400)          # SizeOfHeaders
    struct.pack_into("<I", data, optional + 0x6C, 16)             # NumberOfRvaAndSizes
    struct.pack_into("<II", data, optional + 0x70 + 4 * 8, *certificate)
    section = optional + _OPTIONAL_SIZE
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<II", data, section + 16, _SECTION_RAW_SIZE, _SECTION_RAW_POINTER)
    return bytes(data) + tail


def _write(tmp_path: Path, data: bytes) -> str:
    path = tmp_path / "input.exe"
    path.write_bytes(data)
    return str(path)


def test_image_without_trailing_data_has_no_overlay(tmp_path: Path) -> None:
    assert pe_analyze.extract_overlay(_write(tmp_path, _image())) == (b"", 0)


def test_zero_padding_is_not_overlay(tmp_path: Path) -> None:
    assert pe_analyze.extract_overlay(_write(tmp_path, _image(b"\0" * 64))) == (b"", 0)


def test_appended_archive_is_reported_byte_exact(tmp_path: Path) -> None:
    tail = b"#!python\n" + b"PK\x05\x06" + bytes(18)
    assert pe_analyze.extract_overlay(_write(tmp_path, _image(tail))) == (tail, 0)


def test_certificate_table_is_reported_separately(tmp_path: Path) -> None:
    certificate = b"\x10\x00\x00\x00\x00\x02\x02\x00" + b"\xAB" * 8
    data = _image(certificate, certificate=(_IMAGE_END, len(certificate)))
    assert pe_analyze.extract_overlay(_write(tmp_path, data)) == (b"", len(certificate))


def test_overlay_before_a_certificate_table_is_kept(tmp_path: Path) -> None:
    payload = b"appended payload"
    certificate = b"\x10\x00\x00\x00\x00\x02\x02\x00" + b"\xCD" * 8
    data = _image(payload + certificate,
                  certificate=(_IMAGE_END + len(payload), len(certificate)))
    assert pe_analyze.extract_overlay(_write(tmp_path, data)) == (
        payload, len(certificate))


def _coff_symbols(names: list[bytes]) -> bytes:
    """GNU-ld-style COFF symbol records plus their string table."""
    records = bytearray()
    strings = bytearray()
    for index, name in enumerate(names):
        offset = 4 + len(strings)
        strings += name + b"\0"
        # Long name: zeroes then string-table offset; value, section 1,
        # type 0x20 (function), storage class 2 (external), no aux records.
        records += struct.pack("<IIIhHBB", 0, offset, 0x10 * index, 1, 0x20, 2, 0)
    return bytes(records) + struct.pack("<I", 4 + len(strings)) + bytes(strings)


_SYMBOL_NAMES = [b"pk_secret_function", b"main", b"license_check_internal"]


def test_coff_symbol_table_is_not_overlay(tmp_path: Path) -> None:
    """RR-9: an unstripped MinGW EXE keeps its COFF symbol and string tables
    after the last section. They are not overlay: the pack must not be
    refused for them, and --keep-overlay must never ship them."""
    table = _coff_symbols(_SYMBOL_NAMES)
    data = _image(table, symbols=(_IMAGE_END, len(_SYMBOL_NAMES)))
    path = _write(tmp_path, data)
    assert pe_analyze.extract_overlay(path) == (b"", 0)
    assert pe_analyze._overlay_and_symbols(path) == (b"", 0, len(table))
    assert pe_analyze.coff_symbol_table_range(data) == (
        _IMAGE_END, _IMAGE_END + len(table))


def test_coff_symbols_are_removed_from_a_real_overlay(tmp_path: Path) -> None:
    """A genuine appended payload after the symbol table is still overlay, and
    --keep-overlay appends it without a single symbol name."""
    table = _coff_symbols(_SYMBOL_NAMES)
    payload = b"PK\x05\x06appended archive"
    certificate = b"\x10\x00\x00\x00\x00\x02\x02\x00" + b"\xAB" * 8
    data = _image(table + payload + certificate,
                  certificate=(_IMAGE_END + len(table) + len(payload),
                               len(certificate)),
                  symbols=(_IMAGE_END, len(_SYMBOL_NAMES)))
    overlay, certificate_size = pe_analyze.extract_overlay(_write(tmp_path, data))
    assert overlay == payload
    assert certificate_size == len(certificate)
    for name in _SYMBOL_NAMES:
        assert name not in overlay


def test_truncated_coff_string_table_is_refused_with_strip_advice(
        tmp_path: Path) -> None:
    table = _coff_symbols(_SYMBOL_NAMES)
    data = _image(table[:-3], symbols=(_IMAGE_END, len(_SYMBOL_NAMES)))
    with pytest.raises(pe_analyze.CoffSymbolTableError, match="strip the input"):
        pe_analyze.extract_overlay(_write(tmp_path, data))


def test_symbol_table_inside_section_data_is_left_to_the_section(
        tmp_path: Path) -> None:
    table = _coff_symbols(_SYMBOL_NAMES)
    data = bytearray(_image())
    inside = _SECTION_RAW_POINTER
    data[inside:inside + len(table)] = table
    struct.pack_into("<II", data, _PE_OFFSET + 4 + 8, inside, len(_SYMBOL_NAMES))
    assert pe_analyze._overlay_and_symbols(_write(tmp_path, bytes(data))) == (
        b"", 0, 0)


def test_pack_refuses_overlay_unless_kept(tmp_path: Path, monkeypatch) -> None:
    source = _write(tmp_path, _image(b"payload"))
    monkeypatch.setattr(
        pe_analyze, "analyze_pe",
        lambda path: SimpleNamespace(overlay_size=7, certificate_table_size=0))
    monkeypatch.setattr(orchestrator, "detect_is_dll", lambda path: False)

    result = orchestrator.pack_file(
        source, orchestrator.PackOptions(output_path=str(tmp_path / "out.exe")))

    assert result.ok is False
    assert "7 bytes of overlay" in result.error
    assert "--keep-overlay" in result.error
    assert not (tmp_path / "out.exe").exists()


def test_overlay_is_refused_by_default() -> None:
    import lethe

    assert lethe.build_parser().parse_args(["input.exe"]).keep_overlay is False
    assert orchestrator.PackOptions().keep_overlay is False


def test_cli_forwards_keep_overlay(monkeypatch, tmp_path: Path) -> None:
    import lethe

    captured = {}

    def fake_pack(input_path, options, progress=None):
        captured["keep_overlay"] = options.keep_overlay
        return orchestrator.PackResult(
            input_path, options.output_path, False, "stop", 0, 0, 0.0, 0.0)

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    source = _write(tmp_path, _image())
    lethe.main([source, str(tmp_path / "out.exe"), "--keep-overlay"])
    assert captured == {"keep_overlay": True}


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
