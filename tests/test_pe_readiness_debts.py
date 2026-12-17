"""Remaining structural verification debts from docs/PE_UNIVERSAL_READINESS.md §13.

* §2 non-standard ``e_lfanew``: a PE whose NT headers sit at an unusual offset
  (directly after the DOS header, or late in the header page) parses to the
  same image as the conventional layout.
* §2 ``BaseOfData``: PE32+ has no such field; the four bytes a PE32 reader
  would call BaseOfData are the upper half of the 64-bit ImageBase.
* §3 500+ imports: the hash-based import blob round-trips 2,100 imports
  (by-hash and by-ordinal, several DLLs) exactly.
* §4 mixed named + ordinal exports: an export directory with named and
  ordinal-only functions keeps its data-directory entry byte-identical.

The native counterparts (forwarded imports, 64-bit relocation delta) live in
tests/test_export_index_native.py; tests/test_overlay.py already covers §2
overlay data and tests/production_corpus.ps1 (dll.guardcf.suppression) covers
§9 suppressed GFIDs.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("lief")
from packer import assemble, container, pe_analyze  # noqa: E402
import test_pe_universal_readiness as readiness  # noqa: E402


def _tiny_exe(tmp_path: Path) -> bytes:
    code = b"\xc3" + b"\xcc" * 0x1FF
    data = bytearray(readiness._write_pe(
        tmp_path, "base.exe",
        [readiness._out_section(".text", 0x1000, code, characteristics=0x60000020)]))
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, pe + 24 + 16, 0x1000)
    data = bytes(data)
    (tmp_path / "base.exe").write_bytes(data)
    return data


def _move_nt_headers(data: bytes, new_offset: int) -> bytes:
    old = struct.unpack_from("<I", data, 0x3C)[0]
    optional_size = struct.unpack_from("<H", data, old + 20)[0]
    sections = struct.unpack_from("<H", data, old + 6)[0]
    length = 4 + 20 + optional_size + 40 * sections
    size_of_headers = struct.unpack_from("<I", data, old + 24 + 0x3C)[0]
    assert new_offset >= 0x40 and new_offset % 8 == 0
    assert new_offset + length <= size_of_headers
    headers = data[old:old + length]
    moved = bytearray(data)
    moved[0x40:size_of_headers] = bytes(size_of_headers - 0x40)
    moved[new_offset:new_offset + length] = headers
    struct.pack_into("<I", moved, 0x3C, new_offset)
    return bytes(moved)


def _summary(parsed: pe_analyze.ParsedPE) -> tuple:
    return (
        parsed.image_base,
        parsed.size_of_image,
        parsed.section_alignment,
        tuple((s.name, s.rva, s.virtual_size, bytes(s.raw), s.characteristics)
              for s in parsed.sections),
    )


@pytest.mark.parametrize("offset", [0x40, 0x80])
def test_nonstandard_e_lfanew_parses_identically(tmp_path: Path, offset: int) -> None:
    data = _tiny_exe(tmp_path)
    # Packs put the PE header at 0xC0, after the identity record at 0x80.
    assert struct.unpack_from("<I", data, 0x3C)[0] == 0xC0
    moved = tmp_path / f"moved_{offset:x}.exe"
    moved.write_bytes(_move_nt_headers(data, offset))
    reference = pe_analyze.analyze_pe(str(tmp_path / "base.exe"))
    relocated = pe_analyze.analyze_pe(str(moved))
    assert _summary(relocated) == _summary(reference)


def test_pe32_plus_has_no_base_of_data_field(tmp_path: Path) -> None:
    data = _tiny_exe(tmp_path)
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20B      # PE32+
    # PE32 would place BaseOfData at optional+24; in PE32+ that dword is the
    # high half of the 8-byte ImageBase that starts there.
    low, high = struct.unpack_from("<II", data, optional + 24)
    assert (high << 32) | low == 0x180000000
    assert high == 1
    assert pe_analyze.analyze_pe(str(tmp_path / "base.exe")).image_base == 0x180000000


def test_import_blob_round_trips_2100_imports() -> None:
    dlls = []
    iat = 0x40000
    for dll_index in range(3):
        funcs = []
        for func_index in range(700):
            if func_index % 10 == 9:
                funcs.append(container.ImportFunc(iat, by_ordinal=True,
                                                  ordinal=func_index + 1))
            else:
                funcs.append(container.ImportFunc(
                    iat, name=f"Function_{dll_index}_{func_index:04d}"))
            iat += 8
        dlls.append(container.ImportDll(f"stress_{dll_index}.dll", funcs))
    blob = container.build_import_blob(dlls)
    parsed = container.parse_import_blob(blob)
    assert [d.name for d in parsed] == [d.name for d in dlls]
    assert sum(len(d.funcs) for d in parsed) == 2100
    for source, round_tripped in zip(dlls, parsed):
        assert [f.iat_rva for f in round_tripped.funcs] == [f.iat_rva for f in source.funcs]
        assert [(f.by_ordinal, f.ordinal) for f in round_tripped.funcs] == [
            (f.by_ordinal, f.ordinal if f.by_ordinal else 0) for f in source.funcs]
    # Every by-name entry carries its own FNV-1a hash, in order.
    hashes = []
    pos = 4 + struct.unpack_from("<I", blob, 0)[0]
    for _dll in dlls:
        pos += 13
        for _ in range(700):
            hint, value = struct.unpack_from("<HI", blob, pos + 4)
            if hint == container.IMPORT_HINT_BY_HASH:
                hashes.append(value)
            pos += container.IMPORT_FUNC_ENTRY_SIZE
    expected = [container._import_hash(f.name) for d in dlls for f in d.funcs
                if not f.by_ordinal]
    assert hashes == expected


def _mixed_export_blob(rva: int, named: int, ordinal_only: int) -> tuple[bytes, int]:
    header = readiness._IMAGE_EXPORT_DIRECTORY
    total = named + ordinal_only
    names_off = header.size
    strings_off = names_off + named * 4
    strings = bytearray()
    name_rvas = []
    for index in range(named):
        name_rvas.append(rva + strings_off + len(strings))
        strings += f"Named{index:03d}\0".encode("ascii")
    if len(strings) % 2:
        strings += b"\0"
    ordinals_off = strings_off + len(strings)
    functions_off = ordinals_off + named * 2
    size = functions_off + total * 4
    raw = bytearray(size)
    header.pack_into(raw, 0, 0, 0, 0, 0, rva + 0x4000, 100, total, named,
                     rva + functions_off, rva + names_off, rva + ordinals_off)
    for index, name_rva in enumerate(name_rvas):
        struct.pack_into("<I", raw, names_off + index * 4, name_rva)
    for index in range(named):            # named exports use the even slots
        struct.pack_into("<H", raw, ordinals_off + index * 2, index * 2)
    raw[strings_off:strings_off + len(strings)] = strings
    for index in range(total):
        struct.pack_into("<I", raw, functions_off + index * 4, 0x1000 + index * 0x10)
    return bytes(raw), size


def test_mixed_named_and_ordinal_exports_round_trip(tmp_path: Path) -> None:
    raw, size = _mixed_export_blob(0x20000, named=40, ordinal_only=40)
    fields = readiness._IMAGE_EXPORT_DIRECTORY.unpack_from(raw, 0)
    assert fields[6] == 80 and fields[7] == 40          # functions, names
    named_slots = {struct.unpack_from("<H", raw, fields[10] - 0x20000 + i * 2)[0]
                   for i in range(40)}
    assert len(named_slots) == 40 and len(set(range(80)) - named_slots) == 40
    padded = raw + b"\0" * (0x5000 - len(raw))
    data = readiness._write_pe(
        tmp_path, "mixed_exports.dll",
        [readiness._out_section(".edata", 0x20000, padded)],
        export_dir=(0x20000, size), is_dll=True)
    assert readiness._read_data_directory(data, assemble.DIR_EXPORT) == (0x20000, size)
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    section = pe_offset + 24 + 240
    raw_pointer = struct.unpack_from("<I", data, section + 20)[0]
    assert data[raw_pointer:raw_pointer + size] == raw


def test_dos_header_fields_sit_in_their_own_slots() -> None:
    """IMAGE_DOS_HEADER: e_minalloc is the word at 0x0A and e_maxalloc the word
    at 0x0C. The header once wrote 0xFFFF one slot early."""
    header = assemble._dos_header(0x80)
    assert len(header) == 0x40 and header[:2] == b"MZ"
    words = struct.unpack_from("<14H", header, 0x02)
    (e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc, e_ss, e_sp,
     e_csum, e_ip, e_cs, e_lfarlc, e_ovno, _reserved) = words
    assert (e_cblp, e_cp, e_crlc, e_cparhdr) == (0x0090, 0x0003, 0, 0x0004)
    assert e_minalloc == 0
    assert e_maxalloc == 0xFFFF
    assert (e_ss, e_sp, e_csum, e_ip, e_cs) == (0, 0x00B8, 0, 0, 0)
    assert (e_lfarlc, e_ovno) == (0x0040, 0)
    assert struct.unpack_from("<I", header, 0x3C)[0] == 0x80
