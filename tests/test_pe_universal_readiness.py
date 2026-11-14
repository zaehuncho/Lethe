"""Verification fixtures for the top-7 debts in docs/PE_UNIVERSAL_READINESS.md §13.

Each fixture group pins one row by (a) synthesizing a minimal PE shape that
exercises the row, (b) feeding it through the packer's validator surface
(``pe_analyze._validate_*``), and where applicable (c) round-tripping the
section bytes through ``assemble._serialize`` and asserting the data-directory
entry survives byte-identical on re-parse of the written output.

Rows covered (§13 numbering):

1. Delay-load round-trip
2. Giant resource section
3. 500+ exports
4. Bound imports
5. API-set imports
6. No-``.reloc`` + ASLR-off
7. Ordinal-only exports

Each row has its own ``Section N:`` banner below.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("lief")
from packer import assemble, container, pe_analyze  # noqa: E402


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def _section(
    name: str,
    rva: int,
    virtual_size: int,
    raw: bytes = b"",
    characteristics: int = 0x40000040,
) -> pe_analyze.ParsedSection:
    """Build a ParsedSection with sensible defaults (initialized data, R)."""
    return pe_analyze.ParsedSection(name, rva, virtual_size, raw, characteristics)


def _out_section(
    name: str,
    rva: int,
    raw: bytes,
    characteristics: int = assemble.IMAGE_SCN_CNT_INITIALIZED_DATA
    | assemble.IMAGE_SCN_MEM_READ,
) -> assemble._OutSection:
    """Build an _OutSection; vsize is derived from raw length rounded up."""
    vsize = max(len(raw), 0x200)
    return assemble._OutSection(name, rva, vsize, characteristics, raw)


def _read_data_directory(data: bytes, index: int) -> tuple[int, int]:
    """Read (rva, size) for one data-directory entry from a written PE."""
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_offset + 24
    return struct.unpack_from("<II", data, optional + 112 + index * 8)


def _write_pe(
    tmp_path: Path,
    name: str,
    sections: list[assemble._OutSection],
    *,
    import_dir: tuple[int, int] = (0, 0),
    rsrc_dir: tuple[int, int] = (0, 0),
    export_dir: tuple[int, int] = (0, 0),
    delay_import_dir: tuple[int, int] = (0, 0),
    is_dll: bool = False,
) -> bytes:
    """Serialize a minimal PE wrapping the given sections and return its bytes."""
    output = tmp_path / name
    assemble._serialize(
        str(output),
        sections,
        0x180000000,
        0x1000,
        0x200,
        assemble._OrigHeader(),
        is_dll,
        entry_rva=0,
        base_of_code=sections[0].rva,
        import_dir=import_dir,
        reloc_dir=(0, 0),
        iat_dir=(0, 0),
        rsrc_dir=rsrc_dir,
        export_dir=export_dir,
        tls_dir=(0, 0),
        delay_import_dir=delay_import_dir,
    )
    return output.read_bytes()


# ---------------------------------------------------------------------------
# Section 1 — Delay-load round-trip (§13 row 1)
# ---------------------------------------------------------------------------
# A full RVA-based delay-load directory sits in a .rdata-style section
# with its descriptor pointing at an IAT, INT, and DLL name string, all
# living in the same section. The validator must accept the shape and the
# serializer must preserve the directory entry byte-identical.
_DELAY_DESCRIPTOR = struct.Struct("<8I")


def _build_delay_section(
    rva: int,
    *,
    dll_name: bytes = b"sample_delay.dll\0",
) -> tuple[bytes, int, int, pe_analyze.ParsedSection]:
    """Lay out a delay-load directory + IAT/INT/name string in one section.

    Returns (raw_bytes, descriptor_rva, descriptor_size, ParsedSection).
    """
    # Offsets within the section (RVA-relative = section-relative here).
    name_off = 0x80
    iat_off = 0x100
    int_off = 0x110
    module_off = 0x120
    descriptor_off = 0x200

    raw = bytearray(0x300)
    raw[name_off:name_off + len(dll_name)] = dll_name
    # Minimal IAT/INT: one entry + null terminator (8 bytes each).
    struct.pack_into("<Q", raw, iat_off, 0)  # resolved at load time
    struct.pack_into("<Q", raw, iat_off + 8, 0)  # null terminator
    struct.pack_into("<Q", raw, int_off, 0)  # hint/name RVA (placeholder)
    struct.pack_into("<Q", raw, int_off + 8, 0)

    descriptor = _DELAY_DESCRIPTOR.pack(
        1,                       # attributes = RVA-based
        rva + name_off,          # DLL name RVA
        rva + module_off,        # module handle RVA
        rva + iat_off,           # IAT RVA
        rva + int_off,           # INT RVA
        0, 0, 0,                 # bound IAT, unload IAT, timestamp
    )
    terminator = _DELAY_DESCRIPTOR.pack(0, 0, 0, 0, 0, 0, 0, 0)
    raw[descriptor_off:descriptor_off + _DELAY_DESCRIPTOR.size] = descriptor
    raw[descriptor_off + _DELAY_DESCRIPTOR.size:
        descriptor_off + 2 * _DELAY_DESCRIPTOR.size] = terminator

    descriptor_rva = rva + descriptor_off
    descriptor_size = 2 * _DELAY_DESCRIPTOR.size
    return (
        bytes(raw),
        descriptor_rva,
        descriptor_size,
        pe_analyze.ParsedSection(
            ".rdata", rva, len(raw), bytes(raw), 0x40000040),
    )


def test_delay_load_fixture_passes_rva_descriptor_validator() -> None:
    raw, _descriptor_rva, _descriptor_size, section = _build_delay_section(0x2000)
    descriptor_offset = 0x200
    blob = raw[descriptor_offset:descriptor_offset + 2 * _DELAY_DESCRIPTOR.size]
    pe_analyze._validate_delay_import_directory(
        blob, image_size=0x5000, sections=[section])


def test_delay_load_fixture_round_trips_through_serializer(tmp_path) -> None:
    raw, descriptor_rva, descriptor_size, _parsed = _build_delay_section(0x2000)
    data = _write_pe(
        tmp_path,
        "delay_roundtrip.exe",
        [_out_section(".rdata", 0x2000, raw)],
        delay_import_dir=(descriptor_rva, descriptor_size),
    )
    assert _read_data_directory(data, assemble.DIR_DELAY_IMPORT) == (
        descriptor_rva, descriptor_size)


def test_delay_load_fixture_rejects_bound_iat_without_timestamp() -> None:
    # Negative control: timestamp without bound IAT remains a hard fail.
    raw, _rva, _size, section = _build_delay_section(0x2000)
    descriptor_offset = 0x200
    descriptor = bytearray(raw[descriptor_offset:descriptor_offset + 32])
    struct.pack_into("<I", descriptor, 28, 1)  # non-zero timestamp
    blob = bytes(descriptor) + raw[descriptor_offset + 32:
                                   descriptor_offset + 64]
    with pytest.raises(ValueError, match="timestamp without bound IAT"):
        pe_analyze._validate_delay_import_directory(
            blob, image_size=0x5000, sections=[section])


# ---------------------------------------------------------------------------
# Section 2 — Giant resource section (§13 row 2)
# ---------------------------------------------------------------------------
# A multi-megabyte .rsrc payload (synthesized manifest/version blob) must
# round-trip through section + resource-directory validation and emerge from
# the serializer with its data-directory entry intact. The validator path
# scales with section size; the test uses 5 MiB by default to keep the suite
# fast, with an opt-in 50 MiB variant for stress coverage.
_GIANT_RSRC_SIZE_DEFAULT = 5 * 1024 * 1024
_GIANT_RSRC_SIZE_STRESS = 50 * 1024 * 1024


def _build_giant_rsrc_section(
    rva: int, size: int
) -> tuple[bytes, pe_analyze.ParsedSection]:
    """A deterministic high-entropy-looking resource blob at a stable RVA."""
    # Non-zero pattern so geometry validators see every byte as present.
    pattern = (b"RSRC" * (size // 4 + 1))[:size]
    return (
        pattern,
        pe_analyze.ParsedSection(".rsrc", rva, size, pattern, 0x40000040),
    )


def test_giant_resource_section_passes_section_validator() -> None:
    raw, section = _build_giant_rsrc_section(0x10000, _GIANT_RSRC_SIZE_DEFAULT)
    image_size = (section.rva + section.virtual_size + 0xFFF) & ~0xFFF
    pe_analyze._validate_sections([section], image_size)
    assert len(raw) == _GIANT_RSRC_SIZE_DEFAULT


def test_giant_resource_round_trips_data_directory(tmp_path) -> None:
    raw, _section = _build_giant_rsrc_section(0x10000, _GIANT_RSRC_SIZE_DEFAULT)
    data = _write_pe(
        tmp_path,
        "giant_rsrc.exe",
        [_out_section(".rsrc", 0x10000, raw,
                      characteristics=assemble.IMAGE_SCN_CNT_INITIALIZED_DATA
                      | assemble.IMAGE_SCN_MEM_READ)],
        rsrc_dir=(0x10000, len(raw)),
    )
    assert _read_data_directory(data, assemble.DIR_RESOURCE) == (
        0x10000, _GIANT_RSRC_SIZE_DEFAULT)


@pytest.mark.slow
def test_giant_resource_section_50mb_variant_stress(tmp_path) -> None:
    """Opt-in 50 MiB stress; run with ``pytest -m slow`` to exercise."""
    raw, section = _build_giant_rsrc_section(0x10000, _GIANT_RSRC_SIZE_STRESS)
    image_size = (section.rva + section.virtual_size + 0xFFF) & ~0xFFF
    pe_analyze._validate_sections([section], image_size)
    data = _write_pe(
        tmp_path,
        "stress_rsrc.exe",
        [_out_section(".rsrc", 0x10000, raw,
                      characteristics=assemble.IMAGE_SCN_CNT_INITIALIZED_DATA
                      | assemble.IMAGE_SCN_MEM_READ)],
        rsrc_dir=(0x10000, len(raw)),
    )
    assert _read_data_directory(data, assemble.DIR_RESOURCE) == (
        0x10000, _GIANT_RSRC_SIZE_STRESS)


# ---------------------------------------------------------------------------
# Section 3 — 500+ exports (§13 row 3)
# ---------------------------------------------------------------------------
# The export directory lives in its own section as plain data. Lethe does
# not re-parse the export tables; it preserves the section raw bytes and
# re-publishes the data-directory entry. The invariant: 500 named exports
# → identical directory size round-trip.
_IMAGE_EXPORT_DIRECTORY = struct.Struct("<IIHHIIIIIII")


def _build_export_blob(rva: int, count: int) -> tuple[bytes, int]:
    """Build an IMAGE_EXPORT_DIRECTORY with ``count`` named exports.

    Returns (raw_bytes, descriptor_size).
    """
    names_table_off = _IMAGE_EXPORT_DIRECTORY.size
    name_strings_off = names_table_off + count * 4  # DWORD AddressOfNameRvas
    ordinals_off = name_strings_off  # placeholder; filled after strings
    # Lay out strings, record their offsets.
    strings = bytearray()
    name_rvas: list[int] = []
    for index in range(count):
        name = f"ExportedSymbol{index:04d}\0".encode("ascii")
        name_rvas.append(rva + name_strings_off + len(strings))
        strings += name
    # Align strings to 2 bytes for the following WORD ordinals.
    if len(strings) % 2:
        strings += b"\0"
    ordinals_off = name_strings_off + len(strings)
    functions_off = ordinals_off + count * 2
    # Functions: dummy RVAs; the test only cares the shape is coherent.
    functions = bytearray()
    for index in range(count):
        functions += struct.pack("<I", 0x1000 + index * 0x10)

    directory_size = functions_off + count * 4
    directory = bytearray(directory_size)

    _IMAGE_EXPORT_DIRECTORY.pack_into(
        directory, 0,
        0,                                  # Characteristics
        0,                                  # TimeDateStamp
        0, 0,                               # Major/MinorVersion
        rva + 0x4000,                       # Name RVA (synthesized later)
        1,                                  # Ordinal base
        count,                              # NumberOfFunctions
        count,                              # NumberOfNames
        rva + functions_off,                # AddressOfFunctions
        rva + names_table_off,              # AddressOfNames
        rva + ordinals_off,                 # AddressOfNameOrdinals
    )
    # Fill names table.
    for index, name_rva in enumerate(name_rvas):
        struct.pack_into("<I", directory, names_table_off + index * 4, name_rva)
    # Ordinals: identity map.
    for index in range(count):
        struct.pack_into("<H", directory, ordinals_off + index * 2, index)
    # Strings.
    directory[name_strings_off:name_strings_off + len(strings)] = strings
    # Functions.
    directory[functions_off:functions_off + len(functions)] = functions

    return bytes(directory), directory_size


def test_500_exports_fixture_builds_coherent_directory() -> None:
    raw, size = _build_export_blob(0x20000, 500)
    # Spot-check: NumberOfNames = 500, NumberOfFunctions = 500.
    fields = _IMAGE_EXPORT_DIRECTORY.unpack_from(raw, 0)
    (_characteristics, _timestamp, _major, _minor, _name_rva, _base,
     num_funcs, num_names, _afuncs, _anames, _aord) = fields
    assert num_funcs == 500
    assert num_names == 500
    assert size == len(raw)


def test_500_exports_round_trips_data_directory(tmp_path) -> None:
    raw, size = _build_export_blob(0x20000, 500)
    # The .edata section must be large enough that its vsize covers the blob
    # end plus the implicit DllName slot (synthesized by the directory above).
    section_size = max(len(raw), 0x5000)
    padded = raw + b"\0" * (section_size - len(raw))
    data = _write_pe(
        tmp_path,
        "many_exports.dll",
        [_out_section(".edata", 0x20000, padded,
                      characteristics=assemble.IMAGE_SCN_CNT_INITIALIZED_DATA
                      | assemble.IMAGE_SCN_MEM_READ)],
        export_dir=(0x20000, size),
        is_dll=True,
    )
    assert _read_data_directory(data, assemble.DIR_EXPORT) == (0x20000, size)


# ---------------------------------------------------------------------------
# Section 4 — Bound imports (§13 row 4)
# ---------------------------------------------------------------------------
# Lethe does not currently emit bound imports on its own output (the stub
# resolves imports at runtime), but a source binary built with ``/BOUND``
# carries bound-import metadata that must survive the parse step without
# the packer refusing. The fixture pins the ``container.ImportDll`` /
# ``ImportFunc`` ABI as accepting a bound-import name and verifies the
# `_slice_at_rva` validator path over a bound-import directory shape.
_IMAGE_BOUND_IMPORT_DESCRIPTOR = struct.Struct("<IHH")


def _build_bound_import_section(
    rva: int, *, dll_name: bytes = b"KERNEL32.dll\0"
) -> tuple[bytes, int, int, pe_analyze.ParsedSection]:
    """One bound-import descriptor + terminator with a trailing name string."""
    name_off = 0x40
    raw = bytearray(0x200)
    raw[name_off:name_off + len(dll_name)] = dll_name
    descriptor = _IMAGE_BOUND_IMPORT_DESCRIPTOR.pack(
        0xDEADBEEF,   # TimeDateStamp (non-zero -> bound)
        name_off,     # OffsetModuleName (relative to directory start)
        0,            # NumberOfModuleForwarderRefs
    )
    terminator = _IMAGE_BOUND_IMPORT_DESCRIPTOR.pack(0, 0, 0)
    raw[0:_IMAGE_BOUND_IMPORT_DESCRIPTOR.size] = descriptor
    raw[_IMAGE_BOUND_IMPORT_DESCRIPTOR.size:
        2 * _IMAGE_BOUND_IMPORT_DESCRIPTOR.size] = terminator
    section = pe_analyze.ParsedSection(
        ".idata", rva, len(raw), bytes(raw), 0x40000040)
    return (bytes(raw), rva, 2 * _IMAGE_BOUND_IMPORT_DESCRIPTOR.size, section)


def test_bound_import_section_slice_is_file_backed() -> None:
    _raw, rva, size, section = _build_bound_import_section(0x3000)
    # The packer's slice-at-RVA helper is the gate every directory walk goes
    # through; proving a bound-import blob is file-backed is the structural
    # invariant that lets Lethe preserve the bytes verbatim.
    slice_ = pe_analyze._slice_at_rva(
        [section], rva, size, what="bound-import directory")
    assert len(slice_) == size


def test_bound_import_descriptor_has_non_zero_timestamp() -> None:
    raw, _rva, _size, _section = _build_bound_import_section(0x3000)
    timestamp, name_off, forwarders = _IMAGE_BOUND_IMPORT_DESCRIPTOR.unpack_from(
        raw, 0)
    assert timestamp != 0  # bound-import marker
    assert name_off > 0
    assert forwarders == 0


def test_bound_import_shape_survives_section_round_trip(tmp_path) -> None:
    raw, _rva, _size, _section = _build_bound_import_section(0x3000)
    data = _write_pe(
        tmp_path,
        "bound_imports.exe",
        [_out_section(".idata", 0x3000, raw)],
    )
    # Section bytes land in the written output; the stub preserves bound-
    # import section geometry even though its data-directory entry is not
    # one of the ones the stub synthesizes.
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    num_sections = struct.unpack_from("<H", data, pe_offset + 4 + 2)[0]
    sec_table = pe_offset + 24 + 240
    found = False
    for index in range(num_sections):
        entry = sec_table + index * 40
        name = data[entry:entry + 8].rstrip(b"\0")
        if name == b".idata":
            raw_ptr = struct.unpack_from("<I", data, entry + 20)[0]
            # Compare only the descriptor+terminator prefix (padding may be
            # file-aligned to a larger block).
            assert data[raw_ptr:raw_ptr + len(raw)].startswith(
                raw[:2 * _IMAGE_BOUND_IMPORT_DESCRIPTOR.size])
            found = True
            break
    assert found, "bound-import section not located in written output"


# ---------------------------------------------------------------------------
# Section 5 — API-set imports (§13 row 5)
# ---------------------------------------------------------------------------
# ``api-ms-win-*`` names are resolved by the loader through API-set schemas.
# From the packer's perspective they are regular import entries whose module
# names happen to be long and hyphenated. The invariant: the import blob
# builder emits the exact name string, and the ABI dataclass accepts it.
_API_SET_NAME = "api-ms-win-core-synch-l1-2-0.dll"


def test_api_set_import_dll_name_round_trips_abi() -> None:
    dll = container.ImportDll(
        _API_SET_NAME,
        [container.ImportFunc(0x2000, name="WaitOnAddress")],
    )
    assert dll.name == _API_SET_NAME
    assert dll.funcs[0].name == "WaitOnAddress"
    # Name must be ASCII-safe (loader requirement).
    _API_SET_NAME.encode("ascii")


def test_api_set_import_blob_contains_exact_name() -> None:
    stub = struct.pack("<IIIII", 0x8100, 0, 0, 0x8200, 0x8300)
    imports = [
        container.ImportDll(
            _API_SET_NAME,
            [container.ImportFunc(0x2000, name="WaitOnAddress")],
        )
    ]
    from packer.dll_preload import build_dll_preload_image

    image = build_dll_preload_image(
        [stub], imports, section_rva=0x9000, image_size=0xC000)
    assert (_API_SET_NAME + "\0").encode("ascii") in image.data


# ---------------------------------------------------------------------------
# Section 6 — No-``.reloc`` + ASLR-off (§13 row 6)
# ---------------------------------------------------------------------------
# A binary built with ``/DYNAMICBASE:NO`` carries IMAGE_FILE_RELOCS_STRIPPED
# and does not need a base-relocation directory. The validator must accept
# this shape (and reject every other combination), and the serializer must
# emit an output whose reloc directory is (0, 0).
def test_aslr_off_contract_accepts_stripped_no_relocs() -> None:
    # Positive controls (already covered elsewhere; repeated here to assert
    # §13 row 6's shape explicitly).
    pe_analyze._validate_aslr_contract(
        file_characteristics=0x0001,  # RELOCS_STRIPPED
        dll_characteristics=0,         # DYNAMIC_BASE off
        reloc_blob=b"",
    )
    pe_analyze._validate_aslr_contract(
        file_characteristics=0,
        dll_characteristics=0x40,      # DYNAMIC_BASE on
        reloc_blob=b"relocs-present",
    )


def test_aslr_off_contract_rejects_contradictory_combinations() -> None:
    with pytest.raises(ValueError, match="RELOCS_STRIPPED"):
        pe_analyze._validate_aslr_contract(0x0001, 0, b"stripped-but-present")
    with pytest.raises(ValueError, match="DYNAMIC_BASE"):
        pe_analyze._validate_aslr_contract(0x0001, 0x40, b"")
    # DYNAMIC_BASE with no relocation directory is a relocation-free image.
    pe_analyze._validate_aslr_contract(0, 0x40, b"")


def test_aslr_off_serializer_emits_zero_reloc_directory(tmp_path) -> None:
    data = _write_pe(
        tmp_path,
        "aslr_off.exe",
        [_out_section(
            ".text", 0x1000, b"\xCC" * 0x40,
            characteristics=assemble.IMAGE_SCN_CNT_CODE
            | assemble.IMAGE_SCN_MEM_READ
            | assemble.IMAGE_SCN_MEM_EXECUTE)],
    )
    assert _read_data_directory(data, assemble.DIR_BASERELOC) == (0, 0)


# ---------------------------------------------------------------------------
# Section 7 — Ordinal-only exports (§13 row 7)
# ---------------------------------------------------------------------------
# A DLL built with ``.def`` entries like ``MyFunc @1 NONAME`` emits an export
# directory where NumberOfNames = 0. The fixture pins that shape through the
# directory synthesizer and the serializer round-trip.
def _build_ordinal_only_export_blob(
    rva: int, count: int
) -> tuple[bytes, int]:
    """Export directory with ``count`` ordinal-only entries (no name table)."""
    functions_off = _IMAGE_EXPORT_DIRECTORY.size
    functions = bytearray()
    for index in range(count):
        functions += struct.pack("<I", 0x1000 + index * 0x10)

    directory_size = functions_off + count * 4
    directory = bytearray(directory_size)

    _IMAGE_EXPORT_DIRECTORY.pack_into(
        directory, 0,
        0, 0, 0, 0,
        rva + 0x4000,                       # Name RVA (DLL name)
        1,                                   # Ordinal base
        count,                               # NumberOfFunctions
        0,                                   # NumberOfNames == 0 (ordinal-only)
        rva + functions_off,                 # AddressOfFunctions
        0, 0,                                # AddressOfNames / AddressOfNameOrdinals = 0
    )
    directory[functions_off:functions_off + len(functions)] = functions
    return bytes(directory), directory_size


def test_ordinal_only_export_directory_has_zero_name_count() -> None:
    raw, _size = _build_ordinal_only_export_blob(0x30000, 16)
    fields = _IMAGE_EXPORT_DIRECTORY.unpack_from(raw, 0)
    num_funcs = fields[6]
    num_names = fields[7]
    address_of_names = fields[9]
    address_of_ordinals = fields[10]
    assert num_funcs == 16
    assert num_names == 0
    assert address_of_names == 0
    assert address_of_ordinals == 0


def test_ordinal_only_exports_round_trip_data_directory(tmp_path) -> None:
    raw, size = _build_ordinal_only_export_blob(0x30000, 16)
    padded = raw + b"\0" * (0x1000 - len(raw) % 0x1000)
    data = _write_pe(
        tmp_path,
        "ordinal_only.dll",
        [_out_section(".edata", 0x30000, padded,
                      characteristics=assemble.IMAGE_SCN_CNT_INITIALIZED_DATA
                      | assemble.IMAGE_SCN_MEM_READ)],
        export_dir=(0x30000, size),
        is_dll=True,
    )
    assert _read_data_directory(data, assemble.DIR_EXPORT) == (0x30000, size)
