"""analyze_pe functional coverage: native PEs parse; the .NET refusal is wired
without false-positiving on native binaries."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
STUB = ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll"

pytest.importorskip("lief")
from packer import assemble, pe_analyze  # noqa: E402


def _write_minimal_pe(
    path: Path,
    *,
    entry_rva: int,
    is_dll: bool = False,
    executable_entry_section: bool = True,
) -> None:
    characteristics = assemble.IMAGE_SCN_CNT_INITIALIZED_DATA | assemble.IMAGE_SCN_MEM_READ
    if executable_entry_section:
        characteristics = (
            assemble.IMAGE_SCN_CNT_CODE
            | assemble.IMAGE_SCN_MEM_EXECUTE
            | assemble.IMAGE_SCN_MEM_READ
        )
    section = assemble._OutSection(
        ".text",
        0x1000,
        0x200,
        characteristics,
        b"\xC3" + b"\0" * 0x1FF,
    )
    assemble._serialize(
        str(path),
        [section],
        0x180000000 if is_dll else 0x140000000,
        0x1000,
        0x200,
        assemble._OrigHeader(),
        is_dll,
        entry_rva=entry_rva,
        base_of_code=section.rva,
        import_dir=(0, 0),
        reloc_dir=(0, 0),
        iat_dir=(0, 0),
        rsrc_dir=(0, 0),
        export_dir=(0, 0),
        tls_dir=(0, 0),
        delay_import_dir=(0, 0),
    )


@pytest.mark.skipif(not STUB.is_file(), reason="prebuilt stub absent")
def test_native_pe_analyzes_and_is_not_refused():
    # a real native x64 DLL must parse and must NOT trip the managed/.NET refusal
    parsed = pe_analyze.analyze_pe(str(STUB))
    assert parsed.is_dll is True
    assert parsed.sections, "native PE should expose sections"


def test_non_pe_is_rejected(tmp_path):
    junk = tmp_path / "x.bin"
    junk.write_bytes(b"not a pe at all " * 20)
    with pytest.raises(Exception):
        pe_analyze.analyze_pe(str(junk))


def test_zero_entrypoint_exe_is_refused(tmp_path):
    image = tmp_path / "zero_entry.exe"
    _write_minimal_pe(image, entry_rva=0)

    with pytest.raises(pe_analyze.PEArchError, match="no AddressOfEntryPoint"):
        pe_analyze.analyze_pe(str(image))


def test_out_of_image_entrypoint_is_refused(tmp_path):
    image = tmp_path / "outside_entry.exe"
    _write_minimal_pe(image, entry_rva=0x3000)

    with pytest.raises(ValueError, match="outside SizeOfImage"):
        pe_analyze.analyze_pe(str(image))


def test_nonexecutable_entrypoint_is_refused(tmp_path):
    image = tmp_path / "nonexec_entry.exe"
    _write_minimal_pe(image, entry_rva=0x1000, executable_entry_section=False)

    with pytest.raises(ValueError, match="not executable"):
        pe_analyze.analyze_pe(str(image))


def test_valid_exe_entrypoint_is_accepted(tmp_path):
    image = tmp_path / "valid_entry.exe"
    _write_minimal_pe(image, entry_rva=0x1000)

    parsed = pe_analyze.analyze_pe(str(image))

    assert parsed.is_dll is False
    assert parsed.oep_rva == 0x1000


def test_zero_entrypoint_dll_is_accepted(tmp_path):
    image = tmp_path / "noentry.dll"
    _write_minimal_pe(image, entry_rva=0, is_dll=True)

    parsed = pe_analyze.analyze_pe(str(image))

    assert parsed.is_dll is True
    assert parsed.oep_rva == 0
