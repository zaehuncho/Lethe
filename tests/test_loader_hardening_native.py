"""Native regressions for the packer/stub loader findings of the runtime red-team
review (REDTEAM_RUNTIME_FINDINGS.md):

- RR-10: a shrunken outer (stub) TLS template must fail closed before the stub
  writes its fixed-size block into the OS-allocated TLS slot;
- RR-25/RR-46: any failure after the first section is restored wipes every
  restored section, the failing one included;
- RR-29: a packed DLL refuses an edited name in its plaintext outer import
  table instead of copying the redirected slot into the protected IAT;
- RR-30: an original_size_of_image larger than the mapped image, or reaching
  into the stub, is refused;
- RR-47: the main EXE never stands in for a DLL whose name hashes alike.

They need LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE (static_host.exe
and sample_dll.dll are taken from the sample's folder).
"""
from __future__ import annotations

import dataclasses
import os
import shutil
import struct
from pathlib import Path

import pytest

from packer import assemble, container, payload, pe_analyze
from packer.orchestrator import PackOptions
from tests.native_exit_probe import run_and_read_at_exit, run_exit_code

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")

SAMPLE_EXIT = 42
STATUS_DLL_INIT_FAILED = 0xC0000142


def _configured_fixture(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the native loader regressions")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


def _sample_file(name: str) -> Path:
    path = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE").parent / name
    if not path.is_file():
        pytest.skip(f"{name} is not next to LETHE_NATIVE_SAMPLE_EXE")
    return path


def _pack(source: Path, output: Path, *, is_dll: bool = False) -> pe_analyze.ParsedPE:
    stub = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    options = PackOptions(stub_path=str(stub), is_dll=is_dll)
    parsed = pe_analyze.analyze_pe(str(source))
    artifacts = payload.build_payload(parsed, options)
    assemble.build_output_pe(parsed, artifacts, str(output), input_path=str(source),
                             options=options, stub_path=str(stub))
    return parsed


def _restored_ranges(parsed: pe_analyze.ParsedPE) -> list[tuple[int, int]]:
    """Image ranges of every section the stub restores (raw content only)."""
    return [(section.rva, len(section.raw)) for section in parsed.sections
            if section.raw and any(section.raw)]


# ---------------------------------------------------------------------------
# RR-10
# ---------------------------------------------------------------------------
def _outer_tls_directory(data: bytes) -> int:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe + 24
    tls_rva = struct.unpack_from("<I", data, optional + 112 + 9 * 8)[0]
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    table = optional + struct.unpack_from("<H", data, pe + 20)[0]
    for index in range(section_count):
        _name, vsize, va, raw_size, raw_ptr = struct.unpack_from(
            "<8sIIII", data, table + index * 40)
        if va <= tls_rva < va + max(vsize, raw_size):
            return raw_ptr + tls_rva - va
    raise AssertionError("outer TLS directory is in no section")


@pytest.mark.parametrize(("template", "zero_fill"),
                         [(0, 0), (4104, 0), (16, 4096), (0, 4112)])
def test_shrunken_outer_tls_template_fails_closed(
        tmp_path: Path, template: int, zero_fill: int) -> None:
    """Before: the stub wrote 4112 bytes into whatever block Windows sized
    from the edited raw range (0 bytes: loader structures overwritten and an
    access violation; 4104: silent heap corruption, exit 42). Windows does
    not add SizeOfZeroFill to the block, so moving the template into zero fill
    shrinks it just the same."""
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    packed = tmp_path / "sample.exe"
    _pack(sample, packed)
    assert run_exit_code(packed) == SAMPLE_EXIT
    data = bytearray(packed.read_bytes())
    directory = _outer_tls_directory(data)
    start = struct.unpack_from("<Q", data, directory)[0]
    struct.pack_into("<Q", data, directory + 8, start + template)
    struct.pack_into("<I", data, directory + 32, zero_fill)
    shrunk = tmp_path / f"tls_{template}_{zero_fill}.exe"
    shrunk.write_bytes(bytes(data))
    assert run_exit_code(shrunk) == 1


# ---------------------------------------------------------------------------
# RR-25 / RR-46
# ---------------------------------------------------------------------------
STATUS_DLL_NOT_FOUND = 0xC0000135


def _assert_wiped(probe, ranges, code: int = 1) -> None:
    assert probe.kind == "exit" and probe.code == code, (probe.kind, hex(probe.code))
    for rva, size in ranges:
        data = probe.reads[rva]
        assert data is not None, f"RVA {rva:#x} unreadable at exit"
        assert not any(data), f"RVA {rva:#x} still holds restored bytes at exit"


def test_missing_dll_after_restore_wipes_every_section(tmp_path: Path) -> None:
    """static_host imports sample_dll.dll; without it the stub fails in import
    resolution, after every section was restored. Before: all of them were
    still plaintext at exit. The exit code is the Windows loader's for the
    same input (red-team R3-FUZZ-11)."""
    host = _sample_file("static_host.exe")
    packed = tmp_path / "static_host.exe"           # sample_dll.dll not copied
    parsed = _pack(host, packed)
    ranges = _restored_ranges(parsed)
    assert ranges
    _assert_wiped(run_and_read_at_exit(packed, ranges), ranges,
                  code=STATUS_DLL_NOT_FOUND)


def test_inflate_failure_wipes_the_failing_section(tmp_path: Path, monkeypatch) -> None:
    """Authentic ciphertext whose zlib stream has a wrong Adler-32: GCM passes,
    inflate writes the plaintext into the section, then fails. Before: that
    section stayed resident at exit."""
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    real = payload._compress_units

    def bad_adler_on_first(units, level):
        compressed = real(units, level)
        first = bytearray(compressed[0])
        first[-1] ^= 0xFF
        return [bytes(first)] + list(compressed[1:])

    monkeypatch.setattr(payload, "_compress_units", bad_adler_on_first)
    packed = tmp_path / "sample_bad_adler.exe"
    parsed = _pack(sample, packed)
    first = next(section for section in parsed.sections if section.raw)
    ranges = [(first.rva, len(first.raw))]
    _assert_wiped(run_and_read_at_exit(packed, ranges), ranges)


# ---------------------------------------------------------------------------
# RR-29
# ---------------------------------------------------------------------------
def test_dll_outer_import_name_edit_is_refused(tmp_path: Path, monkeypatch) -> None:
    sample_dll = _sample_file("sample_dll.dll")
    host = _sample_file("static_host.exe")
    good = tmp_path / "good"
    bad = tmp_path / "bad"
    good.mkdir()
    bad.mkdir()
    _pack(sample_dll, good / "sample_dll.dll", is_dll=True)
    shutil.copy(host, good / "static_host.exe")
    shutil.copy(host, bad / "static_host.exe")
    assert run_exit_code(good / "static_host.exe") == 0

    data = bytearray((good / "sample_dll.dll").read_bytes())
    name = b"IsProcessorFeaturePresent\0"
    hits = [i for i in range(len(data)) if data[i:i + len(name)] == name]
    assert hits, "packed DLL lost its plaintext outer import name"
    for hit in hits:
        data[hit:hit + len(name)] = b"GetTickCount\0".ljust(len(name), b"\0")
    (bad / "sample_dll.dll").write_bytes(bytes(data))
    # Before: the loader-resolved GetTickCount slot was copied into the
    # protected IAT and the host passed.
    assert run_exit_code(bad / "static_host.exe") == STATUS_DLL_INIT_FAILED


# ---------------------------------------------------------------------------
# RR-30
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(("claimed", "move_last_section"), [
    (0x7FFFF000, False),      # past the mapped image
    (0x7FFFF000, True),       # ... and a section descriptor placed out there
    (None, False),            # one page more: into the grafted stub
])
def test_original_size_of_image_past_the_original_is_refused(
        tmp_path: Path, monkeypatch, claimed: int | None,
        move_last_section: bool) -> None:
    """Seal a pack whose authenticated original_size_of_image is larger than
    the original image. Every "inside the image" bound in the stub grew with
    it. Before: the first and last cases ran (exit 42) and the moved section
    was written past the end of the image (access violation)."""
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    stub = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    parsed = pe_analyze.analyze_pe(str(sample))
    value = claimed if claimed is not None else parsed.size_of_image + 0x1000

    class Enlarged(container.PackInfo):
        def __init__(self, *args, **kwargs):
            if "original_size_of_image" in kwargs:
                kwargs["original_size_of_image"] = value
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(container, "PackInfo", Enlarged)
    sealed = parsed
    if move_last_section:
        sections = list(parsed.sections)
        sections[-1] = dataclasses.replace(sections[-1], rva=0x200000)
        sealed = dataclasses.replace(parsed, sections=sections)
    options = PackOptions(stub_path=str(stub))
    artifacts = payload.build_payload(sealed, options)
    packed = tmp_path / "sample_soi.exe"
    assemble.build_output_pe(parsed, artifacts, str(packed), input_path=str(sample),
                             options=options, stub_path=str(stub))
    assert run_exit_code(packed) == 1


# ---------------------------------------------------------------------------
# RR-47
# ---------------------------------------------------------------------------
def test_exe_named_like_an_imported_dll_still_runs(tmp_path: Path) -> None:
    """``ibd12bfew.exe`` hashes like ``kernel32.dll``. Before: the stub took
    the EXE itself as kernel32 and failed with exit 1."""
    assert container._import_hash("ibd12bfew.exe") == container._import_hash(
        "kernel32.dll")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    packed = tmp_path / "ibd12bfew.exe"
    _pack(sample, packed)
    assert run_exit_code(packed) == SAMPLE_EXIT
