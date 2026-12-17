"""Regressions for the red-team pass 3B packer fuzz findings (R3-FUZZ-2..11).

Inputs are generated from ``tests/build/sample_exe.exe`` (or
``LETHE_NATIVE_SAMPLE_EXE``) by ``tests/r3_fuzz_inputs.py``; tests skip when no
sample is built. The tests that run a packed program are opt-in through
``LETHE_NATIVE_STUB_PATH`` + ``LETHE_NATIVE_SAMPLE_EXE``.
"""
from __future__ import annotations

import os
import struct
import subprocess
import time
from pathlib import Path

import pytest

from packer import pe_analyze
from tests import r3_fuzz_inputs as gen

SAMPLE = gen.sample_path()
needs_sample = pytest.mark.skipif(SAMPLE is None, reason="tests/build/sample_exe.exe is not built")


def _write(tmp_path: Path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def _sample_bytes() -> bytes:
    assert SAMPLE is not None
    return SAMPLE.read_bytes()


def _native_stub() -> Path:
    raw = os.environ.get("LETHE_NATIVE_STUB_PATH")
    if not raw or not Path(raw).is_file():
        pytest.skip("LETHE_NATIVE_STUB_PATH is required for native runs")
    if not os.environ.get("LETHE_NATIVE_SAMPLE_EXE") or SAMPLE is None:
        pytest.skip("LETHE_NATIVE_SAMPLE_EXE is required for native runs")
    return Path(raw).resolve()


def _pack(input_path: str, output_path: str, stub: Path | None = None, **options):
    from packer.orchestrator import PackOptions, pack_file

    return pack_file(input_path, PackOptions(
        output_path=output_path,
        stub_path=str(stub) if stub else options.pop("stub_path", None),
        **options))


def _run(path: str) -> tuple[int, bytes]:
    done = subprocess.run([path], capture_output=True, timeout=30)
    return done.returncode, done.stdout


# --- R3-FUZZ-2: unwind-chain bombs -----------------------------------------


@needs_sample
def test_deep_unwind_chain_is_refused_without_recursion(tmp_path):
    path = _write(tmp_path, "deep.exe", gen.unwind_chain_bomb(_sample_bytes(), 1, 2000))
    with pytest.raises(ValueError, match="more than 32 chained links"):
        pe_analyze.analyze_pe(path)


@needs_sample
def test_wide_unwind_chain_bomb_is_validated_once_and_shared(tmp_path):
    entries = 20000
    path = _write(tmp_path, "wide.exe", gen.unwind_chain_bomb(_sample_bytes(), entries, 30))
    started = time.perf_counter()
    parsed = pe_analyze.analyze_pe(path)
    elapsed = time.perf_counter() - started
    bomb = [item for item in parsed.runtime_functions if item.chain_parent is not None
            and item.unwind_info_rva == parsed.runtime_functions[-1].unwind_info_rva]
    assert len(bomb) == entries
    # One parent object per chain, not one chain per table entry.
    assert all(item.chain_parent is bomb[0].chain_parent for item in bomb)
    depth, node = 0, bomb[0]
    while node.chain_parent is not None:
        depth, node = depth + 1, node.chain_parent
    assert depth == 29
    # The pre-fix walk took tens of seconds and >1 GB for inputs this size.
    assert elapsed < 20


def test_chain_depth_counts_links_reached_through_the_cache():
    """Entries that each extend an already-validated chain by one link must
    not build an unbounded chain."""
    image_size = 0x10000
    base = 0x2000
    depth = 40
    blob = bytearray()
    for index in range(depth):
        terminal = index == depth - 1
        blob += bytes((1 | ((0 if terminal else 0x4) << 3), 0, 0, 0))
        blob += (bytes(12) if terminal else
                 struct.pack("<III", 0x1000, 0x1001, base + 16 * (index + 1)))
    sections = [pe_analyze.ParsedSection(".x", base, len(blob), bytes(blob), 0x40000040)]
    cache: dict = {}
    with pytest.raises(ValueError, match="chained links"):
        for index in reversed(range(depth)):
            pe_analyze._validate_runtime_function(
                0x1000, 0x1001, base + 16 * index, image_size, sections, cache=cache)


# --- R3-FUZZ-4: imports as the Windows loader binds them ----------------------


def _refused(tmp_path, name: str, data: bytes, match: str) -> None:
    path = _write(tmp_path, name, data)
    with pytest.raises(ValueError, match=match):
        pe_analyze.analyze_pe(path)


@needs_sample
def test_sample_imports_match_the_loader_walk(tmp_path):
    data = _sample_bytes()
    parsed = pe_analyze.analyze_pe(_write(tmp_path, "s.exe", data))
    descriptors = gen.import_descriptors(gen.PE(data))
    assert [dll.funcs[0].iat_rva if dll.funcs else None for dll in parsed.imports] == [
        fields[4] for _off, fields in descriptors]


@needs_sample
def test_import_directory_size_disagreement_is_refused(tmp_path):
    _refused(tmp_path, "size.exe", gen.import_dir_size_one(_sample_bytes()),
             "loader and the PE parser read it differently")


@needs_sample
def test_garbage_in_on_disk_iat_terminator_is_refused(tmp_path):
    _refused(tmp_path, "term.exe", gen.iat_terminator_garbage(_sample_bytes(), 1),
             "loader and the PE parser read it differently")


@needs_sample
def test_base_relocation_on_an_iat_slot_is_refused(tmp_path):
    _refused(tmp_path, "reloc.exe", gen.reloc_on_iat_slot(_sample_bytes()),
             "patches the IAT slot of")


@needs_sample
@pytest.mark.parametrize("value", [0x10000000, 0xFFFFFFFF])
def test_first_thunk_outside_the_image_is_refused(tmp_path, value):
    # R3-FUZZ-8: 0xFFFFFFFF used to raise struct.error, 0x10000000 packed.
    _refused(tmp_path, "ft.exe", gen.first_thunk(_sample_bytes(), 2, value),
             "is not inside a mapped section")


def test_import_walk_stops_where_the_loader_does():
    """Name or FirstThunk zero ends the table; a half-zero descriptor is refused."""
    section_rva = 0x1000
    raw = bytearray(0x200)
    raw[0x100:0x10A] = b"A.dll\0\0\0\0\0"
    raw[0x120:0x128] = (1 << 63 | 7).to_bytes(8, "little")      # ordinal 7
    struct.pack_into("<IIIII", raw, 0, 0x1120, 0, 0, 0x1100, 0x1180)
    sections = [pe_analyze.ParsedSection(".idata", section_rva, 0x200, bytes(raw), 0xC0000040)]
    dlls = pe_analyze._parse_import_directory(sections, 0x1000, 0x2000)
    assert [(d.name, [(f.iat_rva, f.ordinal) for f in d.funcs]) for d in dlls] == [
        ("A.dll", [(0x1180, 7)])]
    struct.pack_into("<IIIII", raw, 20, 0x1120, 0, 0, 0, 0x1190)   # Name 0, FirstThunk set
    sections[0].raw = bytes(raw)
    with pytest.raises(ValueError, match="ends the table for the Windows loader"):
        pe_analyze._parse_import_directory(sections, 0x1000, 0x2000)


# --- R3-FUZZ-5 / R3-FUZZ-6: section headers as the loader reads them ----------


@needs_sample
def test_virtual_size_zero_means_size_of_raw_data(tmp_path):
    data = gen.section_field(_sample_bytes(), b".reloc", "vsize", 0)
    parsed = pe_analyze.analyze_pe(_write(tmp_path, "vs0.exe", data))
    reloc = next(sec for sec in parsed.sections if sec.name == ".reloc")
    assert reloc.virtual_size == gen.PE(data).section(b".reloc").rsize


@needs_sample
def test_pointer_to_raw_data_zero_is_zero_fill_not_headers(tmp_path):
    seed, _rva = gen.append_section(_sample_bytes(), b".zf", bytes(0x200),
                                    chars=gen.SCN_R | gen.SCN_W | gen.SCN_IDATA)
    data = gen.section_field(seed, b".zf", "rptr", 0)
    parsed = pe_analyze.analyze_pe(_write(tmp_path, "rptr0.exe", data))
    zero_fill = next(sec for sec in parsed.sections if sec.name == ".zf")
    assert zero_fill.raw == b""
    assert zero_fill.virtual_size == 0x200


@needs_sample
def test_pointer_to_raw_data_zero_under_the_security_cookie_is_refused(tmp_path):
    data = gen.section_field(_sample_bytes(), b".data", "rptr", 0)
    _refused(tmp_path, "cookie.exe", data, "zero-filled section memory")


# --- R3-FUZZ-7: TLS callbacks read to their terminator -----------------------


@needs_sample
def test_tls_callbacks_are_read_to_the_terminator(tmp_path):
    parsed = pe_analyze.analyze_pe(
        _write(tmp_path, "tls10.exe", gen.tls_callback_flood(_sample_bytes(), 10)))
    assert parsed.tls is not None and len(parsed.tls.callback_rvas) == 10


@needs_sample
def test_more_tls_callbacks_than_the_limit_are_refused(tmp_path):
    # LIEF silently stops at 3,000; the packed program ran fewer callbacks.
    _refused(tmp_path, "tls5000.exe", gen.tls_callback_flood(_sample_bytes(), 5000),
             "more than 1024 TLS callbacks")


# --- R3-FUZZ-8: SizeOfImage -------------------------------------------------


@needs_sample
def test_huge_size_of_image_is_refused(tmp_path):
    _refused(tmp_path, "soi.exe", gen.set_size_of_image(_sample_bytes(), 0xFFFF3000),
             "unsupported SizeOfImage")


@needs_sample
def test_size_of_image_past_the_last_section_is_refused(tmp_path):
    # R3-FUZZ-3 case 3: the stub's sections would start after a hole.
    data = _sample_bytes()
    _refused(tmp_path, "gap.exe",
             gen.set_size_of_image(data, gen.PE(data).size_of_image + 0x1000),
             "unmapped hole")


@needs_sample
def test_non_pe_bytes_are_refused_cleanly(tmp_path):
    for name, data in (("empty.exe", b""), ("short.exe", _sample_bytes()[:63])):
        with pytest.raises(pe_analyze.PEArchError, match="not a PE file"):
            pe_analyze.analyze_pe(_write(tmp_path, name, data))


# --- R3-FUZZ-3: one rule for the resource section; contiguous output ----------


@needs_sample
def test_resource_section_is_chosen_by_directory_not_name(tmp_path):
    from packer import payload

    data = _sample_bytes()
    # A non-resource section named .rsrc is encrypted like any other.
    renamed = pe_analyze.analyze_pe(
        _write(tmp_path, "named.exe", gen.rename_section(data, b".rdata", b".rsrc")))
    assert renamed.rsrc_rva == 0
    assert payload._is_protected(
        next(s for s in renamed.sections if s.name == ".rsrc"), renamed.rsrc_rva)
    # The section the RESOURCE directory points into is preserved, whatever its name.
    res = pe_analyze.analyze_pe(_write(tmp_path, "res.exe", gen.add_resource_section(data)))
    owner = next(s for s in res.sections if s.name == ".res")
    assert res.rsrc_rva == owner.rva
    assert not payload._is_protected(owner, res.rsrc_rva)


def test_validate_packed_refuses_a_section_layout_with_a_hole():
    from packer import report

    def section(rva, vsize):
        return report._RawSection(rva, vsize, 0x200, 0x400, 0x40000040)

    report._check_contiguous_layout(
        [section(0x1000, 0x800), section(0x2000, 0x10)], 0x3000,
        section_alignment=0x1000, size_of_headers=0x400)
    with pytest.raises(ValueError, match="not contiguous"):
        report._check_contiguous_layout(
            [section(0x1000, 0x800), section(0x3000, 0x10)], 0x4000,
            section_alignment=0x1000, size_of_headers=0x400)
    with pytest.raises(ValueError, match="does not cover"):
        report._check_contiguous_layout(
            [section(0x1000, 0x1800)], 0x2000,
            section_alignment=0x1000, size_of_headers=0x400)


# --- R3-FUZZ-8 / -9 / -10: the pack boundary --------------------------------


def _files(folder: Path) -> list[str]:
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*"))


@pytest.mark.parametrize("data", [b"", b"MZ" + bytes(61), b"MZ" + bytes(0x3A) + b"\x40\0\0\0"])
def test_truncated_input_is_a_clean_refusal(tmp_path, data):
    source = _write(tmp_path, "short.exe", data)
    result = _pack(source, str(tmp_path / "out" / "short.packed.exe"), stub_path="unused.dll")
    assert not result.ok
    assert result.error.startswith("ValueError: ") and "not a" in result.error
    assert "struct" not in result.error and "unpack" not in result.error
    assert "\n" not in result.error            # no traceback tail for a refusal
    assert _files(tmp_path) == ["short.exe"]   # the new output folder is removed


@needs_sample
def test_refusal_names_the_users_file_not_the_snapshot(tmp_path):
    source = _write(tmp_path, "mine.exe", gen.import_dir_size_one(_sample_bytes()))
    result = _pack(source, str(tmp_path / "mine.packed.exe"), stub_path="unused.dll")
    assert not result.ok
    assert ".source" not in result.error
    assert "read it differently" in result.error
    assert _files(tmp_path) == ["mine.exe"]


@needs_sample
@pytest.mark.parametrize("name", ["\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430_\u65e5\u672c.exe",
                                  "\U0001F600.exe"])
def test_non_ansi_input_names_reach_the_analyzer(tmp_path, name):
    # Before, LIEF got the path and failed with "LIEF could not parse".
    source = _write(tmp_path, name, gen.tls_callback_flood(_sample_bytes(), 5000))
    result = _pack(source, str(tmp_path / "\u00e9\u00e8\u00ea_\U0001F600" / "out.exe"),
                   stub_path="unused.dll")
    assert not result.ok
    assert "more than 1024 TLS callbacks" in result.error
    assert "LIEF could not parse" not in result.error
    assert _files(tmp_path) == [name]


@needs_sample
def test_odd_output_paths_are_refused_without_leftovers(tmp_path):
    source = _write(tmp_path, "in.exe", _sample_bytes())
    stub = tmp_path / "stub.dll"
    stub.write_bytes(b"stub bytes")
    (tmp_path / "existing").mkdir()
    for output, message in (
            (str(tmp_path / "newdir") + "\\", "ends in a path separator"),
            (str(tmp_path / "newdir") + "/", "ends in a path separator"),
            (str(tmp_path / "existing"), "is an existing folder"),
            (str(tmp_path / "in.exe") + ":lethe", "alternate data stream"),
            (str(tmp_path / "other.exe") + ":lethe", "alternate data stream"),
            (str(stub), "resolves to the stub DLL"),
    ):
        result = _pack(source, output, stub_path=str(stub))
        assert not result.ok, output
        assert message in result.error, (output, result.error)
        assert _files(tmp_path) == ["existing", "in.exe", "stub.dll"], output
    assert stub.read_bytes() == b"stub bytes"


# --- native: inputs that now pack must run like their source ------------------


def _native_cases():
    data = SAMPLE.read_bytes() if SAMPLE else b""
    if not data:
        return []
    zero_fill, _ = gen.append_section(data, b".zf", bytes(0x200),
                                      chars=gen.SCN_R | gen.SCN_W | gen.SCN_IDATA)
    return [
        ("vsize_zero", gen.section_field(data, b".reloc", "vsize", 0)),       # R3-FUZZ-6
        ("rptr_zero", gen.section_field(zero_fill, b".zf", "rptr", 0)),       # R3-FUZZ-5
        ("tls_10_callbacks", gen.tls_callback_flood(data, 10)),               # R3-FUZZ-7
        # R3-FUZZ-3: a non-resource section named .rsrc; resources in a
        # section named .res; a .rsrc section the resource directory no
        # longer points at.
        ("rsrc_name_on_rdata", gen.rename_section(data, b".rdata", b".rsrc")),
        ("resources_in_res", gen.add_resource_section(data, b".res")),
        ("rsrc_dir_zeroed", _zero_resource_dir(gen.add_resource_section(data, b".rsrc"))),
    ]


def _zero_resource_dir(data: bytes) -> bytes:
    pe = gen.PE(data)
    pe.set_dir(gen.DIR_RESOURCE, 0, 0)
    return pe.bytes()


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
@pytest.mark.parametrize("name,data", _native_cases(), ids=lambda v: v if isinstance(v, str) else "")
def test_native_pack_runs_like_the_input(tmp_path, name, data):
    stub = _native_stub()
    source = _write(tmp_path, f"{name}.exe", data)
    expected = _run(source)
    output = str(tmp_path / f"{name}.packed.exe")
    result = _pack(source, output, stub)
    assert result.ok, result.error
    assert _run(output) == expected


# --- R3-FUZZ-11: an import the stub cannot bind exits like the loader --------


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
@pytest.mark.parametrize("what,status", [("dll", 0xC0000135), ("function", 0xC0000139)])
def test_native_unbindable_import_exits_with_the_loaders_status(tmp_path, what, status):
    """Before, the packed program exited 1 with no message. Needs a stub built
    from this tree (LETHE_NATIVE_STUB_PATH)."""
    import ctypes

    stub = _native_stub()
    data = _sample_bytes()
    if what == "dll":
        data = gen.replace_once(data, b"VCRUNTIME140_1.dll\0", b"VCRUNTIMEZZZ_1.dll\0")
    else:
        parsed = pe_analyze.analyze_pe(_write(tmp_path, "probe.exe", data))
        name = next(f.name for f in parsed.imports[0].funcs if not f.by_ordinal).encode()
        data = gen.replace_once(data, b"\0" + name + b"\0", b"\0" + name[:-1] + b"Q\0")
    source = _write(tmp_path, f"missing_{what}.exe", data)
    output = str(tmp_path / f"missing_{what}.packed.exe")
    result = _pack(source, output, stub)
    assert result.ok, result.error
    kernel32 = ctypes.windll.kernel32
    previous = kernel32.SetErrorMode(0x8003)    # no hard-error dialog for the source
    try:
        assert _run(source)[0] & 0xFFFFFFFF == status
        assert _run(output)[0] & 0xFFFFFFFF == status
    finally:
        kernel32.SetErrorMode(previous)
