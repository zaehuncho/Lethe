"""--strict-dll-search: the opt-in answer to red-team RR-14 (pure Python).

--process-hardening pins the default DLL search to System32 plus the
application folder, and Windows searches the application folder first. A
LoadLibrary the program makes later by bare name can therefore still take a
same-named DLL planted next to the EXE. The default keeps that (it is the
publisher's install folder and programs load their own DLLs from it by bare
name); --strict-dll-search drops the application folder from the default
search once the EXE's imports are loaded. docs/PROCESS_HARDENING.md.

The native proofs are in tests/test_dll_planting_native.py.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import lethe  # noqa: E402
from packer import container, orchestrator, payload  # noqa: E402

HEADER = ROOT / "stub" / "src" / "pack_info.h"


def _header_flag(name: str) -> int:
    text = HEADER.read_text(encoding="utf-8")
    match = re.search(rf"#define\s+{name}\s+([0-9A-Fa-fx]+)u", text)
    assert match, name
    return int(match.group(1), 0)


def test_flag_bit_matches_the_header_and_overlaps_nothing() -> None:
    assert container.FLAG_STRICT_DLL_SEARCH == 0x2000
    assert _header_flag("LETHE_FLAG_STRICT_DLL_SEARCH") == 0x2000
    for name, value in vars(container).items():
        if name.startswith("FLAG_") and isinstance(value, int) and \
                name != "FLAG_STRICT_DLL_SEARCH":
            assert value & container.FLAG_STRICT_DLL_SEARCH == 0, name


def test_flag_is_approved_opt_in_for_v1() -> None:
    assert not container.V1_EXCLUDED_FLAGS & container.FLAG_STRICT_DLL_SEARCH
    assert "hardening.strict_dll_search" in container.V1_PROMOTED_ROWS


def _parsed(is_dll: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        is_dll=is_dll, requires_paged_vm=False, sections=[], imports=[], tls=None,
        pdata_count=0, pdata_rva=0, reloc_blob=b"", image_base=0x140000000,
        size_of_image=0x2000, oep_rva=0x1000, load_config=None, rsrc_rva=0,
        rsrc_bytes=b"")


def test_build_payload_sets_the_bit_only_on_request() -> None:
    on = payload.build_payload(_parsed(), SimpleNamespace(
        process_hardening=True, strict_dll_search=True))
    assert on.flags & container.FLAG_STRICT_DLL_SEARCH
    assert on.flags & container.FLAG_PROCESS_HARDENING
    off = payload.build_payload(_parsed(), SimpleNamespace(process_hardening=True))
    assert not off.flags & container.FLAG_STRICT_DLL_SEARCH


def test_build_payload_refuses_strict_without_process_hardening() -> None:
    with pytest.raises(ValueError, match="requires process_hardening"):
        payload.build_payload(_parsed(), SimpleNamespace(strict_dll_search=True))


def test_build_payload_refuses_strict_for_a_dll() -> None:
    with pytest.raises(ValueError, match="EXE-only"):
        payload.build_payload(_parsed(is_dll=True), SimpleNamespace(
            process_hardening=True, strict_dll_search=True))


def test_pack_options_default_off() -> None:
    assert orchestrator.PackOptions().strict_dll_search is False


def test_orchestrator_refuses_before_reading_the_input(tmp_path) -> None:
    source = tmp_path / "app.exe"
    source.write_bytes(b"not analysed")
    result = orchestrator.pack_file(str(source), orchestrator.PackOptions(
        output_path=str(tmp_path / "out.exe"), strict_dll_search=True))
    assert not result.ok
    assert "requires process_hardening" in result.error, result.error


def test_orchestrator_admits_strict_in_v1(tmp_path) -> None:
    source = tmp_path / "app.exe"
    source.write_bytes(b"not analysed")
    result = orchestrator.pack_file(str(source), orchestrator.PackOptions(
        output_path=str(tmp_path / "out.exe"), strict_dll_search=True,
        process_hardening=True, v1_release=True))
    assert not result.ok   # the placeholder input is refused later, at parsing
    assert "experimental features off" not in result.error, result.error


def _fake_pack(seen: dict):
    def fake(_path, options, progress=None):
        seen["options"] = options
        return SimpleNamespace(
            input_path="input.exe", output_path="out.exe", ok=True, error=None,
            original_size=1, packed_size=1, ratio=1.0, elapsed_ms=1.0,
            build_id="a" * 64)
    return fake


@pytest.fixture
def input_exe(tmp_path):
    path = tmp_path / "input.exe"
    path.write_bytes(b"fixture")
    return path


def test_cli_threads_the_option(monkeypatch, input_exe, capsys) -> None:
    seen: dict = {}
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack(seen))
    assert lethe.main([str(input_exe), "out.exe", "--process-hardening",
                       "--strict-dll-search", "--json"]) == lethe.EXIT_OK
    assert seen["options"].strict_dll_search is True
    assert seen["options"].process_hardening is True
    document = json.loads(capsys.readouterr().out)
    assert document["notes"] == []


def test_cli_refuses_strict_without_process_hardening(input_exe, capsys) -> None:
    assert lethe.main([str(input_exe), "--strict-dll-search", "--json"]) == \
        lethe.EXIT_USAGE
    document = json.loads(capsys.readouterr().out)
    assert document["error"]["code"] == "strict_dll_search_without_process_hardening"


def test_cli_admits_strict_in_v1(monkeypatch, input_exe, capsys) -> None:
    seen: dict = {}
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack(seen))
    assert lethe.main([str(input_exe), "out.exe", "--v1-release", "--process-hardening",
                       "--strict-dll-search", "--json"]) == lethe.EXIT_OK
    assert seen["options"].v1_release and seen["options"].strict_dll_search


def test_cli_notes_the_app_folder_trade_off(monkeypatch, input_exe, capsys) -> None:
    """RR-14: the default mode says, at pack time, what it does not cover."""
    seen: dict = {}
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack(seen))
    assert lethe.main([str(input_exe), "out.exe", "--process-hardening",
                       "--json"]) == lethe.EXIT_OK
    assert seen["options"].strict_dll_search is False
    document = json.loads(capsys.readouterr().out)
    assert len(document["notes"]) == 1
    note = document["notes"][0]
    assert "application folder" in note and "--strict-dll-search" in note
    assert "RR-14" in note


def test_cli_without_process_hardening_has_no_note(monkeypatch, input_exe,
                                                   capsys) -> None:
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack({}))
    assert lethe.main([str(input_exe), "out.exe", "--json"]) == lethe.EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["notes"] == []


def test_docs_state_the_own_dll_import_gap() -> None:
    """RR-14 review: neither mode covers the imports of the publisher's own
    app-folder DLLs (the Windows loader resolves them application folder
    first). The doc and the CLI help say so and point at the publisher-side
    fix; neither claims a planted DLL is never loaded."""
    doc = (ROOT / "docs" / "PROCESS_HARDENING.md").read_text(encoding="utf-8")
    assert "### What neither mode covers" in doc
    gap = doc[doc.index("### What neither mode covers"):]
    gap = gap[:gap.index("### Alternatives considered")]
    assert "/DEPENDENTLOADFLAG:0x800" in gap
    assert "`--process-hardening --strict-dll-search` | application folder" in gap
    assert "DllMain" in gap
    downloads = doc[doc.index("such as a setup program run from Downloads"):]
    downloads = downloads[:downloads.index("### Opt-in")]
    assert "What neither mode covers" in downloads
    assert "never loaded" not in doc

    strict = next(a for a in lethe.build_parser()._actions
                  if "--strict-dll-search" in a.option_strings).help
    assert "never loaded" not in strict
    assert "own DLLs" in strict and "/DEPENDENTLOADFLAG:0x800" in strict
