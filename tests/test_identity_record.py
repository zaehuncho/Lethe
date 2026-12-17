"""The Lethe identity record (packer/identity_record.py).

Every pack carries a documented 64-byte record at file offset 0x80 so that
analysts and security vendors can recognise Lethe output without inferring it
from layout (docs/IDENTIFYING_LETHE_OUTPUT.md). tools/identify_lethe.py and
tools/rules/lethe.yar each carry their own reader; these tests keep all three in
step with the packer, and the native tests check real packs.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import identify_lethe  # noqa: E402
from packer import __version__, assemble, container, identity_record as ir  # noqa: E402

STUB = os.environ.get("LETHE_NATIVE_STUB_PATH")
SAMPLE = os.environ.get("LETHE_NATIVE_SAMPLE_EXE")
native = pytest.mark.skipif(
    os.name != "nt" or not STUB or not SAMPLE
    or not Path(STUB or "").is_file() or not Path(SAMPLE or "").is_file(),
    reason="needs LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE on Windows")
YARA_RULE = ROOT / "tools" / "rules" / "lethe.yar"


def _record(**overrides) -> bytes:
    kwargs = dict(container_format=container.FORMAT_VERSION, is_dll=False,
                  packer_version=__version__)
    kwargs.update(overrides)
    return ir.build(**kwargs)


def _with_crc(body: bytearray) -> bytes:
    struct.pack_into("<I", body, 60, zlib.crc32(bytes(body[:60])) & 0xFFFFFFFF)
    return bytes(body)


# --- format ------------------------------------------------------------------

def test_layout_is_the_documented_one() -> None:
    rec = _record(is_dll=True)
    assert len(rec) == ir.RECORD_SIZE == 64
    assert rec[:8] == b"LETHE-ID"
    assert struct.unpack_from("<HHHH", rec, 8) == (1, 64, container.FORMAT_VERSION, ir.KIND_DLL)
    assert rec[16:32].rstrip(b"\0") == __version__.encode("ascii")
    assert rec[32:60] == bytes(28)
    assert struct.unpack_from("<I", rec, 60)[0] == zlib.crc32(rec[:60]) & 0xFFFFFFFF
    assert ir.FILE_OFFSET == 0x80 and ir.E_LFANEW == 0xC0


def test_round_trip() -> None:
    for is_dll in (False, True):
        parsed = ir.parse(_record(is_dll=is_dll, packer_version="9.8.7-rc1"))
        assert parsed == ir.IdentityRecord(container_format=container.FORMAT_VERSION,
                                           kind=ir.KIND_DLL if is_dll else ir.KIND_EXE,
                                           packer_version="9.8.7-rc1")


def test_it_holds_nothing_about_the_program_or_the_options() -> None:
    """RR-23/RR-26: headers must not reveal the protected program or the pack's
    options. Two very different packs get the same record."""
    assert _record() == _record()
    assert ir.parse(_record()).__dataclass_fields__.keys() == {
        "container_format", "kind", "packer_version", "record_version"}


def _corruptions():
    good = bytearray(_record())
    yield "short", bytes(good[:63])
    bad = bytearray(good); bad[0] ^= 1; yield "magic", _with_crc(bad)
    bad = bytearray(good); bad[8] = 2; yield "record version", _with_crc(bad)
    bad = bytearray(good); bad[10] = 0x41; yield "record size", _with_crc(bad)
    bad = bytearray(good); bad[14] = 3; yield "kind", _with_crc(bad)
    bad = bytearray(good); bad[40] = 1; yield "reserved", _with_crc(bad)
    bad = bytearray(good); bad[16:32] = bytes(16); yield "empty version", _with_crc(bad)
    bad = bytearray(good); bad[16:20] = b"1\0.2"; yield "embedded NUL", _with_crc(bad)
    bad = bytearray(good); bad[61] ^= 0xFF; yield "crc", bytes(bad)
    bad = bytearray(good); bad[20] ^= 1; yield "body changed, crc not", bytes(bad)


@pytest.mark.parametrize("what,blob", list(_corruptions()), ids=[c[0] for c in _corruptions()])
def test_the_packer_and_the_tool_both_refuse_a_damaged_record(what, blob) -> None:
    with pytest.raises(ir.IdentityRecordError):
        ir.parse(blob)
    data = bytes(ir.FILE_OFFSET) + blob
    assert identify_lethe.parse_identity_record(data) is None


def test_the_tool_reads_what_the_packer_writes() -> None:
    for is_dll, kind in ((False, "exe"), (True, "dll")):
        data = bytes(ir.FILE_OFFSET) + _record(is_dll=is_dll)
        assert identify_lethe.parse_identity_record(data) == {
            "record_version": 1, "container_format": container.FORMAT_VERSION,
            "kind": kind, "packer_version": __version__}
    assert identify_lethe.RECORD_OFFSET == ir.FILE_OFFSET
    assert identify_lethe.RECORD_SIZE == ir.RECORD_SIZE
    assert identify_lethe.RECORD_MAGIC == ir.MAGIC
    assert ir.RECORD_VERSION in identify_lethe.RECORD_VERSIONS


def test_build_refuses_values_that_do_not_fit() -> None:
    for kwargs in ({"packer_version": ""}, {"packer_version": "x" * 17},
                   {"packer_version": "1\x002"}, {"container_format": 0},
                   {"container_format": 0x10000}):
        with pytest.raises(ir.IdentityRecordError):
            _record(**kwargs)


def test_the_header_writer_puts_the_record_between_the_dos_stub_and_pe() -> None:
    source = Path(assemble.__file__).read_text(encoding="utf-8")
    assert "e_lfanew = identity_record.E_LFANEW" in source
    assert "out += identity_record.build(" in source


# --- the YARA rule -------------------------------------------------------------

def _yara_condition(data: bytes) -> bool:
    """The rule's condition, evaluated by hand (yara-python is optional)."""
    u16 = lambda o: struct.unpack_from("<H", data, o)[0]  # noqa: E731
    u32 = lambda o: struct.unpack_from("<I", data, o)[0]  # noqa: E731
    if len(data) < 0xC4:
        return False
    return (u16(0) == 0x5A4D and u32(0x3C) == 0xC0 and u32(0xC0) == 0x4550
            and data[0x80:0x88] == b"LETHE-ID" and u16(0x88) == 1 and u16(0x8A) == 0x40
            and u16(0x8E) in (1, 2))


def test_the_yara_rule_uses_the_record_layout() -> None:
    text = YARA_RULE.read_text(encoding="utf-8")
    assert '$id = "LETHE-ID"' in text and "$id at 0x80" in text
    for expected in ("uint32(0x3C) == 0xC0", "uint32(0xC0) == 0x00004550",
                     "uint16(0x88) == 1", "uint16(0x8A) == 0x40", "uint16(0x8E) == 2"):
        assert expected in text, expected
    assert re.search(r"rule Lethe_Packed_PE\b", text) and re.search(r"rule Lethe_Packed_DLL\b", text)


def _yara_matches(path: Path) -> set[str] | None:
    try:
        import yara  # type: ignore
    except ImportError:
        return None
    if not hasattr(yara, "compile"):         # some other module named yara
        return None
    return {m.rule for m in yara.compile(filepath=str(YARA_RULE)).match(str(path))}


# --- real packs ----------------------------------------------------------------

def _pack(tmp_path: Path, source: str, name: str, *extra: str) -> Path:
    out = tmp_path / name
    subprocess.run([sys.executable, str(ROOT / "lethe.py"), source, str(out),
                    "--stub-path", STUB, *extra],
                   check=True, capture_output=True, timeout=300)
    return out


@native
def test_a_real_pack_carries_the_record_and_still_runs(tmp_path: Path) -> None:
    packed = _pack(tmp_path, SAMPLE, "a.exe")
    data = packed.read_bytes()
    assert struct.unpack_from("<I", data, 0x3C)[0] == 0xC0
    assert ir.parse(data[0x80:0xC0]) == ir.IdentityRecord(
        container_format=container.FORMAT_VERSION, kind=ir.KIND_EXE, packer_version=__version__)
    result = identify_lethe.identify(data)
    assert (result["verdict"], result["artifact"]) == ("lethe", "pack")
    assert result["identity_record"]["kind"] == "exe"
    assert "identity record" in result["reason"]
    assert _yara_condition(data)
    assert not _yara_condition(Path(SAMPLE).read_bytes())
    matched = _yara_matches(packed)
    if matched is not None:
        assert matched == {"Lethe_Packed_PE"}
    run = subprocess.run([str(packed)], capture_output=True, timeout=60)
    original = subprocess.run([SAMPLE], capture_output=True, timeout=60)
    assert run.returncode == original.returncode


@native
def test_a_record_copied_into_another_program_does_not_make_it_lethe(tmp_path: Path) -> None:
    """The record is a label, not proof: identify_lethe also wants the layout."""
    original = bytearray(Path(SAMPLE).read_bytes())
    lfanew = struct.unpack_from("<I", original, 0x3C)[0]
    if lfanew < 0xC0:
        pytest.skip("the sample's DOS area is too small to hold a copied record")
    original[0x80:0xC0] = _record()
    result = identify_lethe.identify(bytes(original))
    assert result["verdict"] == "not-lethe"
    assert "copied" in result["reason"]
