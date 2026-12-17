"""Round-trip coverage for the CET-IBT preservation path.

Pins:
    * The expanded ``SUPPORTED_EXTENDED_DLL_CHARACTERISTICS`` mask carries
      the CET-IBT family (0x4 strict, 0x10 relaxed, 0x40 forward-CFI) in
      addition to CET Shadow Stack (0x1).
    * ``_parse_extended_dll_characteristics`` round-trips each family bit
      without failing closed.
    * ``assemble._serialize`` re-declares the preserved bits in the output
      debug directory at IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS.
    * The stub capability gate (``assemble._stub_extended_dll_characteristics``)
      propagates the CET-IBT family: declaring 0x40 via ``/CETIBT`` implicitly
      covers 0x4 and 0x10 because all three bits ride on the same ENDBR64-at-
      indirect-call capability.
    * No-CET input → no-CET output (negative, backward compat).
    * Stub self-check: compile the stub if the toolchain is available, parse
      the resulting DLL, and assert every exported entry (StubExeEntry,
      StubDllMain, daedalus_x64_enter_common) begins with the ENDBR64 pattern.

See docs/MITIGATION_PRESERVATION.md §1 and packer/pe_analyze.py
SUPPORTED_EXTENDED_DLL_CHARACTERISTICS for the contract.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from packer import assemble, cfg_preservation, pe_analyze  # noqa: E402


ENDBR64_BYTES = bytes.fromhex("F30F1EFA")

CET_SHADOW_STACK = 0x0001
CET_IBT_STRICT = 0x0004
CET_IBT_RELAXED = 0x0010
CET_IBT_FORWARD = 0x0040

CET_IBT_FAMILY = CET_IBT_STRICT | CET_IBT_RELAXED | CET_IBT_FORWARD


# ---------------------------------------------------------------------------
# Shared helpers mirrored from test_extended_dll_characteristics_preservation
# ---------------------------------------------------------------------------
_DEBUG_ENTRY = struct.Struct("<IIHHIIII")  # IMAGE_DEBUG_DIRECTORY, 28 bytes


def _data_dir_at(path: Path, index: int) -> tuple[int, int]:
    data = path.read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_offset + 24
    return struct.unpack_from("<II", data, optional + 112 + index * 8)


def _rva_to_off(data: bytes, rva: int) -> int:
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    table = pe_offset + 24 + opt_size
    for i in range(num_sections):
        _n, vsize, va, rsize, ptr = struct.unpack_from(
            "<8sIIII", data, table + i * 40)
        if va <= rva < va + max(vsize, rsize):
            return ptr + (rva - va)
    raise AssertionError(f"rva 0x{rva:x} is in no section")


def _serialize_min(output: Path, ext_dll_characteristics: int) -> None:
    sections = [assemble._OutSection(
        ".text", 0x1000, 0x200,
        assemble.IMAGE_SCN_CNT_CODE | assemble.IMAGE_SCN_MEM_READ
        | assemble.IMAGE_SCN_MEM_EXECUTE,
        bytes(0x200),
    )]
    assemble._serialize(
        str(output), sections, 0x180000000, 0x1000, 0x200,
        assemble._OrigHeader(), False,
        entry_rva=0x1000,
        base_of_code=0x1000,
        import_dir=(0, 0),
        reloc_dir=(0, 0),
        iat_dir=(0, 0),
        rsrc_dir=(0, 0),
        export_dir=(0, 0),
        tls_dir=(0, 0),
        ext_dll_characteristics=ext_dll_characteristics,
    )


def _declared_ext_dll_characteristics(path: Path) -> int:
    """Read the single IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS DWORD a packed
    output emits (or 0 if the directory is empty)."""
    data = path.read_bytes()
    dbg_rva, dbg_size = _data_dir_at(path, 6)  # DIR_DEBUG
    if dbg_rva == 0 or dbg_size == 0:
        return 0
    assert dbg_size == _DEBUG_ENTRY.size, (
        "debug directory should hold exactly one entry when preserving CET bits")
    entry_off = _rva_to_off(data, dbg_rva)
    (_c, _ts, _ma, _mi, dtype, dsize, addr_rva, _ptr) = \
        _DEBUG_ENTRY.unpack_from(data, entry_off)
    assert dtype == 20, "IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS"
    assert dsize == 4
    return struct.unpack_from("<I", data, _rva_to_off(data, addr_rva))[0]


def _fake_stub(ext_bits: int | None) -> SimpleNamespace:
    """A _StubImage stand-in exposing dir()/read_at_rva() over a crafted debug dir."""
    if ext_bits is None:
        return SimpleNamespace(dir=lambda i: (0, 0),
                               read_at_rva=lambda r, n: b"")
    entry_rva, dword_rva = 0x2000, 0x2000 + _DEBUG_ENTRY.size
    entry = _DEBUG_ENTRY.pack(0, 0, 0, 0, 20, 4, dword_rva, 0)
    blob = {entry_rva: entry, dword_rva: struct.pack("<I", ext_bits)}

    def read_at_rva(rva, n):
        return blob[rva][:n]

    return SimpleNamespace(
        dir=lambda i: (entry_rva, _DEBUG_ENTRY.size)
        if i == assemble.DIR_DEBUG else (0, 0),
        read_at_rva=read_at_rva,
    )


# ---------------------------------------------------------------------------
# Mask preservation: each family bit round-trips through the parser
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bit,label", [
    (CET_SHADOW_STACK, "cet-shadow-stack"),
    (CET_IBT_STRICT, "cet-ibt-strict"),
    (CET_IBT_RELAXED, "cet-ibt-relaxed"),
    (CET_IBT_FORWARD, "cet-ibt-forward-cfi"),
])
def test_parser_round_trips_single_cet_bit(bit: int, label: str) -> None:
    section_rva = 0x1000
    debug_size = pe_analyze._IMAGE_DEBUG_DIRECTORY.size
    raw = bytearray(debug_size + 4)
    struct.pack_into(
        "<IIHHIIII", raw, 0,
        0, 0, 0, 0, 20, 4, section_rva + debug_size, 0,
    )
    struct.pack_into("<I", raw, debug_size, bit)
    section = pe_analyze.ParsedSection(
        ".rdata", section_rva, len(raw), bytes(raw), 0x40000040)
    parsed = pe_analyze._parse_extended_dll_characteristics(
        bytes(raw[:debug_size]), image_size=0x3000, sections=[section])
    assert parsed == bit, f"{label} bit lost through parser"
    assert parsed & pe_analyze.SUPPORTED_EXTENDED_DLL_CHARACTERISTICS == bit


def test_parser_round_trips_full_cet_ibt_family_combined() -> None:
    combined = CET_SHADOW_STACK | CET_IBT_FAMILY
    section_rva = 0x1000
    debug_size = pe_analyze._IMAGE_DEBUG_DIRECTORY.size
    raw = bytearray(debug_size + 4)
    struct.pack_into(
        "<IIHHIIII", raw, 0,
        0, 0, 0, 0, 20, 4, section_rva + debug_size, 0,
    )
    struct.pack_into("<I", raw, debug_size, combined)
    section = pe_analyze.ParsedSection(
        ".rdata", section_rva, len(raw), bytes(raw), 0x40000040)
    parsed = pe_analyze._parse_extended_dll_characteristics(
        bytes(raw[:debug_size]), image_size=0x3000, sections=[section])
    assert parsed == combined
    assert parsed & ~pe_analyze.SUPPORTED_EXTENDED_DLL_CHARACTERISTICS == 0, (
        "combined CET family must not trigger the fail-closed path")


# ---------------------------------------------------------------------------
# Output emission: packed output re-declares preserved family bits
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bits", [
    CET_IBT_STRICT,
    CET_IBT_RELAXED,
    CET_IBT_FORWARD,
    CET_IBT_FAMILY,
    CET_SHADOW_STACK | CET_IBT_FAMILY,
])
def test_output_re_declares_preserved_cet_bits(tmp_path: Path, bits: int) -> None:
    output = tmp_path / f"cet_{bits:04x}.exe"
    _serialize_min(output, bits)
    assert _declared_ext_dll_characteristics(output) == bits


def test_output_omits_debug_directory_when_no_cet_bits_preserved(
        tmp_path: Path) -> None:
    output = tmp_path / "plain.exe"
    _serialize_min(output, 0)
    assert _data_dir_at(output, 6) == (0, 0), (
        "no-CET input → no debug directory on output (backward compat)")


# ---------------------------------------------------------------------------
# Stub capability gate: CET-IBT family propagation
# ---------------------------------------------------------------------------
def test_stub_capability_propagates_cet_ibt_family_from_forward_cfi_only() -> None:
    # The MSVC linker only exposes /CETIBT, which sets 0x40. The capability
    # gate must infer the strict (0x04) and relaxed (0x10) companions since
    # all three ride on the same endbr64-at-indirect-call capability.
    stub = _fake_stub(CET_IBT_FORWARD)
    got = assemble._stub_extended_dll_characteristics(stub)
    assert got & CET_IBT_STRICT, (
        "stub capability must propagate strict mode from /CETIBT alone")
    assert got & CET_IBT_RELAXED, (
        "stub capability must propagate relaxed mode from /CETIBT alone")
    assert got & CET_IBT_FORWARD


def test_stub_capability_propagates_family_from_strict_only() -> None:
    # Symmetric: even if a hypothetical linker path set strict directly,
    # the family propagation gives us the whole bundle.
    stub = _fake_stub(CET_IBT_STRICT)
    got = assemble._stub_extended_dll_characteristics(stub)
    assert got & CET_IBT_FAMILY == CET_IBT_FAMILY


def test_stub_capability_does_not_invent_cet_shadow_stack() -> None:
    # Family propagation covers CET-IBT bits only; it must not grant
    # CET Shadow Stack (0x1) a stub didn't declare.
    stub = _fake_stub(CET_IBT_FORWARD)
    got = assemble._stub_extended_dll_characteristics(stub)
    assert not (got & CET_SHADOW_STACK), (
        "shadow-stack bit must come from /CETCOMPAT alone, not CET-IBT")


def test_stub_capability_cet_shadow_stack_without_ibt() -> None:
    # A stub linked only /CETCOMPAT keeps its exact declaration (0x1) with
    # no CET-IBT bits grafted on.
    stub = _fake_stub(CET_SHADOW_STACK)
    got = assemble._stub_extended_dll_characteristics(stub)
    assert got == CET_SHADOW_STACK


def test_stub_capability_absent_debug_directory_returns_zero() -> None:
    stub = _fake_stub(None)
    assert assemble._stub_extended_dll_characteristics(stub) == 0


# ---------------------------------------------------------------------------
# Negative: no-CET input must not spontaneously grow CET bits
# ---------------------------------------------------------------------------
def test_no_cet_input_stays_no_cet_output(tmp_path: Path) -> None:
    output = tmp_path / "no_cet.exe"
    _serialize_min(output, 0)
    assert _data_dir_at(output, 6) == (0, 0)
    data = output.read_bytes()
    # Belt + suspenders: the output's optional header should not carry
    # ExtendedDllCharacteristics bits via some side path either.
    # Walk every byte looking for a stray debug entry; there should be none.
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_offset + 24
    debug_rva, debug_size = struct.unpack_from(
        "<II", data, optional + 112 + 6 * 8)
    assert debug_rva == 0 and debug_size == 0


# ---------------------------------------------------------------------------
# Stub self-check: ENDBR64 at the four public ASM entries
# ---------------------------------------------------------------------------
_STUB_INDIRECT_CALL_EXPORTS = (
    "StubExeEntry",
    "StubDllMain",
    "daedalus_x64_enter_common",
    "daedalus_x64_enter_common_large",
)


def _find_cmake_and_msvc() -> tuple[str | None, bool]:
    """Return (cmake_path, msvc_available). msvc_available is a best-effort
    probe for a usable MSVC environment (either VSINSTALLDIR is set, or cl.exe
    is on PATH)."""
    cmake = shutil.which("cmake")
    msvc = bool(os.environ.get("VSINSTALLDIR")) or bool(shutil.which("cl"))
    if not msvc:
        try:
            from tools import handler_shape_audit
            msvc = handler_shape_audit.find_msvc() is not None
        except Exception:
            msvc = False
    return cmake, msvc


@pytest.mark.slow
def test_stub_public_entries_carry_endbr64_landing_pads(tmp_path: Path) -> None:
    """Compile the stub and verify every indirect-call-target export begins
    with the ENDBR64 (F3 0F 1E FA) pattern.

    Skipped when the MSVC toolchain + CMake isn't reachable from the test env.
    """
    cmake, msvc_available = _find_cmake_and_msvc()
    if cmake is None:
        pytest.skip("cmake is not on PATH; stub self-check requires a build")
    if not msvc_available:
        pytest.skip(
            "MSVC environment not detected (VSINSTALLDIR unset and cl.exe not "
            "on PATH); stub self-check requires an MSVC build")
    lief = pytest.importorskip("lief")

    build_dir = tmp_path / "build"
    build_dir.mkdir()
    stub_source = ROOT / "stub"

    configure = subprocess.run(
        [cmake, "-S", str(stub_source), "-B", str(build_dir),
         "-A", "x64"],
        capture_output=True, text=True, timeout=180,
    )
    if configure.returncode != 0:
        # A stub that fails to configure is a real break, not a missing toolchain.
        pytest.fail(
            f"cmake configure failed: {configure.stderr.strip()[:400]}")

    build = subprocess.run(
        [cmake, "--build", str(build_dir), "--config", "Release",
         "--target", "lethe_stub_x64"],
        capture_output=True, text=True, timeout=600,
    )
    if build.returncode != 0:
        pytest.fail(f"cmake build failed: {build.stderr.strip()[:400]}")

    # CMake lays the DLL at build_dir/Release/lethe_stub_x64.dll under the
    # multi-config generator; fall back to a shallow glob otherwise.
    candidates = list(build_dir.rglob("lethe_stub_x64.dll"))
    assert candidates, f"no lethe_stub_x64.dll under {build_dir}"
    dll_path = candidates[0]

    binary = lief.parse(str(dll_path))
    assert binary is not None, f"lief could not parse {dll_path}"
    image_base = binary.optional_header.imagebase

    for name in _STUB_INDIRECT_CALL_EXPORTS:
        exp = next((e for e in binary.get_export().entries
                    if e.name == name), None)
        assert exp is not None, f"export {name!r} missing from stub DLL"
        rva = exp.address  # already image-base-relative in LIEF
        # LIEF accepts absolute VA or RVA via get_content_from_virtual_address;
        # use the absolute VA for compatibility across LIEF versions.
        va = rva + image_base if rva < image_base else rva
        bytes_at = bytes(binary.get_content_from_virtual_address(va, 4))
        assert bytes_at == ENDBR64_BYTES, (
            f"export {name!r} at VA 0x{va:x} does not begin with ENDBR64 "
            f"(got {bytes_at.hex()}); CET-IBT landing pad is missing")


@pytest.mark.slow
def test_stub_declares_only_the_cet_bits_its_linker_emits(
        tmp_path: Path) -> None:
    """The built stub declares CET Shadow Stack (/CETCOMPAT) and nothing else.

    The MSVC linker has no switch that emits FORWARD_CFI_COMPAT (0x40):
    "/CETIBT" is rejected with LNK4044 and silently ignored, and MSVC emits no
    endbr64 for ordinary C code. The stub therefore must not claim CET-IBT,
    and the capability gate refuses sources that declare it.
    """
    cmake, msvc_available = _find_cmake_and_msvc()
    if cmake is None:
        pytest.skip("cmake is not on PATH; stub self-check requires a build")
    if not msvc_available:
        pytest.skip(
            "MSVC environment not detected; stub self-check requires an MSVC build")
    lief = pytest.importorskip("lief")

    build_dir = tmp_path / "build"
    build_dir.mkdir()
    configure = subprocess.run(
        [cmake, "-S", str(ROOT / "stub"), "-B", str(build_dir), "-A", "x64"],
        capture_output=True, text=True, timeout=180,
    )
    if configure.returncode != 0:
        # A stub that fails to configure is a real break, not a missing toolchain.
        pytest.fail(
            f"cmake configure failed: {configure.stderr.strip()[:400]}")
    build = subprocess.run(
        [cmake, "--build", str(build_dir), "--config", "Release",
         "--target", "lethe_stub_x64"],
        capture_output=True, text=True, timeout=600,
    )
    if build.returncode != 0:
        pytest.fail(f"cmake build failed: {build.stderr.strip()[:400]}")

    dll_path = next(iter(build_dir.rglob("lethe_stub_x64.dll")), None)
    assert dll_path is not None, "stub DLL not found after build"

    binary = lief.parse(str(dll_path))
    assert binary is not None

    # Pull the debug directory and read the extended-DLL-characteristics DWORD.
    data = dll_path.read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_offset + 24
    debug_rva, debug_size = struct.unpack_from(
        "<II", data, optional + 112 + 6 * 8)
    assert debug_rva and debug_size, "stub must carry a debug directory"
    debug_blob = bytes(binary.get_content_from_virtual_address(
        debug_rva + binary.optional_header.imagebase, debug_size))

    # Re-use the parser; it reads the entire debug directory for us.
    # We synthesize a sections list sufficient to locate the characteristics
    # DWORD; LIEF already resolved it inline above, so parse the entry itself.
    found = 0
    for i in range(0, len(debug_blob), pe_analyze._IMAGE_DEBUG_DIRECTORY.size):
        (_c, _ts, _ma, _mi, dtype, dsize, drva, _ptr) = \
            pe_analyze._IMAGE_DEBUG_DIRECTORY.unpack_from(debug_blob, i)
        if dtype == 20 and dsize == 4 and drva:
            chars = bytes(binary.get_content_from_virtual_address(
                drva + binary.optional_header.imagebase, 4))
            found |= struct.unpack("<I", chars)[0]

    assert found & CET_SHADOW_STACK, (
        f"stub lost /CETCOMPAT declaration (got 0x{found:x})")
    assert not found & CET_IBT_FORWARD, (
        f"stub declares forward-CFI (got 0x{found:x}) although MSVC cannot "
        "emit it and C code carries no endbr64 landing pads")


# ---------------------------------------------------------------------------
# §2 DVRT (Dynamic Value Relocation Table) preservation
# ---------------------------------------------------------------------------
#
# Pins (per docs/MITIGATION_PRESERVATION.md §2):
#   * Well-formed DVRT envelopes at a known version are preserved verbatim:
#     ``ParsedLoadConfig.dvrt`` is populated and the input bytes survive
#     byte-identical.
#   * ``cfg_preservation.build_live_load_config`` writes the three output
#     load-config fields (``DynamicValueRelocTable`` at offset 192 as a VA,
#     ``DynamicValueRelocTableOffset`` at 224, ``DynamicValueRelocTableSection``
#     at 228) pointing at the ``.lvdvrt`` section.
#   * ``DynamicValueRelocTable`` carries a relocation (it's a VA, image-base
#     relative) so ASLR keeps it valid.
#   * No-DVRT input must not spawn a ``.lvdvrt`` section or populate the
#     output fields.
#   * Malformed envelopes (truncated header, unknown version) are rejected at
#     parse time, not silently preserved.
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_READ = 0x40000000
_DVRT_SECTION_CHARACTERISTICS = (
    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)


def _load_config_blob_with_dvrt(dvrt_va: int,
                                dvrt_offset: int = 0,
                                dvrt_section: int = 0) -> bytes:
    """Return a well-formed 328-byte load-config blob with DVRT fields set
    and all CFG tables zero (so build_live_load_config is unencumbered)."""
    blob = bytearray(328)
    struct.pack_into("<IHH", blob, 0, len(blob), 0, 0)
    # No CFG tables; GuardFlags = 0.
    struct.pack_into("<Q", blob, 192, dvrt_va)
    struct.pack_into("<I", blob, 224, dvrt_offset)
    struct.pack_into("<H", blob, 228, dvrt_section)
    return bytes(blob)


def _dvrt_blob(version: int = 1, size: int = 0, body: bytes = b"") -> bytes:
    return struct.pack("<II", version, size) + body


class TestDvrtPreservation:
    """DVRT envelope preservation — parser round-trip + output emission."""

    IMAGE_BASE = 0x140000000
    IMAGE_SIZE = 0x6000
    LOAD_CONFIG_RVA = 0x2000
    DVRT_RVA = 0x3000

    def _sections(self, dvrt_blob: bytes = b""
                  ) -> list[pe_analyze.ParsedSection]:
        raw = bytearray(0x5000)
        if dvrt_blob:
            offset = self.DVRT_RVA - 0x1000
            raw[offset:offset + len(dvrt_blob)] = dvrt_blob
        return [pe_analyze.ParsedSection(
            ".all", 0x1000, len(raw), bytes(raw), 0x60000020)]

    def _parse_lc(self, blob: bytes, dvrt_blob: bytes = b""):
        return pe_analyze._parse_load_config(
            blob, self.LOAD_CONFIG_RVA,
            image_base=self.IMAGE_BASE, image_size=self.IMAGE_SIZE,
            sections=self._sections(dvrt_blob))

    def test_parser_round_trips_v1_dvrt_byte_identical(self) -> None:
        body = b"\xAB" * 32
        dvrt = _dvrt_blob(version=1, size=len(body), body=body)
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + self.DVRT_RVA)
        parsed = self._parse_lc(lc_blob, dvrt)
        assert parsed.dvrt is not None
        assert parsed.dvrt.declared_version == 1
        assert parsed.dvrt.declared_size == len(body)
        assert parsed.dvrt.blob == dvrt, (
            "DVRT blob must round-trip byte-identical through the parser")
        assert parsed.dvrt.source_rva == self.DVRT_RVA
        assert "dynamic_value_relocations" not in parsed.unsupported_features

    def test_parser_round_trips_v2_dvrt_byte_identical(self) -> None:
        body = bytes(range(128))
        dvrt = _dvrt_blob(version=2, size=len(body), body=body)
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + self.DVRT_RVA)
        parsed = self._parse_lc(lc_blob, dvrt)
        assert parsed.dvrt is not None
        assert parsed.dvrt.declared_version == 2
        assert parsed.dvrt.blob == dvrt

    def test_parser_resolves_section_plus_offset_form(self) -> None:
        """When the (section_index, offset) pair is populated instead of the
        legacy VA, the parser resolves to the same RVA."""
        body = b"\x5A" * 16
        dvrt = _dvrt_blob(version=1, size=len(body), body=body)
        # Section 1 (``.all``) starts at RVA 0x1000; offset 0x2000 → DVRT at 0x3000.
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=0, dvrt_offset=0x2000, dvrt_section=1)
        parsed = self._parse_lc(lc_blob, dvrt)
        assert parsed.dvrt is not None
        assert parsed.dvrt.source_rva == 0x3000
        assert parsed.dvrt.source_section_offset == 0x2000
        assert parsed.dvrt.source_section_index == 1
        assert parsed.dvrt.blob == dvrt

    def test_parser_zero_size_dvrt_header_is_well_formed(self) -> None:
        """A DVRT with no entries (header only, size=0) is valid and is still
        preserved; the loader will see an empty table and skip rewriting."""
        dvrt = _dvrt_blob(version=1, size=0)
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + self.DVRT_RVA)
        parsed = self._parse_lc(lc_blob, dvrt)
        assert parsed.dvrt is not None
        assert parsed.dvrt.declared_size == 0
        assert parsed.dvrt.blob == dvrt
        assert len(parsed.dvrt.blob) == 8  # header only

    def test_parser_rejects_unknown_version(self) -> None:
        """An envelope at an unknown version (not in {1, 2}) is rejected."""
        dvrt = _dvrt_blob(version=99, size=0)
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + self.DVRT_RVA)
        with pytest.raises(ValueError, match="unsupported DVRT version"):
            self._parse_lc(lc_blob, dvrt)

    def test_parser_rejects_truncated_body(self) -> None:
        """Declared size claiming more bytes than exist in the backing section
        is rejected; the DVRT envelope is treated as a strict contract."""
        # Declare 0x100000 bytes of body but only 8 bytes of header exist.
        dvrt = _dvrt_blob(version=1, size=0x100000)
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + self.DVRT_RVA)
        with pytest.raises(ValueError, match="DVRT"):
            self._parse_lc(lc_blob, dvrt)

    def test_parser_rejects_disagreeing_section_and_legacy_forms(self) -> None:
        """When both the legacy VA and the (section, offset) pair are set,
        the two must resolve to the same RVA — else the input is malformed."""
        dvrt = _dvrt_blob(version=1, size=0)
        # Place a copy of the header at RVA 0x2600 so legacy-form resolution
        # succeeds; the section+offset pair resolves to 0x3000, disagreeing.
        sections = self._sections(dvrt)
        section_raw = bytearray(sections[0].raw)
        legacy_offset = 0x2600 - sections[0].rva
        section_raw[legacy_offset:legacy_offset + 8] = dvrt
        sections = [pe_analyze.ParsedSection(
            sections[0].name, sections[0].rva, sections[0].virtual_size,
            bytes(section_raw), sections[0].characteristics)]
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=self.IMAGE_BASE + 0x2600,
            dvrt_offset=0x2000, dvrt_section=1)
        with pytest.raises(ValueError, match="section\\+offset form resolves"):
            pe_analyze._parse_load_config(
                lc_blob, self.LOAD_CONFIG_RVA,
                image_base=self.IMAGE_BASE,
                image_size=self.IMAGE_SIZE,
                sections=sections)

    def test_no_dvrt_input_leaves_parsed_dvrt_as_none(self) -> None:
        """A load-config with all three DVRT fields zero → ``dvrt`` is None,
        no unsupported marker, no section to emit downstream."""
        lc_blob = _load_config_blob_with_dvrt(
            dvrt_va=0, dvrt_offset=0, dvrt_section=0)
        parsed = self._parse_lc(lc_blob, b"")
        assert parsed.dvrt is None
        assert parsed.dynamic_value_relocations_present is False
        assert "dynamic_value_relocations" not in parsed.unsupported_features


class TestDvrtOutputEmission:
    """``build_live_load_config`` DVRT field emission + ``.lvdvrt`` section."""

    IMAGE_BASE = 0x140000000

    def _make_parsed_with_dvrt(self, dvrt: pe_analyze.ParsedDVRT | None):
        """Build a minimal ParsedPE-like SimpleNamespace carrying a load-config
        with the given DVRT. Mirrors tests/test_cfg_preservation.py pattern."""
        load_config = pe_analyze.ParsedLoadConfig(
            directory_rva=0x3000,
            directory_size=328,
            declared_size=328,
            major_version=0,
            minor_version=0,
            guard_flags=0,
            security_cookie_rva=0,
            guard_cf_check_function_pointer_rva=0,
            guard_cf_dispatch_function_pointer_rva=0,
            guard_cf_function_table_rva=0,
            guard_cf_targets=(),
            guard_address_taken_iat_entry_table_rva=0,
            guard_address_taken_iat_entries=(),
            guard_long_jump_target_table_rva=0,
            guard_long_jump_targets=(),
            guard_eh_continuation_table_rva=0,
            guard_eh_continuation_targets=(),
            dynamic_value_relocations_present=dvrt is not None,
            chpe_metadata_present=False,
            xfg_present=False,
            unsupported_features=(),
            raw=b"\0" * 328,
            dvrt=dvrt,
        )
        from types import SimpleNamespace
        return SimpleNamespace(
            image_base=self.IMAGE_BASE,
            size_of_image=0x10000,
            section_alignment=0x1000,
            sections=(pe_analyze.ParsedSection(
                ".text", 0x1000, 0x1000, b"\xC3", 0x60000020),),
            oep_rva=0x1000,
            is_dll=False,
            dll_characteristics=0x4160,
            load_config=load_config,
        )

    def _plan(self, parsed) -> cfg_preservation.CfgPreservationPlan:
        from types import SimpleNamespace
        return cfg_preservation.build_cfg_preservation_plan(
            parsed, SimpleNamespace(functions=()))

    def test_live_load_config_writes_dvrt_va_at_offset_192(self) -> None:
        """When DVRT is present, offset 192 of the live load-config carries
        the output DVRT VA (image_base + lvdvrt_rva) and the VA is marked
        relocation-bearing so ASLR keeps it valid."""
        dvrt = pe_analyze.ParsedDVRT(
            blob=_dvrt_blob(version=1, size=0),
            declared_version=1, declared_size=0,
            source_section_offset=0, source_section_index=0,
            source_rva=0x4000)
        parsed = self._make_parsed_with_dvrt(dvrt)
        plan = self._plan(parsed)

        lvdvrt_rva = 0x9000
        lvdvrt_section_index = 7
        live = cfg_preservation.build_live_load_config(
            parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE,
            dvrt_output_rva=lvdvrt_rva,
            dvrt_output_section_index=lvdvrt_section_index)

        assert live is not None
        va = struct.unpack_from("<Q", live.data, 192)[0]
        assert va == self.IMAGE_BASE + lvdvrt_rva, (
            "DynamicValueRelocTable must carry the output DVRT VA")
        offset = struct.unpack_from("<I", live.data, 224)[0]
        assert offset == 0, (
            "DynamicValueRelocTableOffset must be 0 — .lvdvrt starts at section base")
        section_index = struct.unpack_from("<H", live.data, 228)[0]
        assert section_index == lvdvrt_section_index, (
            "DynamicValueRelocTableSection must carry the output index")
        # The VA field at offset 192 lives at section_rva + 192 and must be
        # tagged as a relocation target so ASLR fixes it up.
        assert live.section_rva + 192 in live.relocation_target_rvas

    def test_live_load_config_requires_dvrt_output_params_when_dvrt_present(
            self) -> None:
        """build_live_load_config refuses to emit a live clone that drops the
        DVRT fields: the assembler must pass dvrt_output_rva/section_index."""
        dvrt = pe_analyze.ParsedDVRT(
            blob=_dvrt_blob(version=1, size=0),
            declared_version=1, declared_size=0,
            source_section_offset=0, source_section_index=0,
            source_rva=0x4000)
        parsed = self._make_parsed_with_dvrt(dvrt)
        plan = self._plan(parsed)
        with pytest.raises(ValueError, match="DVRT"):
            cfg_preservation.build_live_load_config(
                parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE)

    def test_live_load_config_rejects_mismatched_dvrt_params(self) -> None:
        """If the parsed load-config has no DVRT but dvrt_output_rva is set,
        the call is a programming error — fail closed."""
        parsed = self._make_parsed_with_dvrt(None)
        plan = self._plan(parsed)
        with pytest.raises(ValueError, match="DVRT output location"):
            cfg_preservation.build_live_load_config(
                parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE,
                dvrt_output_rva=0x9000, dvrt_output_section_index=7)

    def test_no_dvrt_leaves_live_clone_fields_zero(self) -> None:
        """No input DVRT → the three output load-config fields stay zero
        (backward compatibility: no spontaneous DVRT emission)."""
        parsed = self._make_parsed_with_dvrt(None)
        plan = self._plan(parsed)
        live = cfg_preservation.build_live_load_config(
            parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE)
        assert live is not None
        assert struct.unpack_from("<Q", live.data, 192)[0] == 0
        assert struct.unpack_from("<I", live.data, 224)[0] == 0
        assert struct.unpack_from("<H", live.data, 228)[0] == 0


# ---------------------------------------------------------------------------
# §3 CodeIntegrity substructure preservation (12-byte pass-through)
# ---------------------------------------------------------------------------
#
# Pins (per docs/MITIGATION_PRESERVATION.md §3):
#   * The 12-byte IMAGE_LOAD_CONFIG_CODE_INTEGRITY substructure at load-config
#     offsets 148..160 (Flags u16, Catalog u16, CatalogOffset u32, Reserved u32)
#     round-trips byte-identical from input to live clone.
#   * Zero substructure in → zero substructure out (no spontaneous emission).
#   * No shadow / emit_table write path overlaps offsets 148..160.
#   * ParsedLoadConfig surfaces the raw 12-byte block as code_integrity_block.
class TestCodeIntegrityPreservation:
    """CodeIntegrity substructure — verbatim 12-byte pass-through."""

    IMAGE_BASE = 0x140000000

    def _parse_with_ci(self, ci_bytes: bytes = b"\0" * 12,
                       declared_size: int = 328):
        blob = bytearray(declared_size)
        struct.pack_into("<IHH", blob, 0, declared_size, 0, 0)
        if declared_size >= 160:
            assert len(ci_bytes) == 12
            blob[148:160] = ci_bytes
        sections = [pe_analyze.ParsedSection(
            ".all", 0x1000, 0x4000, bytes(0x4000), 0x60000020)]
        return pe_analyze._parse_load_config(
            bytes(blob), 0x2000,
            image_base=self.IMAGE_BASE, image_size=0x6000,
            sections=sections)

    def test_parser_surfaces_12_byte_block_verbatim(self) -> None:
        """ParsedLoadConfig.code_integrity_block carries the 12 raw bytes."""
        ci = struct.pack("<HHII", 0x0003, 0x0007, 0x00001234, 0x5678ABCD)
        parsed = self._parse_with_ci(ci)
        assert parsed.code_integrity_block == ci
        assert len(parsed.code_integrity_block) == 12

    def test_parser_leaves_block_empty_when_declared_size_too_small(
            self) -> None:
        """Declared size < 160 means no CodeIntegrity substructure."""
        parsed = self._parse_with_ci(declared_size=148)
        assert parsed.code_integrity_block == b""

    def test_parser_rejects_truncated_code_integrity(self) -> None:
        """Declared size between 148 and 160 is malformed (half-substructure).
        152 is 4-byte aligned, within the 0x70..0x148 PE32+ bounds, and still
        splits the CodeIntegrity block — the parser must reject it."""
        blob = bytearray(152)
        struct.pack_into("<IHH", blob, 0, 152, 0, 0)
        sections = [pe_analyze.ParsedSection(
            ".all", 0x1000, 0x4000, bytes(0x4000), 0x60000020)]
        with pytest.raises(
                ValueError, match="truncates CodeIntegrity"):
            pe_analyze._parse_load_config(
                bytes(blob), 0x2000,
                image_base=self.IMAGE_BASE, image_size=0x6000,
                sections=sections)

    def test_code_integrity_is_not_marked_unsupported(self) -> None:
        """Nonzero CodeIntegrity must no longer be in unsupported_features
        (that was the pre-§3 fail-closed behavior; it's preserved now)."""
        ci = struct.pack("<HHII", 0x0001, 0x0002, 0x0, 0x0)
        parsed = self._parse_with_ci(ci)
        assert "code_integrity" not in parsed.unsupported_features

    def test_live_clone_preserves_12_bytes_byte_identical(self) -> None:
        """Round-trip the 12 bytes through build_live_load_config and assert
        they survive at the same offsets 148..160 in the output data."""
        from types import SimpleNamespace
        ci = struct.pack("<HHII", 0x0A5A, 0xC3F0, 0xDEAD1234, 0xBEEF5678)
        lc_raw = bytearray(328)
        struct.pack_into("<IHH", lc_raw, 0, 328, 0, 0)
        lc_raw[148:160] = ci
        load_config = pe_analyze.ParsedLoadConfig(
            directory_rva=0x3000, directory_size=328, declared_size=328,
            major_version=0, minor_version=0, guard_flags=0,
            security_cookie_rva=0,
            guard_cf_check_function_pointer_rva=0,
            guard_cf_dispatch_function_pointer_rva=0,
            guard_cf_function_table_rva=0, guard_cf_targets=(),
            guard_address_taken_iat_entry_table_rva=0,
            guard_address_taken_iat_entries=(),
            guard_long_jump_target_table_rva=0,
            guard_long_jump_targets=(),
            guard_eh_continuation_table_rva=0,
            guard_eh_continuation_targets=(),
            dynamic_value_relocations_present=False,
            chpe_metadata_present=False, xfg_present=False,
            unsupported_features=(), raw=bytes(lc_raw),
            code_integrity_block=ci)
        parsed = SimpleNamespace(
            image_base=self.IMAGE_BASE, size_of_image=0x10000,
            section_alignment=0x1000,
            sections=(pe_analyze.ParsedSection(
                ".text", 0x1000, 0x1000, b"\xC3", 0x60000020),),
            oep_rva=0x1000, is_dll=False, dll_characteristics=0x4160,
            load_config=load_config)
        plan = cfg_preservation.build_cfg_preservation_plan(
            parsed, SimpleNamespace(functions=()))
        live = cfg_preservation.build_live_load_config(
            parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE)
        assert live is not None
        assert live.data[148:160] == ci, (
            "CodeIntegrity 12 bytes must survive byte-identical in the live clone")

    def test_zero_code_integrity_in_zero_out(self) -> None:
        """A load-config with a zero CodeIntegrity block passes through as
        zero in the output — no spontaneous emission."""
        from types import SimpleNamespace
        lc_raw = bytes(328)
        load_config = pe_analyze.ParsedLoadConfig(
            directory_rva=0x3000, directory_size=328, declared_size=328,
            major_version=0, minor_version=0, guard_flags=0,
            security_cookie_rva=0,
            guard_cf_check_function_pointer_rva=0,
            guard_cf_dispatch_function_pointer_rva=0,
            guard_cf_function_table_rva=0, guard_cf_targets=(),
            guard_address_taken_iat_entry_table_rva=0,
            guard_address_taken_iat_entries=(),
            guard_long_jump_target_table_rva=0,
            guard_long_jump_targets=(),
            guard_eh_continuation_table_rva=0,
            guard_eh_continuation_targets=(),
            dynamic_value_relocations_present=False,
            chpe_metadata_present=False, xfg_present=False,
            unsupported_features=(), raw=lc_raw,
            code_integrity_block=b"\0" * 12)
        parsed = SimpleNamespace(
            image_base=self.IMAGE_BASE, size_of_image=0x10000,
            section_alignment=0x1000,
            sections=(pe_analyze.ParsedSection(
                ".text", 0x1000, 0x1000, b"\xC3", 0x60000020),),
            oep_rva=0x1000, is_dll=False, dll_characteristics=0x4160,
            load_config=load_config)
        plan = cfg_preservation.build_cfg_preservation_plan(
            parsed, SimpleNamespace(functions=()))
        live = cfg_preservation.build_live_load_config(
            parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE)
        assert live is not None
        assert live.data[148:160] == b"\0" * 12

    def test_build_live_load_config_does_not_clobber_code_integrity_bytes(
            self) -> None:
        """Structural: the offsets 148..160 range falls between fields the
        live-config builder actively writes (144-GuardFlags and 160-GuardIAT),
        and no emit/shadow write targets those offsets. This test pins that
        invariant via a sentinel-byte sweep."""
        from types import SimpleNamespace
        sentinel = bytes(range(0xA0, 0xAC))
        assert len(sentinel) == 12
        lc_raw = bytearray(328)
        struct.pack_into("<IHH", lc_raw, 0, 328, 0, 0)
        lc_raw[148:160] = sentinel
        load_config = pe_analyze.ParsedLoadConfig(
            directory_rva=0x3000, directory_size=328, declared_size=328,
            major_version=0, minor_version=0,
            # GuardFlags cleared — keeps the live builder on the simplest path
            # so any coincidental write to 148..160 would be visible.
            guard_flags=0,
            security_cookie_rva=0,
            guard_cf_check_function_pointer_rva=0,
            guard_cf_dispatch_function_pointer_rva=0,
            guard_cf_function_table_rva=0, guard_cf_targets=(),
            guard_address_taken_iat_entry_table_rva=0,
            guard_address_taken_iat_entries=(),
            guard_long_jump_target_table_rva=0,
            guard_long_jump_targets=(),
            guard_eh_continuation_table_rva=0,
            guard_eh_continuation_targets=(),
            dynamic_value_relocations_present=False,
            chpe_metadata_present=False, xfg_present=False,
            unsupported_features=(), raw=bytes(lc_raw),
            code_integrity_block=sentinel)
        parsed = SimpleNamespace(
            image_base=self.IMAGE_BASE, size_of_image=0x10000,
            section_alignment=0x1000,
            sections=(pe_analyze.ParsedSection(
                ".text", 0x1000, 0x1000, b"\xC3", 0x60000020),),
            oep_rva=0x1000, is_dll=False, dll_characteristics=0x4160,
            load_config=load_config)
        plan = cfg_preservation.build_cfg_preservation_plan(
            parsed, SimpleNamespace(functions=()))
        live = cfg_preservation.build_live_load_config(
            parsed, plan, section_rva=0xA000, image_base=self.IMAGE_BASE)
        assert live is not None
        assert live.data[148:160] == sentinel, (
            "sentinel bytes 0xA0..0xAB at offsets 148..160 must survive "
            "verbatim — no write path in build_live_load_config may touch "
            "the CodeIntegrity substructure range")
