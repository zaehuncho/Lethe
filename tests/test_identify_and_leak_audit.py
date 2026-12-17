"""tools/identify_lethe.py and tools/payload_leak_audit.py.

The pure tests build their inputs in memory. The native tests pack the sample
programs with the stub named by LETHE_NATIVE_STUB_PATH and skip when it is
unset, like the other native tests.
"""
from __future__ import annotations

import hashlib
import json
import os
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
import payload_leak_audit  # noqa: E402
from packer import variance  # noqa: E402

STUB = os.environ.get("LETHE_NATIVE_STUB_PATH")
SAMPLE = os.environ.get("LETHE_NATIVE_SAMPLE_EXE")
native = pytest.mark.skipif(
    os.name != "nt" or not STUB or not SAMPLE
    or not Path(STUB or "").is_file() or not Path(SAMPLE or "").is_file(),
    reason="needs LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE on Windows")

RX = 0x60000020
RW_DATA = 0xC0000040
RW_BSS = 0xC0000080
RO_DATA = 0x40000040
IMAGE_BASE = 0x140000000


# ---------------------------------------------------------------------------
# A tiny PE32+ writer
# ---------------------------------------------------------------------------

def _pe(sections, *, entry_rva=0x1000, timestamp=0x5F000000, linker=(14, 44),
        overlay=b"", dirs=None) -> bytes:
    """sections: (name, rva, vsize, raw bytes, characteristics). dirs: {index: (rva, size)}."""
    e_lfanew = 0x80
    opt_size = 240
    headers = e_lfanew + 4 + 20 + opt_size + 40 * len(sections)
    raw_ptr = (headers + 0x1FF) & ~0x1FF
    out = bytearray(raw_ptr)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    coff = e_lfanew + 4
    struct.pack_into("<HHI", out, coff, 0x8664, len(sections), timestamp)
    struct.pack_into("<H", out, coff + 16, opt_size)
    opt = coff + 20
    struct.pack_into("<HBB", out, opt, 0x20B, linker[0], linker[1])
    struct.pack_into("<I", out, opt + 16, entry_rva)
    struct.pack_into("<Q", out, opt + 24, IMAGE_BASE)
    struct.pack_into("<I", out, opt + 108, 16)            # NumberOfRvaAndSizes
    for index, (rva, size) in (dirs or {}).items():
        struct.pack_into("<II", out, opt + 112 + index * 8, rva, size)
    table = opt + opt_size
    body = bytearray()
    for index, (name, rva, vsize, raw, chars) in enumerate(sections):
        off = table + index * 40
        out[off:off + 8] = name.encode("ascii").ljust(8, b"\0")
        padded = raw + b"\0" * (-len(raw) % 0x200)
        struct.pack_into("<IIII", out, off + 8, vsize, rva, len(padded),
                         raw_ptr + len(body) if padded else 0)
        struct.pack_into("<I", out, off + 36, chars)
        body += padded
    return bytes(out) + bytes(body) + overlay


def _marker_block(*, sentinel: bytes = b"\x11" * 16, abi: int = 2,
                  good_crc: bool = True, codehash: bytes | None = None) -> bytes:
    block = bytearray(os.urandom(identify_lethe.MARKERS_SIZE))
    block[0:16] = sentinel
    struct.pack_into("<I", block, identify_lethe.MARKERS_ABI_OFFSET, abi)
    if codehash is not None:
        block[28:40] = codehash
    tg = bytes(block[identify_lethe.MARKERS_TG_INPUT_OFFSET:
                     identify_lethe.MARKERS_TG_KAT_OFFSET])
    kat = identify_lethe._tg_kat32(tg)
    struct.pack_into("<I", block, identify_lethe.MARKERS_TG_KAT_OFFSET,
                     kat if good_crc else kat ^ 1)
    return bytes(block)


def _layout(*, placeholder=True, drawn=True, entry_drawn=True, ciphertext=True,
            marker: bytes | None = None, code: bytes = b"\xC3" * 0x400) -> bytes:
    """A file with chosen layout properties. `marker` goes in a writable section."""
    data = os.urandom(64) + (marker or bytes(identify_lethe.MARKERS_SIZE)) + os.urandom(64)
    sections = []
    if placeholder:
        sections.append((".text", 0x1000, 0x2000, b"", RW_BSS))
    sections += [
        (".ab12cd3" if entry_drawn else ".code", 0x8000, len(code), code, RX),
        (".zz90yy1" if drawn else ".data", 0x9000, len(data), data, RW_DATA),
        (".q7w8e9r" if drawn else ".pay", 0xA000, 0x1000,
         os.urandom(0x1000) if ciphertext else b"A" * 0x1000, RO_DATA),
    ]
    return _pe(sections, entry_rva=0x8010)


# ---------------------------------------------------------------------------
# identify_lethe: the format constants are the packer's
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("seed", [None, b"\x01" * 32, b"\xfe" * 32])
def test_marker_fields_are_where_the_packer_puts_them(seed) -> None:
    """Read each field the tool uses out of a block the packer generates."""
    markers = variance.Variance.generate(seed)
    block = markers.pack()
    il = identify_lethe
    assert len(block) == il.MARKERS_SIZE == variance.MARKERS_SIZE
    assert struct.unpack_from("<I", block, il.MARKERS_ABI_OFFSET)[0] == variance.MARKERS_ABI
    assert variance.MARKERS_ABI in il.MARKERS_ABIS
    assert block[il.MARKERS_CODEHASH_OFFSET:
                 il.MARKERS_CODEHASH_OFFSET + il.MARKERS_CODEHASH_LEN] == markers.hkdf_codehash
    assert block[il.MARKERS_TG_INPUT_OFFSET:
                 il.MARKERS_TG_INPUT_OFFSET + il.MARKERS_TG_INPUT_LEN] == markers.tg_input
    assert struct.unpack_from("<I", block, il.MARKERS_TG_KAT_OFFSET)[0] == markers.tg_kat
    assert markers.derive_info_enc == bytes(b ^ il.DERIVE_INFO_XOR for b in markers.hkdf_codehash)
    assert il.MARKERS_SENTINEL == variance.MARKERS_SENTINEL
    assert block[:16] != il.MARKERS_SENTINEL
    result = il.identify(_layout(marker=block))
    assert (result["verdict"], result["artifact"]) == ("lethe", "pack")


# ---------------------------------------------------------------------------
# identify_lethe: verdicts
# ---------------------------------------------------------------------------

def test_marker_block_with_pack_layout_is_lethe() -> None:
    result = identify_lethe.identify(_layout(marker=_marker_block()))
    assert (result["verdict"], result["artifact"]) == ("lethe", "pack")
    assert result["structure_score"] == 4 and all(result["structure"].values())
    assert result["marker_block_offset"] is not None


@pytest.mark.parametrize("kwargs", [{"good_crc": False}, {"abi": 3}])
def test_a_block_that_fails_its_self_check_is_not_a_marker(kwargs) -> None:
    result = identify_lethe.identify(_layout(marker=_marker_block(**kwargs)))
    assert result["marker_block_offset"] is None
    assert result["verdict"] == "likely-lethe" and result["stub_build_id"] is None


@pytest.mark.parametrize("flags,score,verdict", [
    (dict(), 4, "likely-lethe"),
    (dict(drawn=False), 3, "likely-lethe"),
    (dict(drawn=False, ciphertext=False), 2, "not-lethe"),
    (dict(placeholder=False, drawn=False, ciphertext=False), 1, "not-lethe"),
    (dict(placeholder=False, drawn=False, entry_drawn=False, ciphertext=False), 0, "not-lethe"),
])
def test_without_a_marker_block_the_layout_score_decides(flags, score, verdict) -> None:
    result = identify_lethe.identify(_layout(**flags))
    assert result["structure_score"] == score
    assert result["verdict"] == verdict
    assert result["marker_block_offset"] is None


@pytest.mark.parametrize("flags,score,verdict,artifact", [
    (dict(drawn=False, ciphertext=False), 2, "lethe", "pack"),
    (dict(placeholder=False, drawn=False, ciphertext=False), 1, "not-lethe", None),
    (dict(placeholder=False, drawn=False, entry_drawn=False, ciphertext=False), 0,
     "not-lethe", None),
])
def test_a_marker_block_needs_some_pack_layout_to_mean_pack(flags, score, verdict, artifact) -> None:
    """A marker block pasted into an ordinary program is not a pack."""
    result = identify_lethe.identify(_layout(marker=_marker_block(), **flags))
    assert result["marker_block_offset"] is not None
    assert result["structure_score"] == score
    assert (result["verdict"], result["artifact"]) == (verdict, artifact)
    if artifact is None:
        assert result["stub_build_id"] is None


def test_the_packers_sentinel_marks_an_unpacked_stub_or_component() -> None:
    block = _marker_block(sentinel=identify_lethe.MARKERS_SENTINEL)
    plain_program = _layout(marker=block, placeholder=False, drawn=False,
                            entry_drawn=False, ciphertext=False)
    result = identify_lethe.identify(plain_program)
    assert (result["verdict"], result["artifact"]) == ("lethe", "stub-image")


def test_stub_build_id_is_the_hash_of_the_code_with_the_per_pack_value_zeroed() -> None:
    def build(codehash: bytes, code_fill: int = 0x90, sentinel: bytes = b"\x22" * 16) -> dict:
        code = bytearray(bytes((code_fill,)) * 0x400)
        code[2:14] = bytes(b ^ 0xA5 for b in codehash)
        marker = _marker_block(codehash=codehash, sentinel=sentinel)
        return identify_lethe.identify(_layout(marker=marker, code=bytes(code)))

    expected = bytearray(b"\x90" * 0x400)
    expected[2:14] = bytes(12)
    one, two = build(os.urandom(12)), build(os.urandom(12))
    assert one["stub_build_id"] == two["stub_build_id"] == hashlib.sha256(expected).hexdigest()
    # Different code, different id.
    assert build(os.urandom(12), code_fill=0x91)["stub_build_id"] != one["stub_build_id"]
    # The stub image itself gives the id its packs have.
    stub = build(os.urandom(12), sentinel=identify_lethe.MARKERS_SENTINEL)
    assert stub["artifact"] == "stub-image" and stub["stub_build_id"] == one["stub_build_id"]


def test_identify_never_raises_on_truncated_or_corrupt_files() -> None:
    whole = _layout(marker=_marker_block())
    for length in list(range(0, 0x400, 3)) + list(range(0x400, len(whole), 257)):
        result = identify_lethe.identify(whole[:length])
        assert result["verdict"] in ("lethe", "likely-lethe", "not-lethe")
    for blob in (b"", b"MZ", b"not a pe file at all" * 10,
                 b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x7FFFFFF0)):
        result = identify_lethe.identify(blob)
        assert result["verdict"] == "not-lethe" and result["pe"] is False
    # Section table full of absurd values.
    corrupt = bytearray(whole)
    table = 0x80 + 4 + 20 + 240
    for off in range(table + 8, table + 8 + 16):
        corrupt[off] = 0xFF
    assert identify_lethe.identify(bytes(corrupt))["verdict"] in ("lethe", "likely-lethe", "not-lethe")


def test_identify_cli(tmp_path: Path, capsys) -> None:
    pack = tmp_path / "pack.exe"
    other = tmp_path / "other.exe"
    pack.write_bytes(_layout(marker=_marker_block()))
    other.write_bytes(_layout(placeholder=False, drawn=False, entry_drawn=False, ciphertext=False))
    assert identify_lethe.main([str(pack)]) == 0
    assert identify_lethe.main([str(pack), str(other)]) == 1
    capsys.readouterr()
    assert identify_lethe.main(["--json", str(pack)]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["verdict"] == "lethe" and record["file"] == str(pack)
    # An unreadable file gives 2, and the files after it are still reported.
    assert identify_lethe.main([str(tmp_path / "missing.exe"), str(pack)]) == 2
    assert "lethe" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# payload_leak_audit
# ---------------------------------------------------------------------------

_SECRET_CODE = bytes(range(256)) * 8
# Three NULs between the two: a string is matched as one whole printable run,
# so an ASCII string directly followed by a UTF-16 one would be read as a
# single longer UTF-16 string starting at its last character.
_SECRET_TEXT = (b"this string belongs to the customer program\0\0\0"
                + "wide customer secret".encode("utf-16-le") + b"\0\0" + os.urandom(900))


def _original(**kwargs) -> bytes:
    return _pe([
        (".text", 0x1000, len(_SECRET_CODE), _SECRET_CODE, RX),
        (".rdata", 0x3000, len(_SECRET_TEXT), _SECRET_TEXT, RO_DATA),
    ], **kwargs)


def _packed(payload: bytes, *, names=(".text", ".rdata"), extra=(), **kwargs) -> bytes:
    sections = [(name, 0x1000 + i * 0x2000, 0x2000, b"", RW_BSS)
                for i, name in enumerate(names)]
    sections.append((".q7w8e9r", 0xA000, len(payload), payload, RO_DATA))
    sections.extend(extra)
    return _pe(sections, entry_rva=0xA000, **kwargs)


def _kinds(report) -> set[tuple[str, str]]:
    return {(item["kind"], item.get("section", "")) for item in report["content"]}


def test_an_encrypted_payload_is_clean() -> None:
    report = payload_leak_audit.audit(
        _original(), _packed(os.urandom(0x4000), timestamp=0, linker=(0, 0),
                             names=(".aaaaaaa", ".bbbbbbb")))
    assert report["content"] == [] and report["metadata"] == []
    assert report["public_by_design"] == []
    assert report["windows_checked"] > 0 and report["strings_checked"] >= 2


def test_section_bytes_in_the_clear_are_a_content_leak() -> None:
    payload = os.urandom(0x800) + _SECRET_CODE[0x300:0x700] + os.urandom(0x800)
    assert ("section-bytes", ".text") in _kinds(
        payload_leak_audit.audit(_original(), _packed(payload)))


@pytest.mark.parametrize("text", [b"this string belongs to the customer program",
                                  "wide customer secret".encode("utf-16-le")])
def test_a_string_in_the_clear_is_a_content_leak(text: bytes) -> None:
    payload = os.urandom(0x800) + text + os.urandom(0x800)
    report = payload_leak_audit.audit(_original(), _packed(payload))
    strings = [item for item in report["content"] if item["kind"] == "strings"]
    assert [(item["section"], item["count"]) for item in strings] == [(".rdata", 1)]
    assert strings[0]["examples"] == [text.replace(b"\0", b"").decode()]


def test_content_also_in_the_stub_is_not_counted() -> None:
    text = b"this string belongs to the customer program"
    payload = os.urandom(0x800) + _SECRET_CODE[0x300:0x700] + text + os.urandom(0x800)
    kinds = _kinds(payload_leak_audit.audit(_original(), _packed(payload)))
    assert {("section-bytes", ".text"), ("strings", ".rdata")} <= kinds
    stub = os.urandom(64) + _SECRET_CODE + text + os.urandom(64)
    assert payload_leak_audit.audit(_original(), _packed(payload), stub)["content"] == []


def test_an_overlay_carried_unchanged_is_a_content_leak() -> None:
    symbols = b"".join(b"_customer_symbol_%05d\0" % i for i in range(400))
    report = payload_leak_audit.audit(_original(overlay=symbols),
                                      _packed(os.urandom(0x2000)) + symbols)
    assert ("overlay", "") in _kinds(report)


def test_copied_header_fields_are_metadata_not_content() -> None:
    report = payload_leak_audit.audit(_original(), _packed(os.urandom(0x4000)))
    assert report["content"] == []
    assert {item["kind"] for item in report["metadata"]} == {
        "timestamp", "section-names", "linker-version"}


def _import_section(base_rva: int, dll: bytes, funcs: list[bytes]) -> bytes:
    """One import descriptor with an ILT, as a section body at base_rva."""
    desc_size = 40
    ilt_off = desc_size
    names_off = ilt_off + 8 * (len(funcs) + 1)
    names = bytearray()
    thunks = []
    for func in funcs:
        thunks.append(base_rva + names_off + len(names))
        names += b"\0\0" + func + b"\0"
        if len(names) % 2:
            names += b"\0"
    dll_off = names_off + len(names)
    blob = bytearray(dll_off + len(dll) + 1)
    struct.pack_into("<IIIII", blob, 0, base_rva + ilt_off, 0, 0,
                     base_rva + dll_off, base_rva + ilt_off)
    for index, rva in enumerate(thunks):
        struct.pack_into("<Q", blob, ilt_off + index * 8, rva)
    blob[names_off:names_off + len(names)] = names
    blob[dll_off:dll_off + len(dll)] = dll
    return bytes(blob)


def test_only_an_exact_import_name_is_exempt_not_a_string_that_contains_one() -> None:
    imports = _import_section(0xC000, b"KERNEL32.dll", [b"VirtualProtect", b"GetModuleHandleExW"])
    exact = b"GetModuleHandleExW"
    containing = b"VirtualProtect(customer_decrypt_routine) failed"
    original = _pe([(".rdata", 0x3000, 0x800,
                     exact + b"\0" + containing + b"\0" + os.urandom(0x400), RO_DATA)])
    payload = os.urandom(0x400) + containing + os.urandom(0x400)
    packed = _packed(payload, names=(".rdata",),
                     extra=[(".idata", 0xC000, len(imports), imports, RO_DATA)],
                     dirs={1: (0xC000, 40)})
    report = payload_leak_audit.audit(original, packed)
    strings = [item for item in report["content"] if item["kind"] == "strings"]
    assert strings == [{"kind": "strings", "section": ".rdata", "count": 1,
                        "examples": [containing.decode()]}]
    names, spans = payload_leak_audit.import_table(packed, payload_leak_audit.parse_pe(packed))
    assert names == {b"KERNEL32.dll", b"VirtualProtect", exact} and spans


def _load_config(fields: dict[int, int], *, flags: int = 0, size: int = 0x140) -> bytes:
    blob = bytearray(size)
    struct.pack_into("<I", blob, 0, size)
    struct.pack_into("<I", blob, 0x90, flags)
    for offset, value in fields.items():
        struct.pack_into("<Q", blob, offset, value)
    return bytes(blob)


@pytest.mark.parametrize("va_off,count_off,label", [
    (0x80, 0x88, "GuardCF function table"),
    (0xA0, 0xA8, "GuardCF address-taken IAT table"),
    (0xB0, 0xB8, "GuardCF long-jump target table"),
    (0x108, 0x110, "GuardEH continuation table"),
])
def test_a_load_config_guard_table_is_public_by_design(va_off, count_off, label) -> None:
    table = os.urandom(5 * 64)                    # 64 entries of 4 + 1 bytes
    table_rva, lcfg_rva = 0x3000, 0x3400
    lcfg = _load_config({va_off: IMAGE_BASE + table_rva, count_off: 64}, flags=1 << 28)
    rdata = table + bytes(0x400 - len(table)) + lcfg
    payload = os.urandom(0x400) + table + os.urandom(0x400)

    guarded = _pe([(".rdata", 0x3000, len(rdata), rdata, RO_DATA)],
                  dirs={10: (lcfg_rva, len(lcfg))})
    report = payload_leak_audit.audit(guarded, _packed(payload, names=(".rdata",)))
    assert report["content"] == []
    assert [item["what"] for item in report["public_by_design"]] == [label]
    regions = payload_leak_audit.public_regions(guarded, payload_leak_audit.parse_pe(guarded))
    assert regions == [(table_rva, 5 * 64, label)]

    # The same bytes with no load config naming them are a leak.
    unguarded = _pe([(".rdata", 0x3000, len(rdata), rdata, RO_DATA)])
    assert ("section-bytes", ".rdata") in _kinds(
        payload_leak_audit.audit(unguarded, _packed(payload, names=(".rdata",))))


def test_a_dll_export_directory_is_public_by_design() -> None:
    exports = b"".join(b"CustomerExport%04d\0" % i for i in range(60))
    rdata = exports + os.urandom(0x300)
    payload = os.urandom(0x400) + exports + os.urandom(0x400)
    with_dir = _pe([(".rdata", 0x3000, len(rdata), rdata, RO_DATA)],
                   dirs={0: (0x3000, len(exports))})
    report = payload_leak_audit.audit(with_dir, _packed(payload, names=(".rdata",)))
    assert report["content"] == []
    assert {item["what"] for item in report["public_by_design"]} == {"export directory"}
    without = _pe([(".rdata", 0x3000, len(rdata), rdata, RO_DATA)])
    assert payload_leak_audit.audit(without, _packed(payload, names=(".rdata",)))["content"]


def test_the_resource_section_is_skipped_and_said_to_be() -> None:
    resources = os.urandom(0x600)
    original = _pe([(".text", 0x1000, len(_SECRET_CODE), _SECRET_CODE, RX),
                    (".rsrc", 0x5000, len(resources), resources, RO_DATA)],
                   dirs={2: (0x5000, len(resources))})
    report = payload_leak_audit.audit(original, _packed(os.urandom(0x400) + resources))
    assert report["content"] == []
    assert any(".rsrc" in note for note in report["skipped"])
    # Without the resource directory the same bytes are a leak.
    plain = _pe([(".text", 0x1000, len(_SECRET_CODE), _SECRET_CODE, RX),
                 (".rsrc", 0x5000, len(resources), resources, RO_DATA)])
    assert ("section-bytes", ".rsrc") in _kinds(
        payload_leak_audit.audit(plain, _packed(os.urandom(0x400) + resources)))


@pytest.mark.parametrize("size", [23, 24, 4096, 36887, 300000])
def test_window_sampling_stays_within_its_cap(size: int) -> None:
    offsets = [off for off, _window in payload_leak_audit._windows(os.urandom(size))]
    assert len(offsets) <= payload_leak_audit.MAX_WINDOWS
    assert (len(offsets) == 0) == (size < payload_leak_audit.WINDOW)
    assert all(off + payload_leak_audit.WINDOW <= size for off in offsets)


def test_audit_raises_only_notpe_on_truncated_files() -> None:
    lcfg = _load_config({0x80: IMAGE_BASE + 0x3000, 0x88: 64}, flags=1 << 28)
    imports = _import_section(0x3400, b"KERNEL32.dll", [b"VirtualProtect"])
    rdata = os.urandom(0x400) + imports + bytes(0x200 - len(imports)) + lcfg
    original = _pe([(".rdata", 0x3000, len(rdata), rdata, RO_DATA)],
                   dirs={1: (0x3400, 40), 10: (0x3600, len(lcfg))})
    packed = _packed(os.urandom(0x1000))
    for length in list(range(0, 0x400, 5)) + list(range(0x400, len(original), 131)):
        for first, second in ((original[:length], packed), (packed, original[:length])):
            try:
                payload_leak_audit.audit(first, second)
            except payload_leak_audit.NotPE:
                pass


def test_leak_audit_cli_exit_codes(tmp_path: Path) -> None:
    original = tmp_path / "original.exe"
    clean = tmp_path / "clean.exe"
    leaky = tmp_path / "leaky.exe"
    original.write_bytes(_original())
    clean.write_bytes(_packed(os.urandom(0x4000)))
    leaky.write_bytes(_packed(os.urandom(0x800) + _SECRET_CODE + os.urandom(0x800)))
    assert payload_leak_audit.main([str(original), str(clean)]) == 0
    assert payload_leak_audit.main([str(original), str(clean), "--strict"]) == 3
    assert payload_leak_audit.main([str(original), str(leaky)]) == 1
    assert payload_leak_audit.main([str(original), str(leaky), "--strict"]) == 1
    assert payload_leak_audit.main([str(original), str(tmp_path / "missing.exe")]) == 2
    not_pe = tmp_path / "text.exe"
    not_pe.write_bytes(b"plain text, not an executable")
    assert payload_leak_audit.main([str(original), str(not_pe)]) == 2


# ---------------------------------------------------------------------------
# Native: real packs
# ---------------------------------------------------------------------------

def _pack(tmp_path: Path, source: str, name: str, *extra: str) -> Path:
    out = tmp_path / name
    subprocess.run([sys.executable, str(ROOT / "lethe.py"), source, str(out),
                    "--stub-path", STUB, *extra],
                   check=True, capture_output=True, timeout=300)
    return out


@native
def test_real_packs_are_identified_and_share_the_stubs_build_id(tmp_path: Path) -> None:
    first = identify_lethe.identify(_pack(tmp_path, SAMPLE, "a.exe").read_bytes())
    second = identify_lethe.identify(
        _pack(tmp_path, SAMPLE, "b.exe", "--anti-debug", "on", "--tamper-monitor").read_bytes())
    stub = identify_lethe.identify(Path(STUB).read_bytes())
    for result in (first, second):
        assert (result["verdict"], result["artifact"]) == ("lethe", "pack")
        assert result["structure_score"] >= identify_lethe.STRUCTURE_THRESHOLD
    assert stub["artifact"] == "stub-image"
    assert first["stub_build_id"] == second["stub_build_id"] == stub["stub_build_id"]
    assert first["stub_build_id"] is not None
    assert identify_lethe.identify(Path(SAMPLE).read_bytes())["verdict"] == "not-lethe"


@native
def test_a_real_pack_without_its_marker_block_is_still_likely_lethe(tmp_path: Path) -> None:
    data = bytearray(_pack(tmp_path, SAMPLE, "a.exe").read_bytes())
    offset = identify_lethe.identify(bytes(data))["marker_block_offset"]
    data[offset:offset + identify_lethe.MARKERS_SIZE] = bytes(identify_lethe.MARKERS_SIZE)
    # The identity record alone, backed by the layout, still names it.
    result = identify_lethe.identify(bytes(data))
    assert result["verdict"] == "lethe" and result["identity_record"] is not None
    assert result["stub_build_id"] is None
    # Without the record as well, only the layout is left.
    start = identify_lethe.RECORD_OFFSET
    data[start:start + identify_lethe.RECORD_SIZE] = bytes(identify_lethe.RECORD_SIZE)
    result = identify_lethe.identify(bytes(data))
    assert result["verdict"] == "likely-lethe" and result["stub_build_id"] is None


@native
def test_a_real_pack_leaks_no_content_of_the_original(tmp_path: Path) -> None:
    packed = _pack(tmp_path, SAMPLE, "a.exe")
    report = payload_leak_audit.audit(Path(SAMPLE).read_bytes(), packed.read_bytes(),
                                      Path(STUB).read_bytes())
    assert report["content"] == [], report["content"]
    assert report["windows_checked"] > 100 and report["strings_checked"] > 10


@native
def test_a_real_dll_pack_is_identified_and_its_exports_are_public_by_design(tmp_path: Path) -> None:
    dll = Path(SAMPLE).with_name("sample_dll.dll")
    if not dll.is_file():
        pytest.skip("sample_dll.dll is not next to the sample EXE")
    packed = _pack(tmp_path, str(dll), "a.dll")
    assert identify_lethe.identify(packed.read_bytes())["verdict"] == "lethe"
    report = payload_leak_audit.audit(dll.read_bytes(), packed.read_bytes(),
                                      Path(STUB).read_bytes())
    assert report["content"] == [], report["content"]
    assert "export directory" in {item["what"] for item in report["public_by_design"]}



# --- red-team R3-S-3: short or plain overlays and distinctive header fields ---

@pytest.mark.parametrize("overlay", [b"LIC=7Q2K-99XZ-R3ST", b"0123456789" * 20])
def test_a_short_or_plain_overlay_carried_unchanged_is_a_content_leak(overlay) -> None:
    report = payload_leak_audit.audit(_original(overlay=overlay),
                                      _packed(os.urandom(0x2000)) + overlay)
    assert ("overlay", "") in _kinds(report)
    assert ("overlay", "") not in _kinds(payload_leak_audit.audit(
        _original(overlay=overlay), _packed(os.urandom(0x2000))))


def _with_header(pe: bytes, **fields) -> bytes:
    out = bytearray(pe)
    opt = 0x80 + 4 + 20
    offsets = {"image_version": (0x2C, "<HH"), "win32_version": (0x34, "<I"),
               "stack": (0x48, "<QQ")}
    for name, value in fields.items():
        off, fmt = offsets[name]
        struct.pack_into(fmt, out, opt + off, *(value if isinstance(value, tuple) else (value,)))
    return bytes(out)


def test_distinctive_copied_header_fields_are_metadata() -> None:
    fields = {"image_version": (3, 7), "win32_version": 0x1234, "stack": (0x800000, 0x2000)}
    report = payload_leak_audit.audit(_with_header(_original(), **fields),
                                      _with_header(_packed(os.urandom(0x4000)), **fields))
    details = [m["detail"] for m in report["metadata"] if m["kind"] == "header-field"]
    assert sorted(d.split()[0] for d in details) == ["image_version", "stack", "win32_version"]
    # The toolchain's defaults say nothing about the program.
    defaults = {"image_version": (0, 0), "stack": (0x100000, 0x1000)}
    report = payload_leak_audit.audit(_with_header(_original(), **defaults),
                                      _with_header(_packed(os.urandom(0x4000)), **defaults))
    assert not [m for m in report["metadata"] if m["kind"] == "header-field"]
