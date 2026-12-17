"""Embedded MSVC switch tables inside a runtime function's range.

A strict linear decode of such a function fails on the table bytes, which used
to reject the whole-binary direct-control proof (and with it every candidate's
direct proof and the production pack). The recursive-descent fallback accepts
the function only when every byte is reachable code, a table whose size a
bounds check proves, or NOP/INT3 padding.
"""
from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

from lifter import direct_control_flow as dcf  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
BEGIN = 0x1000


def _image_base_lea(register: str, at: int) -> bytes:
    """`lea <register>, [rip+disp]` that resolves to RVA 0 (__ImageBase)."""
    encoded, _ = _KS.asm(f"lea {register}, [rip]", addr=at)
    length = len(encoded)
    disp = -(at + length)
    return bytes(encoded[:-4]) + struct.pack("<i", disp)


def _function(*, bound: int = 3, cases: int = 4, guard: str = "ja",
              between: str = "", table_targets=None, pad: bytes = b"\x0f\x1f\x00",
              two_level: bool = False,
              table_rva_override: int | None = None) -> tuple[bytes, int]:
    """Build `switch (ecx)` with an embedded dword (or byte-index) table."""
    # Assemble in pieces so the jump-table addresses are exact.
    prefix = bytearray(_KS.asm(f"cmp ecx, {bound}", addr=BEGIN)[0])
    ja_at = BEGIN + len(prefix)
    prefix += b"\x0f\x87\x00\x00\x00\x00" if guard == "ja" else b"\x0f\x83\x00\x00\x00\x00"
    if between:
        prefix += bytes(_KS.asm(between, addr=BEGIN + len(prefix))[0])
    prefix += _image_base_lea("rdx", BEGIN + len(prefix))
    body_placeholder = len(prefix)
    # Placeholders for table loads; fixed once the table RVA is known.
    if two_level:
        load_bytes = b"\x0f\xb6\x84\x0a" + b"\x00" * 4      # movzx eax, byte [rdx+rcx+BYTES]
        load_bytes += b"\x8b\x8c\x82" + b"\x00" * 4         # mov ecx, [rdx+rax*4+TABLE]
    else:
        load_bytes = b"\x8b\x8c\x8a" + b"\x00" * 4          # mov ecx, [rdx+rcx*4+TABLE]
    prefix += load_bytes
    prefix += b"\x48\x01\xd1"                              # add rcx, rdx
    prefix += b"\xff\xe1"                                  # jmp rcx
    case_starts = []
    for case in range(cases):
        case_starts.append(BEGIN + len(prefix))
        prefix += bytes(_KS.asm(f"mov eax, {case + 10}; ret", addr=BEGIN + len(prefix))[0])
    default_at = BEGIN + len(prefix)
    prefix += bytes(_KS.asm("xor eax, eax; ret", addr=default_at)[0])
    struct.pack_into("<i", prefix, ja_at - BEGIN + 2, default_at - (ja_at + 6))
    prefix += pad
    while len(prefix) % 4:
        prefix += b"\xcc"
    targets = list(table_targets) if table_targets is not None else case_starts
    if two_level:
        byte_rva = BEGIN + len(prefix)
        index_bytes = bytes(slot % len(targets) for slot in range(bound + 1))
        prefix += index_bytes
        while len(prefix) % 4:
            prefix += b"\xcc"
        table_rva = BEGIN + len(prefix)
        struct.pack_into("<I", prefix, body_placeholder + 4, byte_rva)
        struct.pack_into("<I", prefix, body_placeholder + 11, table_rva)
    else:
        table_rva = BEGIN + len(prefix)
        encoded_table_rva = (
            table_rva if table_rva_override is None else table_rva_override
        )
        struct.pack_into("<I", prefix, body_placeholder + 3, encoded_table_rva)
        table_rva = encoded_table_rva
    for target in targets:
        prefix += struct.pack("<I", target)
    return bytes(prefix), table_rva


def test_dense_switch_table_is_recovered() -> None:
    code, table = _function()
    instructions, tables = dcf.decode_with_embedded_jump_tables(code, BEGIN)
    assert tables == ((table, 16),)
    starts = {item.ip for item in instructions}
    for slot in range(4):
        target = struct.unpack_from("<I", code, table - BEGIN + 4 * slot)[0]
        assert target in starts


def test_dense_switch_table_may_read_another_owned_range() -> None:
    code, table = _function()
    prefix = code[:table - BEGIN]
    table_bytes = code[table - BEGIN:]
    ranges = (
        (BEGIN, BEGIN + len(prefix), prefix),
        (table, table + len(table_bytes), table_bytes),
    )

    instructions, tables = dcf.decode_with_embedded_jump_tables(
        prefix, BEGIN, range_blobs=ranges
    )

    assert tables == ((table, 16),)
    starts = {item.ip for item in instructions}
    for slot in range(4):
        target = struct.unpack_from("<I", table_bytes, 4 * slot)[0]
        assert target in starts


def test_selected_chain_decode_uses_jump_tables_across_its_ranges() -> None:
    table_rva = 0x2000
    code, table = _function(table_rva_override=table_rva)
    assert table == table_rva
    table_bytes = code[-16:]
    prefix = code[:-16]
    fragment = table_bytes + b"\xcc" * 4
    fragment_end = table_rva + len(fragment)
    section_end = fragment_end
    raw = bytearray(b"\xcc" * (section_end - BEGIN))
    raw[:len(prefix)] = prefix
    raw[table_rva - BEGIN:table_rva - BEGIN + len(fragment)] = fragment
    records = [
        SimpleNamespace(
            begin_rva=BEGIN,
            end_rva=BEGIN + len(prefix),
            unwind_info_rva=0x3000,
            unwind_flags=0,
        ),
        SimpleNamespace(
            begin_rva=table_rva,
            end_rva=fragment_end,
            unwind_info_rva=0x3001,
            unwind_flags=0,
        ),
    ]
    parsed = SimpleNamespace(
        sections=[SimpleNamespace(
            name=".text", rva=BEGIN, virtual_size=len(raw), raw=bytes(raw),
            characteristics=dcf.IMAGE_SCN_MEM_EXECUTE,
        )],
        runtime_functions=tuple(records),
    )
    spec = SimpleNamespace(
        name="chain",
        rva=BEGIN,
        size=len(prefix),
        ranges=((BEGIN, len(prefix)), (table_rva, len(fragment))),
    )

    proof = dcf.analyze_direct_control_flow(parsed, [spec], production=False)

    assert proof.selected_functions[0].ranges == (
        (BEGIN, len(prefix)), (table_rva, len(fragment)),
    )


def test_byte_index_two_level_table_is_recovered() -> None:
    code, table = _function(bound=7, cases=3, two_level=True)
    _instructions, tables = dcf.decode_with_embedded_jump_tables(code, BEGIN)
    assert (table, 12) in tables
    assert any(size == 8 for _rva, size in tables)


def test_index_copied_by_movsxd_keeps_its_bound() -> None:
    code, table = _function(between="movsxd rcx, ecx")
    _instructions, tables = dcf.decode_with_embedded_jump_tables(code, BEGIN)
    assert tables == ((table, 16),)


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    (
        ({"between": "add ecx, 1"}, "unrecognized indirect jump"),
        ({"between": "mov ecx, ebx"}, "unrecognized indirect jump"),
        ({"table_targets": [0x9000, 0x9000, 0x9000, 0x9000]}, "leaves its range"),
        ({"pad": b"\x0f\x1f\x00\x12\x34"}, "unexplained bytes"),
    ),
)
def test_unproven_tables_fail_closed(kwargs, reason) -> None:
    code, _table = _function(**kwargs)
    with pytest.raises(dcf.DirectControlFlowError, match=reason):
        dcf.decode_with_embedded_jump_tables(code, BEGIN)


def test_unbounded_switch_fails_closed() -> None:
    code, _table = _function()
    # Replace the bounds-check compare with a NOP of the same length: the table
    # size is no longer proven.
    patched = bytearray(code)
    patched[0:3] = b"\x0f\x1f\x00"
    with pytest.raises(dcf.DirectControlFlowError, match="unrecognized indirect jump"):
        dcf.decode_with_embedded_jump_tables(bytes(patched), BEGIN)


def test_runtime_decode_falls_back_only_when_linear_decode_fails() -> None:
    code, table = _function()
    section = dcf._Section(
        name=".text", rva=BEGIN, virtual_size=len(code), raw=code,
        characteristics=dcf.IMAGE_SCN_MEM_EXECUTE,
    )
    decoded = dcf._decode_runtime((section,), BEGIN, BEGIN + len(code))
    assert table not in decoded.starts
    assert BEGIN in decoded.starts
