"""Indirect-call / IAT P0 scaffolding tests.

Covers lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md SS8's P0 gate: opcode space
reserved, ImportDescriptor scaffolded, oracle mock helpers scaffolded. No
runtime IAT resolution is exercised here (that's the point of P0) --
every stub is asserted to raise NotImplementedError, and the live oracle
check paths are asserted free of mock references.

Mirrors the pattern in tests/test_lifter_exceptions.py (Tier-2 exception
P0 scaffolding, lifter/EXCEPTION_FRAME_DESIGN.md SS8).
"""
import inspect
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

import daedalus_asm  # noqa: E402
import daedalus_disasm  # noqa: E402
import import_dispatch as idp  # noqa: E402
import oracle  # noqa: E402

try:
    import daedalus_opcodes_shuffled as _shuffled  # noqa: E402
    _HAVE_SHUFFLED = True
except Exception:  # pragma: no cover -- only hit in a bare build tree
    _HAVE_SHUFFLED = False

try:
    from daedalus.shuffle_opcodes import CANONICAL_OPCODES  # noqa: E402
    _HAVE_CANONICAL = True
except Exception:  # pragma: no cover
    _HAVE_CANONICAL = False


EXPECTED_OPCODES = {
    "call_import": 0xB0,
    "jmp_import":  0xB1,
}


# ---------------------------------------------------------------------------
# Opcode space reservation
# ---------------------------------------------------------------------------

def test_import_dispatch_module_opcode_list_matches_expected():
    assert idp.IMPORT_OPCODE_BYTES == EXPECTED_OPCODES
    assert len(idp.IMPORT_OPCODES) == 2


@pytest.mark.parametrize("mnemonic,opcode", sorted(EXPECTED_OPCODES.items()))
def test_opcode_reserved_in_daedalus_asm(mnemonic, opcode):
    assert mnemonic in daedalus_asm.OPCODES
    assert daedalus_asm.OPCODES[mnemonic] == (opcode, 2, "imm")


@pytest.mark.parametrize("mnemonic,opcode", sorted(EXPECTED_OPCODES.items()))
def test_opcode_reserved_in_daedalus_disasm(mnemonic, opcode):
    assert opcode in daedalus_disasm.OPCODE_TABLE
    assert daedalus_disasm.OPCODE_TABLE[opcode] == (mnemonic, 2, "imm")


def test_asm_and_disasm_tables_agree_on_import_opcodes():
    for mnemonic, opcode in EXPECTED_OPCODES.items():
        asm_width, asm_kind = daedalus_asm.OPCODES[mnemonic][1:]
        dis_width, dis_kind = daedalus_disasm.OPCODE_TABLE[opcode][1:]
        assert (asm_width, asm_kind) == (dis_width, dis_kind)


@pytest.mark.skipif(not _HAVE_CANONICAL, reason="shuffle_opcodes canonical table unavailable")
@pytest.mark.parametrize("mnemonic,opcode", sorted(EXPECTED_OPCODES.items()))
def test_opcode_reserved_in_shuffle_canonical(mnemonic, opcode):
    assert mnemonic in CANONICAL_OPCODES
    assert CANONICAL_OPCODES[mnemonic] == (opcode, 2, "imm")


@pytest.mark.skipif(not _HAVE_SHUFFLED, reason="daedalus_opcodes_shuffled not generated")
@pytest.mark.parametrize("mnemonic", sorted(EXPECTED_OPCODES))
def test_opcode_present_in_regenerated_shuffle(mnemonic):
    # Shuffled wire byte is build-seed-dependent; we only assert presence
    # and the preserved (width, kind) shape so the per-build shuffle layer
    # stays complete (shuffle_opcodes.cmd_verify enforces this at generation
    # time; this test pins it at test time against the checked-in file).
    assert mnemonic in _shuffled.SHUFFLED_OPCODES
    _wire, width, kind = _shuffled.SHUFFLED_OPCODES[mnemonic]
    assert (width, kind) == (2, "imm")


def test_import_opcodes_do_not_collide_with_existing_opcodes():
    existing = {op for name, (op, _w, _k) in daedalus_asm.OPCODES.items()
                if name not in EXPECTED_OPCODES}
    assert existing.isdisjoint(EXPECTED_OPCODES.values())


def test_import_opcodes_do_not_collide_with_tier2_exception_range():
    # 0xA0-0xA9 is the Tier-2 exception block; indirect-call uses 0xB0-0xB1.
    assert all(op >= 0xB0 for op in EXPECTED_OPCODES.values())


def test_import_opcodes_above_decoy_canonical_band():
    # DECOY_CANONICAL_BASE=0x80, 17 slots => 0x80..0x90 inclusive is decoy
    # canonical ID space. Real opcodes must sit outside this band.
    for op in EXPECTED_OPCODES.values():
        assert not (0x80 <= op <= 0x90)


# ---------------------------------------------------------------------------
# Dispatch-table stub
# ---------------------------------------------------------------------------

def test_dispatch_table_has_both_opcodes():
    assert set(idp.IMPORT_DISPATCH) == set(EXPECTED_OPCODES)


@pytest.mark.parametrize("mnemonic", sorted(EXPECTED_OPCODES))
def test_dispatch_stub_raises_not_implemented(mnemonic):
    stub = idp.IMPORT_DISPATCH[mnemonic]
    with pytest.raises(NotImplementedError, match=mnemonic):
        stub()


@pytest.mark.parametrize("mnemonic", sorted(EXPECTED_OPCODES))
def test_dispatch_stub_accepts_arbitrary_args(mnemonic):
    # Each stub must accept *args/**kwargs so a later agent can swap in a
    # real handler with any signature without rewiring the dispatch table.
    stub = idp.IMPORT_DISPATCH[mnemonic]
    with pytest.raises(NotImplementedError):
        stub(1, 2, 3, foo="bar")


# ---------------------------------------------------------------------------
# ImportDescriptor
# ---------------------------------------------------------------------------

def test_import_descriptor_importable_with_defaults():
    desc = idp.ImportDescriptor()
    assert desc.iat_rva == 0
    assert desc.name_hash == 0
    assert desc.flags == 0
    assert desc.reserved == 0


def test_import_descriptor_size_matches_spec():
    # SS3.3: iat_rva(u32) + name_hash(u32) + flags(u16) + reserved(u16) = 12 bytes.
    assert idp.IMPORT_DESCRIPTOR_SIZE == 12
    assert len(idp.ImportDescriptor().pack()) == 12


def test_import_descriptor_pack_roundtrip():
    desc = idp.ImportDescriptor(
        iat_rva=0x12345678,
        name_hash=0xDEADBEEF,
        flags=idp.IMPORT_FLAG_IS_FORWARDED | idp.IMPORT_FLAG_IS_ORDINAL,
        reserved=0,
    )
    blob = desc.pack()
    assert isinstance(blob, bytes)
    restored = idp.ImportDescriptor.from_bytes(blob)
    assert restored == desc


def test_import_descriptor_default_is_not_shared_between_instances():
    a = idp.ImportDescriptor()
    b = idp.ImportDescriptor()
    assert a == b
    assert a is not b
    a2 = idp.ImportDescriptor(iat_rva=0x1000)
    assert a2.iat_rva == 0x1000
    assert b.iat_rva == 0  # mutation of one does not leak


def test_import_descriptor_rejects_overflow_u32():
    with pytest.raises(ValueError):
        idp.ImportDescriptor(iat_rva=0x1_0000_0000)
    with pytest.raises(ValueError):
        idp.ImportDescriptor(name_hash=0x1_0000_0000)


def test_import_descriptor_rejects_overflow_u16():
    with pytest.raises(ValueError):
        idp.ImportDescriptor(flags=0x1_0000)
    with pytest.raises(ValueError):
        idp.ImportDescriptor(reserved=0x1_0000)


def test_import_descriptor_rejects_negative():
    with pytest.raises(ValueError):
        idp.ImportDescriptor(iat_rva=-1)


def test_import_flag_constants_are_distinct_bits():
    assert idp.IMPORT_FLAG_IS_FORWARDED == 0x0001
    assert idp.IMPORT_FLAG_IS_ORDINAL == 0x0002
    assert idp.IMPORT_FLAG_IS_FORWARDED != idp.IMPORT_FLAG_IS_ORDINAL
    # Both fit comfortably in the u16 flags field.
    assert (idp.IMPORT_FLAG_IS_FORWARDED | idp.IMPORT_FLAG_IS_ORDINAL) <= 0xFFFF


# ---------------------------------------------------------------------------
# Oracle mock scaffolding
# ---------------------------------------------------------------------------

def test_mock_iat_resolve_exists_and_returns_placeholder_shape():
    result = oracle._mock_iat_resolve()
    assert result == {"target_addr": 0, "symbol_name": ""}
    assert set(result) == {"target_addr", "symbol_name"}


def test_mock_iat_resolve_accepts_documented_signature():
    # Must accept descriptor_idx per the SS5.1 intended real signature.
    result = oracle._mock_iat_resolve(descriptor_idx=5)
    assert result == {"target_addr": 0, "symbol_name": ""}


def test_mock_switch_table_hit_exists_and_returns_placeholder_shape():
    result = oracle._mock_switch_table_hit()
    assert result == {"target_addr": 0}
    assert set(result) == {"target_addr"}


def test_mock_switch_table_hit_accepts_documented_signature():
    # Must accept table_rva / index per the SS1.3 intended real signature.
    result = oracle._mock_switch_table_hit(table_rva=0x3000, index=2)
    assert result == {"target_addr": 0}


def test_oracle_mocks_not_wired_into_live_check_paths():
    # Scaffolding-only: the live oracle entry points must not reference the
    # mock helpers yet (no behavior change for existing opcodes/paths).
    for fn in (oracle.check, oracle.check_function, oracle.check_fault):
        src = inspect.getsource(fn)
        assert "_mock_iat_resolve" not in src
        assert "_mock_switch_table_hit" not in src
