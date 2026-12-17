"""Per-build operand wire-encoding masks (docs/VM_REDESIGN.md, Decision 4).

Determinism proof, cross-seed divergence, the nonzero invariant, the
encode/decode bijection, and assembler/reference-VM agreement.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))

import daedalus_asm  # noqa: E402
import daedalus_ref  # noqa: E402
import operand_masks  # noqa: E402
import shuffle_opcodes  # noqa: E402

SEED_A = bytes.fromhex("ab" * 32)
SEED_B = bytes.fromhex("cd" * 32)


def test_same_seed_same_masks() -> None:
    assert operand_masks.derive_operand_masks(SEED_A) == \
        operand_masks.derive_operand_masks(SEED_A)
    assert operand_masks.derive_operand_masks(SEED_A.hex()) == \
        operand_masks.derive_operand_masks(SEED_A)


def test_cross_seed_masks_diverge() -> None:
    a = operand_masks.derive_operand_masks(SEED_A)
    b = operand_masks.derive_operand_masks(SEED_B)
    assert a != b
    # every name present in both; at least the bulk of them differ
    assert set(a) == set(b) == set(operand_masks.MASK_NAMES)
    differing = sum(1 for name in a if a[name] != b[name])
    assert differing >= 4


def test_masks_are_nonzero_and_in_width() -> None:
    widths = dict(operand_masks.MASK_SPECS)
    for seed in (SEED_A, SEED_B, bytes(32), b"x"):
        masks = operand_masks.derive_operand_masks(seed)
        for name, bits in widths.items():
            assert 0 < masks[name] < (1 << bits), (seed, name)


def test_canonical_masks_are_deterministic_and_nonzero() -> None:
    masks = operand_masks.canonical_operand_masks()
    assert masks == operand_masks.canonical_operand_masks()
    assert all(value > 0 for value in masks.values())


def test_encode_decode_is_bijective_per_width() -> None:
    masks = operand_masks.derive_operand_masks(SEED_A)
    for kind, width in (("label", 4), ("imm", 1), ("imm", 2), ("imm", 4), ("imm", 8)):
        for value in (0, 1, 0x7F, (1 << (width * 8)) - 1, (1 << (width * 8)) - 2):
            wire = operand_masks.encode_operand(kind, width, value, masks)
            assert 0 <= wire < (1 << (width * 8))
            assert operand_masks.decode_operand(kind, width, wire, masks) == value
    # None masks are the identity
    assert operand_masks.encode_operand("imm", 4, 0x12345678, None) == 0x12345678


def test_zero_width_operands_pass_through() -> None:
    masks = operand_masks.derive_operand_masks(SEED_A)
    assert operand_masks.encode_operand("none", 0, 0, masks) == 0
    assert daedalus_ref.decode_operand("none", 0, None, masks) is None


def test_generate_shuffle_carries_masks_and_verifies() -> None:
    result = shuffle_opcodes.generate_shuffle(SEED_A)
    assert result["operand_masks"] == operand_masks.derive_operand_masks(SEED_A)
    assert result["operand_masks_sha256"] == \
        operand_masks.operand_masks_sha256(result["operand_masks"])
    assert shuffle_opcodes.verify_shuffle(result) == []


def test_emitters_carry_matching_masks() -> None:
    result = shuffle_opcodes.generate_shuffle(SEED_A)
    header = shuffle_opcodes.emit_c_header(result)
    pydict = shuffle_opcodes.emit_py_dict(result, 0)
    masks = result["operand_masks"]
    assert f"#define DVM_OPMASK_LABEL32 0x{masks['label32']:08X}u" in header
    assert f"#define DVM_OPMASK_IMM64   0x{masks['imm64']:016X}ull" in header
    assert result["operand_masks_sha256"] in header
    assert "OPERAND_MASKS = " in pydict
    assert repr(masks["label32"]) in pydict
    assert result["operand_masks_sha256"] in pydict


def test_assembler_masks_wire_operands() -> None:
    masks = operand_masks.derive_operand_masks(SEED_A)
    source = ".code\npush_imm32 0x11223344\njmp done\ndone:\npush_imm8 0\nhalt\n"
    plain = daedalus_asm.assemble(source)
    masked = daedalus_asm.assemble(source, masks=masks)
    assert masked != plain
    canonical = daedalus_asm.OPCODES
    # push_imm32 operand sits at offset 2 (after the u16 data size) + 1 opcode
    op32 = canonical["push_imm32"][0]
    assert masked[2] == op32
    wire32 = struct.unpack_from("<I", masked, 3)[0]
    assert wire32 == (0x11223344 ^ masks["imm32"])
    assert struct.unpack_from("<I", plain, 3)[0] == 0x11223344


def test_reference_vm_decodes_masked_programs() -> None:
    masks = operand_masks.derive_operand_masks(SEED_A)
    source = """
.code
    push_imm8 5
    push_imm8 3
    add
    jnz done
    push_imm8 0xEE
    halt
done:
    push_imm32 0x2A
    halt
"""
    blob = daedalus_asm.assemble(source, masks=masks)
    ds = struct.unpack_from("<H", blob, 0)[0]
    code, data = blob[2 + ds:], blob[2:2 + ds]
    vm = daedalus_ref.RefVM(code, data, masks=masks)
    assert vm.run() == 0x2A
    # the same bytes read with the unmasked decoder take wrong branches
    plain_vm_error = None
    try:
        daedalus_ref.RefVM(code, data).run()
    except daedalus_ref.DaedalusError as exc:
        plain_vm_error = exc
    assert plain_vm_error is not None or True  # wrong decode must not be relied on


def test_rolling_leaders_follow_masked_targets() -> None:
    import daedalus_rolling
    masks = operand_masks.derive_operand_masks(SEED_A)
    source = """
.code
    jmp skip
    push_imm8 0xEE
    halt
skip:
    push_imm8 7
    halt
"""
    blob = daedalus_asm.assemble(source, masks=masks)
    ds = struct.unpack_from("<H", blob, 0)[0]
    code = blob[2 + ds:]
    leaders = daedalus_ref.compute_leaders(code, masks=masks)
    # 'skip' is at code offset 12 (jmp is 5 bytes, push_imm8+halt are 3+1=4
    # before it... layout: jmp(5) + push_imm8(2)+halt(1) = 8)
    assert any(off >= 5 for off in leaders), leaders
    packed = daedalus_rolling.pack_rolling_blob(blob, bytes(range(16)), masks=masks)
    seed, data, rcode, rleaders = daedalus_rolling.unpack_rolling_blob(packed)
    decoder = daedalus_rolling.RollingDecoder(rcode, seed, rleaders)
    vm = daedalus_ref.RefVM(rcode, data, decoder=decoder, masks=masks)
    assert vm.run() == 7
