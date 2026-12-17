"""Operand-stack value encoding (docs/VM_REDESIGN.md, Decision 4 -- encoded
guest values): per-build rotl+XOR residency masks for the Daedalus VM.

The wire format already varies per build (opcode shuffle + operand masks);
this layer is different: it never touches the wire, it encodes what sits in
memory. The interpreter stores each resident operand-stack slot as

    encode(x) = rotl64(x, DVM_VROT) ^ DVM_VMASK64

so a memory scan of a live DaedalusVM sees no plaintext operand. These tests
pin (a) the derivation discipline and its canonical-harness determinism,
(b) the encode/decode round-trip at the boundaries the C helpers implement,
and (c) RefVM's bit-for-bit parity: same results, same trace, encoded
residency while values are live.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))

import daedalus_asm  # noqa: E402
import shuffle_opcodes  # noqa: E402
import value_masks  # noqa: E402
from daedalus_ref import RefVM  # noqa: E402

SHUFFLE_SEED = bytes.fromhex("5ca1ab1e" * 8)


def _run(source: str, vmask=None, args=None):
    blob = daedalus_asm.assemble(".code\n" + source.strip() + "\n")
    ds = struct.unpack_from("<H", blob, 0)[0]
    code, data = blob[2 + ds:], blob[2:2 + ds]
    vm = RefVM(code, data, args=list(args or []), vmask=vmask)
    return vm.run(), vm


# ---------------------------------------------------------------------------
# derivation discipline
# ---------------------------------------------------------------------------

def test_value_mask_derivation_is_deterministic_and_well_formed() -> None:
    for _ in range(8):
        a = value_masks.derive_value_mask(SHUFFLE_SEED)
        b = value_masks.derive_value_mask(SHUFFLE_SEED)
        assert a == b
        assert 0 < a["mask64"] < (1 << 64)
        assert 1 <= a["rot"] <= 63


def test_value_mask_changes_with_the_build_seed() -> None:
    seeds = {value_masks.derive_value_mask(bytes([i]) * 32)["mask64"]
             for i in range(8)}
    assert len(seeds) > 1
    rots = {value_masks.derive_value_mask(bytes([i]) * 32)["rot"]
            for i in range(8)}
    assert all(1 <= r <= 63 for r in rots)


def test_canonical_value_mask_is_deterministic_and_nonzero() -> None:
    a = value_masks.canonical_value_mask()
    b = value_masks.canonical_value_mask()
    assert a == b
    assert a["mask64"] != 0 and 1 <= a["rot"] <= 63
    # The canonical-map harnesses decode deterministic nonzero material --
    # never the identity.
    assert value_masks.value_encode(0x4141, a) != 0x4141


def test_value_mask_is_domain_separated_from_the_operand_masks() -> None:
    """Recovering one layer's material must not expose another's: the
    'value-encoding/v1' domain family derives independently of
    'operand-encoding/v1' from the same master seed."""
    shuffled = shuffle_opcodes.generate_shuffle(SHUFFLE_SEED)
    assert shuffled["value_mask"]["mask64"] not in \
        shuffled["operand_masks"].values()


# ---------------------------------------------------------------------------
# encode / decode construction
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    0, 1, 0xFF, 0x100, 0x4142434445464748, (1 << 63), (1 << 64) - 1,
    0x0000FFFF0000FFFF, 0xDEADBEEFCAFEBABE,
])
def test_value_encoding_round_trips(value: int) -> None:
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    assert value_masks.value_decode(value_masks.value_encode(value, vmask),
                                    vmask) == value


def test_value_encoding_is_not_the_identity_and_not_byte_aligned() -> None:
    """The whole point: a resident slot is not its plaintext, and the
    rotation moves every plaintext bit off its own position."""
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    for value in (0, 1, 0x4141, 0xDEADBEEF):
        assert value_masks.value_encode(value, vmask) != value
    # rot is nonzero, so for any nonzero plaintext the encode is not a pure
    # XOR of the mask either (0 is the one value rotation cannot move).
    for value in (1, 0x4141, 0xDEADBEEF, (1 << 63)):
        assert value_masks.value_encode(value, vmask) != \
            (value ^ vmask["mask64"])


def test_identity_encoding_when_no_mask() -> None:
    """A genuinely shuffle-off build compiles mask 0 / rot 0: identity."""
    for value in (0, 0x4141, (1 << 64) - 1):
        assert value_masks.value_encode(value, None) == value
        assert value_masks.value_decode(value, None) == value


# ---------------------------------------------------------------------------
# RefVM parity: same observable behaviour, encoded residency
# ---------------------------------------------------------------------------

_PROG = """
push_imm64 0x4142434445464748
push_imm8 0x21
add
dup
push_imm8 0x10
xor
swap
pick 1
sub
halt
"""


def test_refvm_results_identical_with_and_without_encoding() -> None:
    plain_rc, plain_vm = _run(_PROG)
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    enc_rc, enc_vm = _run(_PROG, vmask=vmask)
    assert plain_rc == enc_rc
    assert plain_vm.trace == enc_vm.trace
    # HALT leaves a value on the stack here; the encoded run's resident
    # leftovers decode to the identical plaintext.
    assert plain_vm.stack != enc_vm.stack or not plain_vm.stack
    assert [enc_vm._vdec(s) for s in enc_vm.stack] == plain_vm.stack


def test_refvm_resident_slots_hold_encoded_words() -> None:
    """Live stack slots carry rotl64(v) ^ mask64, not plaintext: the C
    dvm_push/dvm_venc contract mirrored in _push/_venc."""
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    vm = RefVM(b"", b"", vmask=vmask)
    values = [0, 1, 0x4142434445464748, (1 << 64) - 1]
    for v in values:
        vm._push(v)
    assert len(vm.stack) == len(values)
    for slot, v in zip(vm.stack, values):
        assert slot == value_masks.value_encode(v, vmask)
    for v in reversed(values):
        assert vm._pop() == v


def test_refvm_in_place_ops_respect_the_encoding() -> None:
    """The opcodes that touch slots in place (not via push/pop) must decode
    on read and re-encode on write: pick duplicates an interior slot, and
    the swap-chain below only works if every in-place read decodes."""
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    rc, vm = _run("""
    push_imm64 0x11
    push_imm64 0x22
    push_imm64 0x33
    pick 2          ; copies the 0x11 slot to TOS
    add             ; 0x11 + 0x33
    swap            ; reorder without changing values
    pop
    pop
    halt
    """, vmask=vmask)
    assert rc == 0x11  # what halt popped: the swapped-up 0x11


def test_refvm_encoding_survives_dup_swap_arithmetic() -> None:
    """A longer pipeline through the funnel points: the answer is the same
    encoded or not, proving no site double-encodes or forgets to decode."""
    vmask = value_masks.derive_value_mask(SHUFFLE_SEED)
    src = """
    push_imm8 0x09
    push_imm8 0x07
    mul
    dup
    push_imm8 0x05
    sub
    swap
    sub
    neg
    not
    push_imm64 0x1122334455667788
    and
    halt
    """
    assert _run(src)[0] == _run(src, vmask=vmask)[0]
