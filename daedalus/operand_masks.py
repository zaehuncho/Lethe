#!/usr/bin/env python3
"""Per-build operand wire-encoding masks for the Daedalus VM
(docs/VM_REDESIGN.md, Decision 4 -- operand encoding).

The opcode shuffle already gives every build a different opcode numbering;
the operand masks give every build a different OPERAND encoding: each inline
operand is XORed with a per-build, per-width nonzero mask before it is
written into the wire format, and the interpreter XORs the same mask off as
it consumes the operand. A decoder with build N's masks hard-coded reads
wrong targets/immediates on build N+1; the masks are constants in the stub's
code, so one that recovers them from the file reads every build (red-team
pass 3, R3-S-1). They vary the wire format per build; they are not a secret.
The masks live in the plaintext instruction layer -- orthogonal to the
block-envelope AEAD.

Mask material derives from the build master seed through the
metamorph_seed.py HKDF discipline, in the 'operand-encoding/v1' domain
family, so the recorded BUILD_SEED reproduces the whole encoding and a
recovered mask reveals nothing about the other per-build layers.

Mask inventory (every operand-carrying opcode is covered by exactly one):

    label32  u32 code-offset operands -- jmp/jz/jnz/call (kind 'label')
    imm8     u8 immediates -- push_imm8, push_arg, pick
    imm16    u16 immediates -- push_imm16, local_addr, data_addr,
             call_import/jmp_import window, and the tier-2
             fault/cleanup u16 operands
    imm32    u32 immediates -- push_imm32, fault_raise
    imm64    u64 immediates -- push_imm64

Every mask is nonzero: a zero mask is the identity encoding and would
silently defeat the purpose (rejected and re-derived at generation).

Canonical-map harnesses (the test spines generate_fragments.py --canonical
serves) apply deterministic nonzero masks derived from the canonical
layout master -- exactly like fragment layout. A build with the shuffle
genuinely off (no generated header) compiles DVM_OPMASK_* absent, which
the interpreter treats as all-zero identity.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

try:
    from daedalus import metamorph_seed
except ImportError:  # direct script invocation puts daedalus/ on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import metamorph_seed  # type: ignore[no-redef]

__all__ = [
    "DOMAIN_OPERAND_ENCODING",
    "MASK_SPECS",
    "MASK_NAMES",
    "canonical_operand_masks",
    "decode_operand",
    "derive_operand_masks",
    "encode_operand",
    "operand_masks_sha256",
]

# One sub-domain per mask; the "/v1" suffix lets the derivation rotate
# independently of the other per-build layers.
DOMAIN_OPERAND_ENCODING = "operand-encoding/v1"

# (name, width in bits) -- emission order is stable for generated artifacts.
MASK_SPECS = (
    ("label32", 32),
    ("imm8", 8),
    ("imm16", 16),
    ("imm32", 32),
    ("imm64", 64),
)
MASK_NAMES = tuple(name for name, _bits in MASK_SPECS)

_IMM_BY_WIDTH = {1: "imm8", 2: "imm16", 4: "imm32", 8: "imm64"}


def _nonzero_submask(seed: metamorph_seed.MetamorphSeed, name: str,
                     bits: int) -> int:
    """A nonzero `bits`-wide mask derived from `seed`.

    A zero draw is rejected and re-derived under a counter-suffixed info
    string (astronomically unlikely; required so a mask can never silently
    be the identity encoding).
    """
    limit = (1 << bits) - 1
    attempt = 0
    while True:
        domain = (f"{DOMAIN_OPERAND_ENCODING}/{name}" if attempt == 0
                  else f"{DOMAIN_OPERAND_ENCODING}/{name}|nz{attempt}")
        value = int.from_bytes(seed.subseed(domain, 8), "big") & limit
        if value:
            return value
        attempt += 1


def derive_operand_masks(master: object) -> dict[str, int]:
    """The five nonzero operand masks for one build master seed.

    ``master`` is anything ``MetamorphSeed`` accepts: the raw shuffle seed
    bytes, the BUILD_SEED hex string recorded in the generated map, or the
    canonical harness layout master.
    """
    seed = metamorph_seed.MetamorphSeed(master)
    return {name: _nonzero_submask(seed, name, bits)
            for name, bits in MASK_SPECS}


def canonical_operand_masks(master: object = None) -> dict[str, int]:
    """The operand masks a canonical-map (non-shuffled) harness expects.

    ``master`` mirrors the layout master the canonical spine was generated
    with (generate_fragments.py's ``_CANONICAL_LAYOUT_MASTER`` by default,
    or its ``--layout-seed`` bytes when overridden); the default constant
    is imported lazily so this module stays leaf-level.
    """
    if master is None:
        try:
            from daedalus import generate_fragments
        except ImportError:
            import generate_fragments  # type: ignore[no-redef]
        master = generate_fragments._CANONICAL_LAYOUT_MASTER
    return derive_operand_masks(master)


def _mask_name(kind: str, width: int) -> str:
    if kind == "label":
        return "label32"
    if kind == "imm":
        name = _IMM_BY_WIDTH.get(width)
        if name is not None:
            return name
    raise ValueError(f"no operand mask for kind={kind!r} width={width!r}")


def _check_masks(masks) -> None:
    missing = [name for name in MASK_NAMES if name not in masks]
    if missing:
        raise ValueError(f"operand mask table missing: {missing}")


def encode_operand(kind: str, width: int, value: int, masks) -> int:
    """Wire-format encode: XOR the operand with its mask (bijective per
    width). ``masks`` is the derive_operand_masks dict; pass None for the
    identity (unmasked canonical) encoding."""
    if masks is None or value is None or width == 0 or kind == "none":
        return value
    _check_masks(masks)
    mask = masks[_mask_name(kind, width)]
    return (value ^ mask) & ((1 << (width * 8)) - 1)


def decode_operand(kind: str, width: int, value: int, masks) -> int:
    """The interpreter-side decode -- XOR is self-inverse."""
    return encode_operand(kind, width, value, masks)


def operand_masks_sha256(masks) -> str:
    """Stable identity hash for manifest provenance (the same construction
    the opcode mapping SHA uses: sorted name+value rows, compact JSON)."""
    _check_masks(masks)
    entries = sorted([name, int(masks[name])] for name in MASK_NAMES)
    encoded = json.dumps(
        entries, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def emit_c_defines(masks, *, indent: str = "") -> str:
    """The DVM_OPMASK_* #define block shared by the shuffled-opcode header
    and the canonical daedalus_opmasks.h."""
    _check_masks(masks)
    lines = [
        f"{indent}#define DVM_OPMASK_LABEL32 0x{masks['label32']:08X}u",
        f"{indent}#define DVM_OPMASK_IMM8    0x{masks['imm8']:02X}u",
        f"{indent}#define DVM_OPMASK_IMM16   0x{masks['imm16']:04X}u",
        f"{indent}#define DVM_OPMASK_IMM32   0x{masks['imm32']:08X}u",
        f"{indent}#define DVM_OPMASK_IMM64   0x{masks['imm64']:016X}ull",
    ]
    return "\n".join(lines) + "\n"
