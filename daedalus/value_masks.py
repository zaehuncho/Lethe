#!/usr/bin/env python3
"""Per-build operand-stack VALUE encoding for the Daedalus VM
(docs/VM_REDESIGN.md, Decision 4 -- encoded guest values).

The operand masks give every build a different WIRE encoding; the value mask
gives every build a different RESIDENT encoding: the interpreter stores each
operand-stack slot as

    encode(x) = rotl64(x, DVM_VROT) ^ DVM_VMASK64

so a memory scan of a live DaedalusVM (or a crash dump, or the swap) never
sees a plaintext operand. This is the layer that keeps the stub's own
derive_key program's intermediates -- and lifted functions' guest values --
from sitting in vm->stack[] in the clear. dvm_push applies the encode,
dvm_pop removes it, and the few handlers that touch a slot in place decode
on read and re-encode on write through the same helpers.

Why rotate+XOR rather than an affine multiply (a*x + b): the multiply is the
stronger primitive (it hides xor-difference relationships between resident
slots, not just the values) but costs an imul per push/pop and buys little
here -- the mask is already per-build secret, so cross-build signatures
cannot exist, and what remains to deny is a same-build known-plaintext scan.
The rotation's job is narrower: a plain XOR leaves every plaintext bit in its
own position, so structurally recognizable patterns (a SHA-256 state block,
a pointer's characteristic high bytes) stay byte-aligned; a nonzero rotation
moves every bit to a per-build position at one extra cycle. An affine layer
remains available under a later domain version if measurement ever justifies
it.

Mask material derives from the build master seed through the
metamorph_seed.py HKDF discipline, in the 'value-encoding/v1' domain family,
alongside 'operand-encoding/v1', so the recorded BUILD_SEED reproduces the
whole encoding and a recovered mask reveals nothing about the other
per-build layers. The mask is nonzero (a zero mask halves the construction
to rotation alone -- rejected and re-derived) and the rotation is 1..63 (a
zero rotation is byte-aligned -- rejected by construction, not by draw).

Canonical-map harnesses (the test spines generate_fragments.py --canonical
serves) apply deterministic nonzero material derived from the canonical
layout master -- exactly like operand masks and fragment layout. A build
with the shuffle genuinely off (no generated header) compiles DVM_VMASK64 /
DVM_VROT absent, which the interpreter treats as the identity encoding.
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
    "DOMAIN_VALUE_ENCODING",
    "VALUE_KEYS",
    "canonical_value_mask",
    "derive_value_mask",
    "emit_c_defines",
    "value_decode",
    "value_encode",
    "value_mask_sha256",
]

# One sub-domain per field; the "/v1" suffix lets the derivation rotate
# independently of the other per-build layers.
DOMAIN_VALUE_ENCODING = "value-encoding/v1"

# Emission order is stable for generated artifacts.
VALUE_KEYS = ("mask64", "rot")

_MASK64 = (1 << 64) - 1


def derive_value_mask(master: object) -> dict[str, int]:
    """The operand-stack value encoding for one build master seed.

    ``master`` is anything ``MetamorphSeed`` accepts: the raw shuffle seed
    bytes, the BUILD_SEED hex string recorded in the generated map, or the
    canonical harness layout master. Returns ``{"mask64": nonzero u64,
    "rot": 1..63}``.
    """
    seed = metamorph_seed.MetamorphSeed(master)
    attempt = 0
    while True:
        domain = (f"{DOMAIN_VALUE_ENCODING}/mask64" if attempt == 0
                  else f"{DOMAIN_VALUE_ENCODING}/mask64|nz{attempt}")
        mask64 = int.from_bytes(seed.subseed(domain, 8), "big")
        if mask64:
            break
        attempt += 1
    # 1..63: every resident bit must leave its plaintext position, so a zero
    # rotation is rejected by construction (never drawn, not re-drawn).
    rot = 1 + seed.int_below(f"{DOMAIN_VALUE_ENCODING}/rot", 63)
    return {"mask64": mask64, "rot": rot}


def canonical_value_mask(master: object = None) -> dict[str, int]:
    """The value encoding a canonical-map (non-shuffled) harness expects.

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
    return derive_value_mask(master)


def _check_vmask(vmask) -> None:
    for key in VALUE_KEYS:
        if key not in vmask:
            raise ValueError(f"value mask table missing {key!r}")


def _rotl64(v: int, rot: int) -> int:
    v &= _MASK64
    return ((v << rot) | (v >> (64 - rot))) & _MASK64


def _rotr64(v: int, rot: int) -> int:
    v &= _MASK64
    return ((v >> rot) | (v << (64 - rot))) & _MASK64


def value_encode(v: int, vmask) -> int:
    """Residency encode: rotl64 by ``rot`` then XOR ``mask64``. ``vmask`` is
    the derive_value_mask dict; pass None for the identity (unencoded)
    encoding."""
    if vmask is None or v is None:
        return v
    _check_vmask(vmask)
    return _rotl64(v, vmask["rot"]) ^ vmask["mask64"]


def value_decode(slot: int, vmask) -> int:
    """The interpreter-side decode -- XOR the mask off then rotr64 back."""
    if vmask is None or slot is None:
        return slot
    _check_vmask(vmask)
    return _rotr64(slot ^ vmask["mask64"], vmask["rot"])


def value_mask_sha256(vmask) -> str:
    """Stable identity hash for manifest provenance (the same construction
    the operand-mask SHA uses: sorted name+value rows, compact JSON)."""
    _check_vmask(vmask)
    entries = sorted([key, int(vmask[key])] for key in VALUE_KEYS)
    encoded = json.dumps(
        entries, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def emit_c_defines(vmask, *, indent: str = "") -> str:
    """The DVM_VMASK64/DVM_VROT #define block shared by the shuffled-opcode
    header and the canonical daedalus_opmasks.h."""
    _check_vmask(vmask)
    lines = [
        f"{indent}#define DVM_VMASK64 0x{vmask['mask64']:016X}ull",
        f"{indent}#define DVM_VROT    {vmask['rot']}",
    ]
    return "\n".join(lines) + "\n"
