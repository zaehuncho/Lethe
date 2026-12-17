"""Stage-5 seed-incompatibility proof for the metamorphic Daedalus VM.

Generates two complete build personalities from independent master seeds and
shows that a program assembled for seed A is not a valid seed-B program.  The
check covers wire opcode numbering/UNMAP, operand masks, resident value
encoding, generated DaedalusVM layout, and fragment order -- the same layers a
foreign decoder would have to guess simultaneously.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daedalus import daedalus_asm, daedalus_ref, generate_fragments, shuffle_opcodes, vm_layout

SEED_A = bytes.fromhex("a5" * 32)
SEED_B = bytes.fromhex("c3" * 32)
SOURCE = """.code
start:
    push_imm8 0x2a
    halt
"""


def _decode_table(result: dict) -> dict[int, tuple[str, int, str]]:
    table = {
        wire: (name, shuffle_opcodes.CANONICAL_OPCODES[name][1],
               shuffle_opcodes.CANONICAL_OPCODES[name][2])
        for name, wire in result["real_map"].items()
    }
    for index, wire in enumerate(result["decoy_wire"]):
        table[wire] = (f"decoy_{index}", 0, "none")
    return table


class _ForeignDecoder:
    def __init__(self, code: bytes, table: dict, masks: dict):
        self.code = code
        self.table = table
        self.masks = masks

    def fetch(self, pc: int):
        for _off, mnemonic, width, kind, operand in daedalus_ref.iter_instructions(
            self.code[pc:pc + daedalus_ref.MAX_INSTR_LEN], self.table
        ):
            plain = self.code[pc:pc + 1 + width]
            return mnemonic, width, kind, operand, plain
        raise daedalus_ref.DaedalusError("fetch past end")


def _fragment_order(asm: str, family: str) -> list[str]:
    return re.findall(rf"^dvm_frag_{family}_([A-Z0-9_]+):", asm, re.M)


def _personality(seed: bytes):
    shuffled = shuffle_opcodes.generate_shuffle(seed)
    layout = vm_layout.generate_layout(seed)
    asm = generate_fragments.emit_asm(
        True, shuffled["unmap"], shuffle_opcodes.CANONICAL_OPCODES,
        seed, layout)
    return {
        "seed": seed.hex(),
        "shuffled": shuffled,
        "wire_map": {
            name: (wire, shuffle_opcodes.CANONICAL_OPCODES[name][1],
                   shuffle_opcodes.CANONICAL_OPCODES[name][2])
            for name, wire in shuffled["real_map"].items()
        },
        "layout": layout,
        "asm": asm,
        "decode_table": _decode_table(shuffled),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()

    a = _personality(SEED_A)
    b = _personality(SEED_B)
    blob = daedalus_asm.assemble(
        SOURCE,
        opcodes=a["wire_map"],
        masks=a["shuffled"]["operand_masks"],
    )
    code = blob[2:]

    result_a = daedalus_ref.RefVM(
        code, b"", decoder=_ForeignDecoder(
            code, a["decode_table"], a["shuffled"]["operand_masks"]),
        masks=a["shuffled"]["operand_masks"],
        vmask=a["shuffled"]["value_mask"], context="stub").run_status()

    decode_b = None
    decode_b_error = None
    try:
        decode_b = list(daedalus_ref.iter_instructions(
            code, b["decode_table"]))
    except Exception as exc:
        decode_b_error = f"{type(exc).__name__}: {exc}"

    foreign_result = None
    foreign_error = None
    if decode_b is not None:
        try:
            foreign_result = daedalus_ref.RefVM(
                code, b"", decoder=_ForeignDecoder(
                    code, b["decode_table"],
                    b["shuffled"]["operand_masks"]),
                masks=b["shuffled"]["operand_masks"],
                vmask=b["shuffled"]["value_mask"], context="stub").run_status()
        except Exception as exc:
            foreign_error = f"{type(exc).__name__}: {exc}"

    map_pairs = {
        name: (a["shuffled"]["real_map"][name],
               b["shuffled"]["real_map"][name])
        for name in a["shuffled"]["real_map"]
    }
    same_wire = sum(1 for aw, bw in map_pairs.values() if aw == bw)
    same_canonical = sum(
        a["shuffled"]["unmap"][wire] == b["shuffled"]["unmap"][wire]
        for wire in range(256))
    layout_same = sum(
        a["layout"].offsets.get(name) == b["layout"].offsets.get(name)
        for name in set(a["layout"].offsets) | set(b["layout"].offsets))
    order_a = _fragment_order(a["asm"], "x64")
    order_b = _fragment_order(b["asm"], "x64")
    same_order_positions = sum(x == y for x, y in zip(order_a, order_b))

    report = {
        "seed_a": SEED_A.hex(),
        "seed_b": SEED_B.hex(),
        "program_hex": code.hex(),
        "seed_a_result": result_a,
        "seed_b_decode": decode_b,
        "seed_b_decode_error": decode_b_error,
        "seed_b_execution_result": foreign_result,
        "seed_b_execution_error": foreign_error,
        "opcode_wire_same_count": same_wire,
        "opcode_wire_total": len(map_pairs),
        "unmap_same_count": same_canonical,
        "unmap_total": 256,
        "operand_masks_equal": a["shuffled"]["operand_masks"] == b["shuffled"]["operand_masks"],
        "value_masks_equal": a["shuffled"]["value_mask"] == b["shuffled"]["value_mask"],
        "layout_fingerprint_a": a["layout"].sha256,
        "layout_fingerprint_b": b["layout"].sha256,
        "layout_equal_offsets_count": layout_same,
        "layout_fields": len(set(a["layout"].offsets) | set(b["layout"].offsets)),
        "x64_fragment_order_equal": order_a == order_b,
        "x64_fragment_same_positions": same_order_positions,
        "x64_fragment_count": len(order_a),
        "handler_variants_equal": a["shuffled"]["handler_variants"] == b["shuffled"]["handler_variants"],
        "mapping_sha256_a": a["shuffled"]["mapping_sha256"],
        "mapping_sha256_b": b["shuffled"]["mapping_sha256"],
        "asm_sha256_a": hashlib.sha256(a["asm"].encode()).hexdigest(),
        "asm_sha256_b": hashlib.sha256(b["asm"].encode()).hexdigest(),
    }
    cross_failed = decode_b_error is not None or foreign_result != 42
    report["incompatible"] = (
        result_a == 42
        and cross_failed
        and same_wire < len(map_pairs)
        and not report["operand_masks_equal"]
        and not report["value_masks_equal"]
        and report["layout_fingerprint_a"] != report["layout_fingerprint_b"]
        and order_a != order_b
    )
    text = json.dumps(report, indent=1, default=str)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["incompatible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
