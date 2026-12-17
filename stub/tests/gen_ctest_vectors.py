#!/usr/bin/env python3
"""Write the input files for the CTest-registered native stub harnesses.

CTest runs this as a setup fixture (see stub/CMakeLists.txt). The vectors come
from the same generators the pytest suite uses (tests/test_bytecode_pages.py,
tests/test_stub_crypto_native.py and tests/test_stub_inflate_native.py), so
CTest and pytest exercise identical inputs. Needs the locked dev environment (cryptography, pytest importable).

    python stub/tests/gen_ctest_vectors.py --out <dir>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

# The CTest command lines in stub/CMakeLists.txt pass these constants.
MASTER_KEY_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
VM_PROGRAM_ID_HEX = "fedcba98765432100123456789abcdef"
PAGED_VM_VALUE_HEX = "8877665544332211"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--layout-seed", default=None,
        help="hex master seed the canonical test spine was generated with "
             "(mirrors generate_fragments.py --layout-seed); the block-VM "
             "vector's operand wire masks derive from it")
    args = parser.parse_args(argv)
    try:
        import test_bytecode_pages as pages_tests
        import test_block_envelope as block_tests
        import test_stub_crypto_native as crypto_tests
        import test_stub_inflate_native as inflate_tests
        from packer import bytecode_pages
    except ImportError as exc:
        print(f"gen_ctest_vectors: the locked dev environment is required: {exc}",
              file=sys.stderr)
        return 2
    if (pages_tests.MASTER_KEY.hex() != MASTER_KEY_HEX
            or f"{pages_tests.PAGED_VM_VALUE:x}" != PAGED_VM_VALUE_HEX):
        print("gen_ctest_vectors: constants drifted from tests/test_bytecode_pages.py",
              file=sys.stderr)
        return 3
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "program.dvpg").write_bytes(pages_tests._envelope())
    (out / "program.bin").write_bytes(pages_tests.PROGRAM)
    (out / "paged-vm.dvpg").write_bytes(bytecode_pages.seal_program(
        pages_tests._paged_vm_program(),
        pages_tests.MASTER_KEY,
        program_id=bytes.fromhex(VM_PROGRAM_ID_HEX),
        page_size=256,
        salt=pages_tests.SALT,
    ))
    # The block-VM vector executes on the canonical-map spine harness, which
    # decodes deterministic nonzero operand wire masks derived from the same
    # master seed as the fragment layout (docs/VM_REDESIGN.md Decision 4).
    from daedalus import operand_masks
    mask_master = (
        bytes.fromhex(args.layout_seed) if args.layout_seed else None
    )
    opmasks = operand_masks.canonical_operand_masks(mask_master)
    block_program, block_leaders = block_tests._block_vm_program(masks=opmasks)
    (out / "block-vm.dvsb").write_bytes(bytecode_pages.seal_program_blocks(
        block_program,
        pages_tests.MASTER_KEY,
        bytes.fromhex(VM_PROGRAM_ID_HEX),
        block_leaders,
        salt=block_tests.SALT,
        chain_seed=block_tests.CHAIN_SEED,
    ))
    (out / "crypto.kat").write_bytes(crypto_tests._vectors())
    (out / "inflate.vec").write_bytes(inflate_tests._inflate_vectors())
    print(f"gen_ctest_vectors: wrote 6 vector files to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
