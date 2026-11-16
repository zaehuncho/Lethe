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
    args = parser.parse_args(argv)
    try:
        import test_bytecode_pages as pages_tests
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
    (out / "crypto.kat").write_bytes(crypto_tests._vectors())
    (out / "inflate.vec").write_bytes(inflate_tests._inflate_vectors())
    print(f"gen_ctest_vectors: wrote 5 vector files to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
