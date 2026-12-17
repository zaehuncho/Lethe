"""Unit tests for the atomic read-modify-write opcodes in the reference VM.

daedalus_ref.RefVM is the oracle half of the lifter differential harness, so
its xadd{w}/xchg{w} semantics are pinned here directly: pop val, pop addr,
perform the RMW at the mnemonic width inside a writable mem region, push the
OLD zero-extended value. xadd wraps mod 2^(8*size); both fault on read-only
or unmodeled memory like any other memory op.
"""
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))

import daedalus_asm  # noqa: E402
from daedalus_ref import DaedalusError, RefVM  # noqa: E402

MEM_BASE = 0x400000


def _run(body: str, mem: bytes):
    blob = daedalus_asm.assemble(".code\n" + body + "\nhalt\n")
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[],
               mem=mem, mem_base=MEM_BASE)
    halt = vm.run()
    return halt, vm


def test_xadd64_commits_sum_and_pushes_old():
    mem = bytearray(256)
    mem[0:8] = (100).to_bytes(8, "little")
    halt, vm = _run(
        f"push_imm64 0x{MEM_BASE:X}\n"
        "push_imm64 5\n"
        "xadd64",
        bytes(mem),
    )
    assert halt == 100                       # OLD value, not the sum
    assert int.from_bytes(vm.mem[0:8], "little") == 105


def test_xadd64_wraps_modulo_2_to_the_64():
    mem = bytearray(256)
    mem[0:8] = (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    halt, vm = _run(
        f"push_imm64 0x{MEM_BASE:X}\n"
        "push_imm64 1\n"
        "xadd64",
        bytes(mem),
    )
    assert halt == 0xFFFFFFFFFFFFFFFF
    assert int.from_bytes(vm.mem[0:8], "little") == 0


def test_xchg64_swaps_and_pushes_old():
    mem = bytearray(256)
    mem[8:16] = (0x1122334455667788).to_bytes(8, "little")
    halt, vm = _run(
        f"push_imm64 0x{MEM_BASE + 8:X}\n"
        "push_imm64 0xDEADBEEF\n"
        "xchg64",
        bytes(mem),
    )
    assert halt == 0x1122334455667788
    assert int.from_bytes(vm.mem[8:16], "little") == 0xDEADBEEF


@pytest.mark.parametrize(
    "mnemonic,width", [("xadd8", 1), ("xadd16", 2), ("xadd32", 4)],
)
def test_xadd_narrow_widths_only_touch_their_own_bytes(mnemonic, width):
    mem = bytearray(256)
    mem[4:12] = bytes.fromhex("ffeeddccbbaa9988")
    before = bytes(mem)
    halt, vm = _run(
        f"push_imm64 0x{MEM_BASE + 5:X}\n"
        "push_imm64 1\n"
        f"{mnemonic}",
        bytes(mem),
    )
    # The byte(s) at [base+5 ..] incremented mod their width; neighbors intact.
    width_mask = (1 << (8 * width)) - 1
    old = int.from_bytes(before[5:5 + width], "little")
    assert halt == old
    assert int.from_bytes(vm.mem[5:5 + width], "little") == (old + 1) & width_mask
    assert vm.mem[:5] == before[:5]
    assert vm.mem[5 + width:] == before[5 + width:]


def test_xchg32_zero_extends_the_pushed_old_value():
    mem = bytearray(256)
    mem[0:4] = (0xCAFEBABE).to_bytes(4, "little")
    halt, vm = _run(
        f"push_imm64 0x{MEM_BASE:X}\n"
        "push_imm64 0xFFFFFFFFFFFFFFFF\n"   # only the low dword is written
        "xchg32",
        bytes(mem),
    )
    assert halt == 0xCAFEBABE              # zero-extended, no sign bits
    assert int.from_bytes(vm.mem[0:4], "little") == 0xFFFFFFFF
    # The upper half of the qword the dword write shares is untouched.
    assert vm.mem[4:8] == bytes(4)


def test_atomic_rmw_into_read_only_data_faults():
    blob = daedalus_asm.assemble(
        ".data\n"
        "  payload: db 1,2,3,4,5,6,7,8\n"
        ".code\n"
        "  data_addr 0\n"
        "  push_imm64 1\n"
        "  xadd64\n"
        "  halt\n"
    )
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[])
    with pytest.raises(DaedalusError, match="read-only"):
        vm.run()


def test_atomic_rmw_unmodeled_address_faults():
    mem = bytes(256)
    with pytest.raises(DaedalusError, match="unmodeled memory"):
        _run(
            "push_imm64 0x12345678\n"
            "push_imm64 1\n"
            "xchg64",
            mem,
        )
