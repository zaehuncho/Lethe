"""Unit tests for the SSE2 scalar-double (f64) opcodes in the reference VM.

RefVM is the oracle half of the lifter differential harness. Its f64 opcodes
take 64-bit patterns from the operand stack in x86 operand order (deeper =
destination, top = source), compute through daedalus_fp under RefVM.mxcsr and
leave one result. Status flags are sticky, control bits never change, and a
fault (stack underflow, an unmasked exception) commits nothing.
"""
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

import daedalus_asm  # noqa: E402
import daedalus_disasm  # noqa: E402
import daedalus_fp as fp  # noqa: E402
import fp64_corpus as corpus  # noqa: E402
import shuffle_opcodes  # noqa: E402
from daedalus_ref import DaedalusError, RefVM  # noqa: E402

F64_OPCODES = {
    "f64add": 0xC0, "f64sub": 0xC1, "f64mul": 0xC2, "f64div": 0xC3,
    "f64max": 0xC4, "f64min": 0xC5, "f64sqrt": 0xC6, "f64comi": 0xC7,
    "f64ucomi": 0xC8, "i64tof64": 0xC9, "f64toi32t": 0xCA, "f64toi64t": 0xCB,
    "f32tof64": 0xCC, "f64tof32": 0xCD,
}


def _vm(body: str, mxcsr: int = 0x1F80) -> RefVM:
    blob = daedalus_asm.assemble(".code\n" + body + "\n")
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[])
    vm.mxcsr = mxcsr
    return vm


def _push(*values: int) -> str:
    return "\n".join(f"push_imm64 0x{value:016X}" for value in values)


def test_the_four_opcode_tables_agree_on_the_f64_block() -> None:
    for name, byte in F64_OPCODES.items():
        assert daedalus_asm.OPCODES[name] == (byte, 0, "none")
        assert daedalus_disasm.OPCODE_TABLE[byte] == (name, 0, "none")
        assert shuffle_opcodes.CANONICAL_OPCODES[name] == (byte, 0, "none")
    assert set(F64_OPCODES) == fp.OPCODES
    header = (ROOT / "stub/src/daedalus_vm.h").read_text(encoding="utf-8")
    for name, byte in F64_OPCODES.items():
        assert f"DVM_{name.upper()}" in header, name
        assert any(
            line.split("=")[0].strip() == f"DVM_{name.upper()}"
            and f"0x{byte:02X}" in line.split("=")[1]
            for line in header.splitlines() if "=" in line), name


def test_fresh_vm_starts_with_the_default_mxcsr() -> None:
    blob = daedalus_asm.assemble(".code\npush_imm8 0\nhalt\n")
    assert RefVM(blob[2:], b"").mxcsr == 0x1F80


@pytest.mark.parametrize("x86_op", corpus.BINARY_OPS)
def test_binary_opcodes_take_destination_below_source(x86_op: str) -> None:
    # Operand order is observable for every one of these pairs.
    a, b = corpus.d(7.0), corpus.d(-2.0)
    if x86_op in ("maxsd", "minsd"):
        a, b = corpus.ZERO, corpus.NEG_ZERO
    mnemonic = fp.X86_TO_VM[x86_op]
    vm = _vm(_push(0x1111, a, b) + f"\n{mnemonic}\nhalt")
    want, flags = fp.compute(x86_op, a, b, 0x1F80)
    swapped, _ = fp.compute(x86_op, b, a, 0x1F80)
    assert want != swapped or x86_op in ("addsd", "mulsd")
    assert vm.run() == want
    assert vm.stack == [0x1111], "exactly two operands popped, one result pushed"
    assert vm.mxcsr == 0x1F80 | flags


def test_add_and_mul_return_the_first_nan_operand() -> None:
    # Commutative on numbers, not on NaN payloads.
    for mnemonic in ("f64add", "f64mul"):
        vm = _vm(_push(corpus.QNAN_PAYLOAD, corpus.NEG_QNAN) + f"\n{mnemonic}\nhalt")
        assert vm.run() == corpus.QNAN_PAYLOAD
        vm = _vm(_push(corpus.NEG_QNAN, corpus.QNAN_PAYLOAD) + f"\n{mnemonic}\nhalt")
        assert vm.run() == corpus.NEG_QNAN


@pytest.mark.parametrize("mnemonic,operand,want,flags", [
    ("f64sqrt", corpus.d(9.0), corpus.d(3.0), 0),
    ("f64sqrt", corpus.d(2.0), 0x3FF6A09E667F3BCD, fp.PE),
    ("i64tof64", (1 << 64) - 3, corpus.d(-3.0), 0),
    ("i64tof64", (1 << 53) + 1, corpus.d(2.0 ** 53), fp.PE),
    ("f64toi32t", corpus.d(-2.5), 0xFFFFFFFE, fp.PE),
    ("f64toi32t", corpus.d(3e9), 0x80000000, fp.IE),
    ("f64toi64t", corpus.d(-2.5), (1 << 64) - 2, fp.PE),
    ("f64toi64t", corpus.QNAN, 1 << 63, fp.IE),
])
def test_unary_opcodes_replace_only_the_top(mnemonic, operand, want, flags) -> None:
    vm = _vm(_push(0x2222, operand) + f"\n{mnemonic}\nhalt")
    assert vm.run() == want
    assert vm.stack == [0x2222]
    assert vm.mxcsr == 0x1F80 | flags


def test_compare_pushes_cf_pf_zf_in_eflags_positions() -> None:
    def outcome(mnemonic, a, b):
        vm = _vm(_push(a, b) + f"\n{mnemonic}\nhalt")
        return vm.run(), vm.mxcsr & fp.STATUS

    one, two = corpus.ONE, corpus.d(2.0)
    assert outcome("f64comi", two, one) == (0x00, 0)
    assert outcome("f64comi", one, two) == (0x01, 0)
    assert outcome("f64comi", one, one) == (0x40, 0)
    assert outcome("f64comi", one, corpus.QNAN) == (0x45, fp.IE)
    assert outcome("f64ucomi", one, corpus.QNAN) == (0x45, 0)
    assert outcome("f64ucomi", corpus.SNAN, one) == (0x45, fp.IE)


def test_status_flags_accumulate_across_instructions() -> None:
    program = "\n".join([
        _push(corpus.ONE, corpus.d(3.0)), "f64div",       # PE
        _push(corpus.MIN_DENORMAL), "f64add",             # DE (and PE)
        _push(corpus.ZERO), "f64div",                     # ZE
        _push(corpus.QNAN), "f64comi",                    # IE
        "halt",
    ])
    vm = _vm(program, mxcsr=0x5F80)
    assert vm.run() == 0x45
    assert vm.mxcsr == 0x5F80 | fp.PE | fp.DE | fp.ZE | fp.IE


@pytest.mark.parametrize("mode", corpus.MODES)
def test_control_bits_never_change_and_rounding_follows_the_mode(mode: int) -> None:
    vm = _vm(_push(corpus.ONE, corpus.d(3.0)) + "\nf64div\nhalt", mxcsr=mode)
    result = vm.run()
    assert result == fp.arith("divsd", corpus.ONE, corpus.d(3.0), mode)[0]
    assert vm.mxcsr & ~fp.STATUS == mode & ~fp.STATUS
    assert vm.mxcsr & fp.STATUS == (mode & fp.STATUS) | fp.PE
    rc = (mode >> 13) & 3
    assert result == (0x3FD5555555555556 if rc == 2 else 0x3FD5555555555555)


@pytest.mark.parametrize("mnemonic", sorted(fp.BINARY_OPCODES))
def test_binary_opcode_underflow_faults_without_popping(mnemonic: str) -> None:
    vm = _vm(_push(corpus.ONE) + f"\n{mnemonic}\nhalt")
    with pytest.raises(DaedalusError):
        vm.run()
    assert vm.stack == [corpus.ONE]
    assert vm.mxcsr == 0x1F80


@pytest.mark.parametrize("mnemonic", sorted(fp.UNARY_OPCODES))
def test_unary_opcode_underflow_faults(mnemonic: str) -> None:
    vm = _vm(f"{mnemonic}\nhalt")
    with pytest.raises(DaedalusError):
        vm.run()
    assert vm.stack == []


@pytest.mark.parametrize("mnemonic", sorted(fp.OPCODES))
@pytest.mark.parametrize("mask_bit", [7, 8, 9, 10, 11, 12])
def test_any_unmasked_exception_faults_and_commits_nothing(mnemonic, mask_bit) -> None:
    # Unmasked delivery is the native runtime's job; the reference VM refuses
    # the whole mode, whether or not this operation would have raised.
    mxcsr = 0x1F80 & ~(1 << mask_bit)
    vm = _vm(_push(corpus.ONE, corpus.ONE) + f"\n{mnemonic}\nhalt", mxcsr=mxcsr)
    with pytest.raises(DaedalusError):
        vm.run()
    assert vm.stack == [corpus.ONE, corpus.ONE]
    assert vm.mxcsr == mxcsr


def test_integer_opcodes_do_not_touch_mxcsr() -> None:
    vm = _vm(_push(7, 3) + "\nadd\n" + _push(2) + "\nmul\nhalt", mxcsr=0x7FBF)
    assert vm.run() == 20
    assert vm.mxcsr == 0x7FBF


def test_refvm_matches_the_model_on_a_corpus_sample() -> None:
    # Every 97th case of every opcode in the recorded corpus, one VM per case
    # (cvtss2sd is not in it: see the float32 test below).
    for x86_op, mnemonic in fp.X86_TO_VM.items():
        if x86_op not in corpus.OPS:
            continue
        binary = mnemonic in fp.BINARY_OPCODES
        for index, (a, b, mxcsr) in enumerate(corpus.cases(x86_op)):
            if index % 97:
                continue
            vm = _vm((_push(a, b) if binary else _push(b)) + f"\n{mnemonic}\nhalt",
                     mxcsr=mxcsr)
            value, flags = fp.compute(x86_op, a, b, mxcsr)
            assert (vm.run(), vm.mxcsr) == (value, mxcsr | flags), (
                x86_op, hex(a), hex(b), hex(mxcsr))


def test_refvm_f32tof64_matches_the_model_and_ignores_the_upper_dword() -> None:
    values = (0x00000000, 0x80000000, 0x00000001, 0x007FFFFF, 0x00800000,
              0x7F7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000, 0x7FA00001,
              0x3F800000, 0xBEAAAAAB)
    for mxcsr in (0x1F80, 0x5FC0, 0x9F80, 0xFFC0):
        for value in values:
            source = value | (0xFEEDFACE << 32)
            vm = _vm(_push(source) + "\nf32tof64\nhalt", mxcsr=mxcsr)
            expected, flags = fp.compute("cvtss2sd", 0, value, mxcsr)
            assert (vm.run(), vm.mxcsr) == (expected, mxcsr | flags), (
                hex(value), hex(mxcsr))
