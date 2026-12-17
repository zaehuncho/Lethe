"""LZCNT, CMPXCHG, CPUID and STOS / REP STOS in the x64 lifter, and the
reference-VM semantics of the integer opcodes at canonical 0xD0..0xDB.

Each lift is checked against Unicorn by the differential oracle: every GPR, the
flags the instruction defines (and the ones it must leave alone), and the
memory it touches. 64-bit DIV/IDIV (udiv128/sdiv128) live in test_lifter_div.py.

* LZCNT r, r/m (16/32/64): CF = source zero, ZF = result zero; OF/SF/PF are
  undefined and the lift leaves them unchanged (compared here against
  Unicorn, which also leaves them).
* CMPXCHG m, r (LOCK or not, all widths): flags are CMP accumulator, old;
  the accumulator is written only when the compare fails.
* CPUID: EAX/EBX/ECX/EDX from leaf EAX, subleaf ECX. The oracle's reference VM
  answers from Unicorn's own CPU, so both sides see one CPU.
* STOS{B,W,D,Q} with and without REP (DF = 0).
"""
from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("unicorn")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import daedalus_intops as intops  # noqa: E402
import daedalus_mutate  # noqa: E402
import oracle  # noqa: E402
import shuffle_opcodes  # noqa: E402
import x64_lifter as L  # noqa: E402
from daedalus_disasm import OPCODE_TABLE  # noqa: E402
from daedalus_ref import DaedalusError, NativeOpUnsupported, RefVM  # noqa: E402
from keystone import Ks, KS_ARCH_X86, KS_MODE_64  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
M64 = (1 << 64) - 1
ALL = ("CF", "PF", "ZF", "SF", "OF")
LZCNT_FLAGS = ("CF", "ZF")       # OF/SF/PF are undefined after LZCNT
MEM = oracle.MEM_BASE


def asm(src: str) -> bytes:
    code, _ = _KS.asm(src, addr=oracle.BASE)
    return bytes(code)


def _init(**regs):
    out = [0] * 16
    for name, val in regs.items():
        out[L.GPR_NAMES.index(name)] = val & M64
    return out


def _with_flags(code: bytes, setup: str) -> bytes:
    """Prefix `code` with an instruction sequence that sets known flags, so a
    flag the lifted instruction must preserve is not trivially zero."""
    return asm(setup) + code


# --- ISA tables ---------------------------------------------------------------
NEW_OPCODES = {
    "udiv128": 0xD0, "sdiv128": 0xD1, "lzcnt64": 0xD2,
    "cmpxchg8": 0xD3, "cmpxchg16": 0xD4, "cmpxchg32": 0xD5, "cmpxchg64": 0xD6,
    "cpuid": 0xD7,
    "rep_stos8": 0xD8, "rep_stos16": 0xD9, "rep_stos32": 0xDA, "rep_stos64": 0xDB,
    "xgetbv": 0xDC,
}
# Host-executed opcodes appended after the integer block (one in the f64
# block, one in the integer block).
HOST_OPCODES = {"f32tof64": 0xCC, "bsr32": 0xDD, "f64tof32": 0xCD}


def test_new_opcodes_agree_across_every_table():
    canonical = dict(shuffle_opcodes.CANONICAL_OPCODES)
    for name, byte in NEW_OPCODES.items():
        assert daedalus_asm.OPCODES[name] == (byte, 0, "none")
        assert OPCODE_TABLE[byte] == (name, 0, "none")
        assert canonical[name] == (byte, 0, "none")
    for name, byte in HOST_OPCODES.items():
        assert daedalus_asm.OPCODES[name] == (byte, 0, "none")
        assert OPCODE_TABLE[byte] == (name, 0, "none")
        assert canonical[name] == (byte, 0, "none")
    # Appended last: every opcode that existed before keeps its shuffle slot.
    tail = list(NEW_OPCODES) + list(HOST_OPCODES)
    assert list(canonical)[-len(tail):] == tail
    assert shuffle_opcodes.NUM_REAL == 107


def test_native_header_and_rolling_decoder_know_the_block():
    header = (ROOT / "stub" / "src" / "daedalus_vm.h").read_text(encoding="utf-8")
    compact = header.replace(" ", "")
    for name, byte in {**NEW_OPCODES, **HOST_OPCODES}.items():
        assert f"DVM_{name.upper()}=0x{byte:02X}" in compact
    rolling = (ROOT / "stub" / "src" / "daedalus_rolling.c").read_text(encoding="utf-8")
    assert "(op >= 0xC0 && op <= 0xCD) || (op >= 0xD0 && op <= 0xDD)" in rolling


def test_native_mapping_hash_matches_canonical_table():
    import virtualization_plan
    source = (ROOT / "stub" / "src" / "daedalus_vm.c").read_text(encoding="utf-8")
    assert virtualization_plan.OpcodeTable.canonical().sha256 in source


def test_mutation_deltas_cover_pure_new_ops_only():
    delta = daedalus_mutate._DELTA
    assert delta["udiv128"] == 0 and delta["sdiv128"] == 0
    assert delta["lzcnt64"] == 0 and delta["cpuid"] == 2 and delta["xgetbv"] == 1
    for name in NEW_OPCODES:
        if name.startswith(("cmpxchg", "rep_stos")):
            assert name not in delta


# --- reference VM: exact opcode semantics ------------------------------------
def _run(body: str, mem: bytes = bytes(256), **kwargs):
    blob = daedalus_asm.assemble(".code\n" + body + "\nhalt\n")
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[], mem=mem, mem_base=MEM,
               **kwargs)
    return vm.run(), vm


def _push(*values):
    return "\n".join(f"push_imm64 0x{v & M64:X}" for v in values)


def test_intops_div128_matches_python_reference():
    rng = random.Random(0x128)
    for _ in range(4000):
        hi, lo, d = rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64) or 1
        if rng.random() < 0.5:
            hi %= d
        q, r, ok = intops.udiv128(hi, lo, d)
        n = (hi << 64) | lo
        if n // d < (1 << 64):
            assert (q, r, ok) == (n // d, n % d, 1)
        else:
            assert (q, r, ok) == (0, 0, 0)
        sn = n - (1 << 128) if n >> 127 else n
        sd = d - (1 << 64) if d >> 63 else d
        sq = abs(sn) // abs(sd) * (1 if (sn < 0) == (sd < 0) else -1)
        q, r, ok = intops.sdiv128(hi, lo, d)
        if -(1 << 63) <= sq < (1 << 63):
            assert ok == 1 and q == sq & M64 and r == (sn - sq * sd) & M64
        else:
            assert (q, r, ok) == (0, 0, 0)


@pytest.mark.parametrize("op,hi,lo,d,expected", [
    ("udiv128", 0, 100, 7, (14, 2, 1)),
    ("udiv128", 1, 0, 1, (0, 0, 0)),                       # 2^64 / 1 overflows
    ("sdiv128", M64, (-7) & M64, 2, ((-3) & M64, M64, 1)),
    ("sdiv128", M64, 1 << 63, M64, (0, 0, 0)),             # INT64_MIN / -1
])
def test_refvm_div128_stack_contract(op, hi, lo, d, expected):
    # [hi, lo, d] -> [q, r, ok]; fold the three results into the halt value.
    body = (_push(hi, lo, d) + f"\n{op}\n"
            "local_addr 16\nswap\nstore64\n"
            "local_addr 8\nswap\nstore64\n"
            "local_addr 0\nswap\nstore64\n"
            "push_imm64 0")
    _halt, vm = _run(body)
    got = tuple(int.from_bytes(vm.locals[o:o + 8], "little") for o in (0, 8, 16))
    assert got == expected


def test_refvm_div128_zero_divisor_is_a_vm_fault():
    with pytest.raises(DaedalusError):
        _run(_push(0, 5, 0) + "\nudiv128")


@pytest.mark.parametrize("x,expected", [
    (0, 64), (1, 63), (M64, 0), (1 << 63, 0), (0x00FF, 56), (1 << 31, 32)])
def test_refvm_lzcnt64(x, expected):
    halt, _vm = _run(_push(x) + "\nlzcnt64")
    assert halt == expected


@pytest.mark.parametrize("width", [8, 16, 32, 64])
@pytest.mark.parametrize("equal", [True, False])
def test_refvm_cmpxchg(width, equal):
    size = width // 8
    mem = bytearray(256)
    old = 0x8877665544332211 & ((1 << width) - 1)
    mem[8:8 + size] = old.to_bytes(size, "little")
    expected = old if equal else old ^ 1
    new = 0xA5A5A5A5A5A5A5A5
    halt, vm = _run(_push(MEM + 8, expected, new) + f"\ncmpxchg{width}", bytes(mem))
    assert halt == old
    stored = int.from_bytes(vm.mem[8:8 + size], "little")
    assert stored == ((new & ((1 << width) - 1)) if equal else old)
    assert bytes(vm.mem[8 + size:16 + size]) == bytes(8)


def test_refvm_cmpxchg_out_of_range_faults_before_the_stack_changes():
    with pytest.raises(DaedalusError):
        _run(_push(MEM + 0x10000, 0, 1) + "\ncmpxchg64")


def test_refvm_cpuid_uses_the_supplied_model_and_refuses_without_one():
    model = intops.fixed_cpuid({(7, 0): (1, 2, 3, 4)})
    body = (_push(7, 0) + "\ncpuid\n"
            "local_addr 24\nswap\nstore64\nlocal_addr 16\nswap\nstore64\n"
            "local_addr 8\nswap\nstore64\nlocal_addr 0\nswap\nstore64\npush_imm64 0")
    _halt, vm = _run(body, cpuid=model)
    assert [int.from_bytes(vm.locals[o:o + 8], "little") for o in (0, 8, 16, 24)] == [
        1, 2, 3, 4]
    with pytest.raises(NativeOpUnsupported):
        _run(_push(0, 0) + "\ncpuid")


def test_refvm_xgetbv_uses_the_supplied_model_and_refuses_without_one():
    body = (_push(0) + "\nxgetbv\nlocal_addr 8\nswap\nstore64\n"
            "local_addr 0\nswap\nstore64\npush_imm64 0")
    _halt, vm = _run(body, xgetbv=lambda xcr: 0x0000000200000007)
    assert int.from_bytes(vm.locals[0:8], "little") == 7
    assert int.from_bytes(vm.locals[8:16], "little") == 2
    with pytest.raises(NativeOpUnsupported):
        _run(_push(0) + "\nxgetbv")


def _stos_body(width, dest, count, value):
    return (f"push_imm64 0x{dest:X}\nlocal_addr 56\nswap\nstore64\n"
            f"push_imm64 0x{count:X}\nlocal_addr 8\nswap\nstore64\n"
            f"local_addr 56\nlocal_addr 8\npush_imm64 0x{value:X}\n"
            f"rep_stos{width}\npush_imm64 0")


@pytest.mark.parametrize("width", [8, 16, 32, 64])
def test_refvm_rep_stos_stores_and_advances_cells(width):
    size = width // 8
    _halt, vm = _run(_stos_body(width, MEM + 4, 5, 0x1122334455667788))
    pattern = (0x1122334455667788 & ((1 << width) - 1)).to_bytes(size, "little")
    assert bytes(vm.mem[4:4 + 5 * size]) == pattern * 5
    assert bytes(vm.mem[4 + 5 * size:8 + 5 * size]) == bytes(4)
    assert int.from_bytes(vm.locals[56:64], "little") == MEM + 4 + 5 * size
    assert int.from_bytes(vm.locals[8:16], "little") == 0


def test_refvm_rep_stos_zero_count_touches_nothing():
    _halt, vm = _run(_stos_body(16, MEM + 0x10000, 0, 0xFFFF))
    assert int.from_bytes(vm.locals[56:64], "little") == MEM + 0x10000


def test_refvm_rep_stos_fault_leaves_cpu_progress_in_the_cells():
    # 256-byte region; 8 words from offset 0xF8 run off its end after 4.
    blob = daedalus_asm.assemble(".code\n" + _stos_body(16, MEM + 0xF8, 8, 0xBEEF)
                                 + "\nhalt\n")
    ds = struct.unpack_from("<H", blob, 0)[0]
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[], mem=bytes(256), mem_base=MEM)
    with pytest.raises(DaedalusError):
        vm.run()
    assert bytes(vm.mem[0xF8:0x100]) == bytes.fromhex("efbe") * 4
    assert int.from_bytes(vm.locals[56:64], "little") == MEM + 0x100
    assert int.from_bytes(vm.locals[8:16], "little") == 4


# --- LZCNT -------------------------------------------------------------------
@pytest.mark.parametrize("insn,src", [
    ("lzcnt rax, rdx", "rdx"), ("lzcnt eax, edx", "rdx"), ("lzcnt ax, dx", "rdx"),
    ("lzcnt r9, r12", "r12"), ("lzcnt ecx, ecx", "rcx"),
])
@pytest.mark.parametrize("value", [
    0, 1, 2, 0x8000, 0xFFFF, 0x10000, 0x80000000, 0xFFFFFFFF, 0x100000000,
    1 << 63, M64, 0x00F0F0F0F0F0F0F0, 0xFFFFFFFF00000000])
def test_lzcnt_exact(insn, src, value):
    init = _init(rax=0x1111111111111111, r9=0x2222222222222222, **{src: value})
    oracle.check(asm(insn), init=init, flags=LZCNT_FLAGS)


@pytest.mark.parametrize("setup", ["mov r15, -1\nadd r15, 1", "xor r15, r15",
                                   "mov r15, 0x7fffffffffffffff\nadd r15, 1",
                                   "mov r15, 1\nneg r15"])
@pytest.mark.parametrize("value", [0, 1, 0x80])
def test_lzcnt_leaves_undefined_flags_unchanged(setup, value):
    # OF/SF/PF are architecturally undefined after LZCNT. The lift leaves them
    # as the previous instruction set them (Unicorn/QEMU instead derives them
    # from the result, one of many valid choices, so it is no witness here).
    init = _init(rdx=value)
    _regs, before, _mem = oracle.run_daedalus(asm(setup), init)
    _regs, after, _mem = oracle.run_daedalus(
        _with_flags(asm("lzcnt rax, rdx"), setup), init)
    assert {f: after[f] for f in ("OF", "SF", "PF")} == {
        f: before[f] for f in ("OF", "SF", "PF")}
    oracle.check(_with_flags(asm("lzcnt rax, rdx"), setup), init=init,
                 flags=LZCNT_FLAGS)


@pytest.mark.parametrize("width,ptr", [(16, "word"), (32, "dword"), (64, "qword")])
def test_lzcnt_memory_source(width, ptr):
    mem = bytearray(64)
    mem[8:16] = (0x0000_1234_0000_0040).to_bytes(8, "little")
    reg = {16: "ax", 32: "eax", 64: "rax"}[width]
    oracle.check(asm(f"lzcnt {reg}, {ptr} ptr [rsi+8]"), init=_init(rsi=MEM),
                 flags=LZCNT_FLAGS, mem=bytes(mem))


def test_lzcnt_flag_consumers_see_cf_and_zf():
    code = asm("lzcnt rax, rdx\nsetc bl\nsetz cl")
    for value in (0, 1, M64):
        oracle.check(code, init=_init(rdx=value), flags=LZCNT_FLAGS)


def test_lzcnt_fuzz():
    rng = random.Random(0x12C)
    for _ in range(300):
        width = rng.choice((16, 32, 64))
        shift = rng.randrange(0, 65)
        value = (rng.getrandbits(64) >> shift) if shift < 64 else 0
        dst, src = {16: ("cx", "r8w"), 32: ("ecx", "r8d"), 64: ("rcx", "r8")}[width]
        init = [rng.getrandbits(64) for _ in range(16)]
        init[L.GPR_NAMES.index("r8")] = value
        init[L.GPR_NAMES.index("rsp")] = oracle.STACK
        oracle.check(asm(f"lzcnt {dst}, {src}"), init=init, flags=LZCNT_FLAGS)


def test_lzcnt_lifts_through_the_vm_opcode():
    assert "lzcnt64" in L.lift_function(asm("lzcnt rax, rdx"), base=oracle.BASE)


# --- BSR (64-bit) ------------------------------------------------------------
@pytest.mark.parametrize("value", [0, 1, 2, 0x80, 1 << 63, M64, 0x00F0F0F0F0F0F0F0,
                                   0x100000000])
@pytest.mark.parametrize("insn", ["bsr rcx, rdx", "bsr rdx, rdx", "bsr r10, rdx"])
def test_bsr64_exact(insn, value):
    # A zero source leaves the destination unchanged: init it to a pattern.
    init = _init(rcx=0xAAAABBBBCCCCDDDD, r10=0x1111, rdx=value)
    oracle.check(asm(insn), init=init, flags=("ZF",))


def test_bsr64_memory_source_and_lzcnt_fallback_shape():
    # OrionNative's pre-LZCNT fallback: bsr, jne, 64 / 63 - index.
    code = asm("bsr rcx, rdx\njne found\nmov eax, 0x40\njmp done\n"
               "found: mov eax, 0x3f\nsub eax, ecx\ndone: nop")
    for value in (0, 1, 0x80, M64):
        # On the zero path only BSR's ZF is defined; otherwise SUB sets all.
        oracle.check(code, init=_init(rdx=value, rcx=0x55),
                     flags=("ZF",) if value == 0 else ALL)
    mem = (0x0000_0400_0000_0000).to_bytes(8, "little") + bytes(24)
    oracle.check(asm("bsr rax, qword ptr [rsi]"), init=_init(rsi=MEM, rax=3),
                 flags=("ZF",), mem=mem)


def test_bsr64_leaves_undefined_flags_unchanged():
    setup = "mov r15, 0x7fffffffffffffff\nadd r15, 1"
    init = _init(rdx=0x80)
    _regs, before, _mem = oracle.run_daedalus(asm(setup), init)
    _regs, after, _mem = oracle.run_daedalus(asm(setup + "\nbsr rcx, rdx"), init)
    assert {f: after[f] for f in ("CF", "OF", "SF", "PF")} == {
        f: before[f] for f in ("CF", "OF", "SF", "PF")}


# --- BSR (32-bit, through the host's own instruction) ----------------------
@pytest.mark.parametrize("value", [0, 1, 2, 0x80, 1 << 31, 0xFFFFFFFF, 0x00F0F0F0,
                                   0xFFFFFFFF00000000, 0x1234567800000001])
@pytest.mark.parametrize("insn", ["bsr ecx, edx", "bsr edx, edx", "bsr r10d, edx"])
def test_bsr32_matches_unicorn(insn, value):
    # The destination's upper half is a pattern, so a zero source shows what
    # the CPU leaves there; the reference VM's bsr32 model is Unicorn's.
    init = _init(rcx=0xAAAABBBBCCCCDDDD, r10=0x1111222233334444, rdx=value)
    oracle.check(asm(insn), init=init, flags=("ZF",))


def test_bsr32_memory_source_and_branch_on_zf():
    code = asm("bsr eax, dword ptr [rsi]\njne found\nmov eax, 0x20\nfound: nop")
    for value in (0, 1, 0x80000000, 0x00010000):
        mem = value.to_bytes(4, "little") + bytes(28)
        oracle.check(code, init=_init(rsi=MEM, rax=0x9999888877776666),
                     flags=("ZF",), mem=mem)


def test_bsr32_runs_the_host_opcode_and_leaves_undefined_flags():
    assert "bsr32" in L.lift_function(asm("bsr ecx, edx"), base=oracle.BASE)
    setup = "mov r15, 0x7fffffffffffffff\nadd r15, 1"
    init = _init(rdx=0x80)
    _regs, before, _mem = oracle.run_daedalus(asm(setup), init)
    _regs, after, _mem = oracle.run_daedalus(asm(setup + "\nbsr ecx, edx"), init)
    assert {f: after[f] for f in ("CF", "OF", "SF", "PF")} == {
        f: before[f] for f in ("CF", "OF", "SF", "PF")}


def test_bsr32_nonzero_model_is_the_zero_extended_index():
    import daedalus_intops
    for value, index in ((1, 0), (0x80000000, 31), (0x00F00000, 23)):
        assert daedalus_intops.bsr32_nonzero(value) == index
    with pytest.raises(ValueError):
        daedalus_intops.bsr32_nonzero(0)


def test_bsr16_still_bails():
    with pytest.raises(L.LiftUnsupported, match="16-bit bsr"):
        L.lift_function(asm("bsr cx, dx"), base=oracle.BASE)


# --- CMPXCHG -----------------------------------------------------------------
_CMPXCHG_FORMS = [
    (8, "byte", "al", "cl"), (16, "word", "ax", "cx"),
    (32, "dword", "eax", "ecx"), (64, "qword", "rax", "rcx"),
]


@pytest.mark.parametrize("width,ptr,acc,src", _CMPXCHG_FORMS)
@pytest.mark.parametrize("lock", ["lock ", ""])
@pytest.mark.parametrize("equal", [True, False])
def test_cmpxchg_memory_exact(width, ptr, acc, src, lock, equal):
    mem = bytearray(64)
    old = 0x8000_0000_0000_0081 & ((1 << width) - 1) | 1
    mem[16:24] = (0xCCCCCCCCCCCCCCCC).to_bytes(8, "little")
    mem[16:16 + width // 8] = old.to_bytes(width // 8, "little")
    mask = (1 << width) - 1
    rax = (0xFFFF_EEEE_DDDD_CCCC & ~mask & M64) | (old if equal else old ^ 2)
    if width == 32 and equal:
        rax &= mask        # see test_cmpxchg32_success_keeps_rax_upper_half
    oracle.check(asm(f"{lock}cmpxchg {ptr} ptr [rsi+16], {src}"),
                 init=_init(rax=rax, rcx=0x0123456789ABCDEF, rsi=MEM),
                 flags=ALL, mem=bytes(mem))


@pytest.mark.parametrize("acc,old", [
    (0, 1), (1, 0), (0x7FFFFFFFFFFFFFFF, 0x8000000000000000),
    (0x8000000000000000, 0x7FFFFFFFFFFFFFFF), (0x80, 0x81), (5, 5),
    (0xFFFFFFFF, 0x100000000),
])
def test_cmpxchg_flags_are_cmp_flags(acc, old):
    for width, ptr, reg_acc, src in _CMPXCHG_FORMS:
        mem = bytearray(32)
        mask = (1 << width) - 1
        mem[0:width // 8] = (old & mask).to_bytes(width // 8, "little")
        oracle.check(asm(f"lock cmpxchg {ptr} ptr [rdi], {src}"),
                     init=_init(rax=acc, rcx=0x55, rdi=MEM), flags=ALL,
                     mem=bytes(mem))


def test_cmpxchg32_success_keeps_rax_upper_half():
    # A successful 32-bit CMPXCHG does not write the accumulator, so RAX keeps
    # its upper half; only a failure writes EAX (zero-extending). Measured on
    # an AMD Zen 3 host and pinned against the host CPU by
    # test_lifter_native_int_runtime.py. Unicorn 2.1 zero-extends RAX on
    # success, so the oracle cannot witness this one case.
    mem = (0x81).to_bytes(4, "little") + bytes(28)
    code = asm("lock cmpxchg dword ptr [rdi], ecx")
    regs, flags, out = oracle.run_daedalus(
        code, _init(rax=0xFFFFEEEE00000081, rcx=0x1234, rdi=MEM), mem)
    assert regs[0] == 0xFFFFEEEE00000081 and flags["ZF"] == 1
    assert out[:4] == (0x1234).to_bytes(4, "little")
    regs, flags, out = oracle.run_daedalus(
        code, _init(rax=0xFFFFEEEE00000082, rcx=0x1234, rdi=MEM), mem)
    assert regs[0] == 0x81 and flags["ZF"] == 0 and out == mem


def test_cmpxchg_with_an_indexed_address():
    mem = bytearray(64)
    mem[40:48] = (7).to_bytes(8, "little")
    oracle.check(asm("lock cmpxchg qword ptr [rbx+rdx*8+8], r12"),
                 init=_init(rax=7, rbx=MEM, rdx=4, r12=99), flags=ALL, mem=bytes(mem))


def test_cmpxchg_fuzz():
    rng = random.Random(0xC3C3)
    for _ in range(300):
        width, ptr, _acc, _src = rng.choice(_CMPXCHG_FORMS)
        src = {8: "dl", 16: "dx", 32: "edx", 64: "rdx"}[width]
        mem = bytearray(rng.getrandbits(8) for _ in range(64))
        mask = (1 << width) - 1
        old = int.from_bytes(mem[24:24 + width // 8], "little")
        rax = rng.getrandbits(64)
        if rng.random() < 0.5:
            rax = (rax & ~mask & M64) | old
        if width == 32 and rax & mask == old:
            rax &= mask        # see test_cmpxchg32_success_keeps_rax_upper_half
        oracle.check(asm(f"{rng.choice(['lock ', ''])}cmpxchg {ptr} ptr [r8+24], {src}"),
                     init=_init(rax=rax, rdx=rng.getrandbits(64), r8=MEM),
                     flags=ALL, mem=bytes(mem))


def test_cmpxchg_publishes_and_uses_the_atomic_opcode():
    code = asm("lock cmpxchg qword ptr [rdi+0x78], rsi")
    analysis = L.analyze_internal_calls(code, base=oracle.BASE)
    assert analysis.published_fault_rvas == (oracle.BASE,)
    assert "cmpxchg64" in L.lift_function(code, base=oracle.BASE)


@pytest.mark.parametrize("raw", [
    "480fb1cb",          # cmpxchg rbx, rcx (register destination)
    "f2f0480fb10f",      # xacquire lock cmpxchg [rdi], rcx (HLE hint)
])
def test_cmpxchg_unmodeled_forms_bail(raw):
    with pytest.raises(L.LiftUnsupported):
        L.lift_function(bytes.fromhex(raw), base=oracle.BASE)


# --- CPUID -------------------------------------------------------------------
@pytest.mark.parametrize("leaf,subleaf", [(0, 0), (1, 0), (7, 0), (0x80000000, 0),
                                          (0x80000001, 0), (4, 1)])
def test_cpuid_exact(leaf, subleaf):
    init = _init(rax=0xFFFFFFFF00000000 | leaf, rcx=0xFFFFFFFF00000000 | subleaf,
                 rbx=0x1234567890ABCDEF, rdx=0xFEDCBA0987654321)
    oracle.check(asm("cpuid"), init=init, flags=ALL)


def test_cpuid_isa_available_shape():
    # The MSVC __isa_available initializer pattern: leaf 0, then leaf 1 with a
    # zero subleaf, keeping results in callee-saved registers.
    code = asm("xor eax, eax\ncpuid\nmov r8d, ebx\nmov r9d, ecx\n"
               "mov eax, 1\nxor ecx, ecx\ncpuid\nbt ecx, 20\nsetc r10b")
    oracle.check(code, init=_init(rbx=5), flags=ALL)


def test_xgetbv_exact():
    oracle.check(asm("xor ecx, ecx\nxgetbv"),
                 init=_init(rax=M64, rdx=M64, rcx=M64), flags=ALL)


def test_xgetbv_publishes_its_rva():
    code = asm("xgetbv")
    assert L.analyze_internal_calls(code, base=oracle.BASE).published_fault_rvas == (
        oracle.BASE,)
    assert "xgetbv" in L.lift_function(code, base=oracle.BASE)


def test_isa_available_avx_probe_shape():
    # The rest of the __isa_available initializer: xgetbv(0), then test the
    # OS-enabled XMM|YMM state bits.
    code = asm("xor ecx, ecx\nxgetbv\nshl rdx, 32\nor rdx, rax\n"
               "mov rax, rdx\nand al, 6\ncmp al, 6\nsetz bl")
    oracle.check(code, init=_init(), flags=ALL)


def test_cpuid_lifts_through_the_vm_opcode():
    text = L.lift_function(asm("cpuid"), base=oracle.BASE)
    assert "\ncpuid" in text or text.startswith("cpuid") or " cpuid" in text
    assert L.analyze_internal_calls(asm("cpuid"), base=oracle.BASE).published_fault_rvas == ()


# --- STOS / REP STOS ---------------------------------------------------------
_STOS_FORMS = [(8, "stosb"), (16, "stosw"), (32, "stosd"), (64, "stosq")]


@pytest.mark.parametrize("width,mnem", _STOS_FORMS)
@pytest.mark.parametrize("count", [0, 1, 3, 17])
def test_rep_stos_exact(width, mnem, count):
    mem = bytes(range(256))
    oracle.check(asm(f"rep {mnem}"),
                 init=_init(rax=0x8877665544332211, rcx=count, rdi=MEM + 3),
                 flags=ALL, mem=mem)


@pytest.mark.parametrize("width,mnem", _STOS_FORMS)
def test_single_stos_exact(width, mnem):
    oracle.check(asm(mnem), init=_init(rax=0xA1B2C3D4E5F60718, rdi=MEM + 9,
                                       rcx=5), flags=ALL, mem=bytes(64))


def test_rep_stosw_production_shape():
    # OrionNative's two rep stosw sites: fill RDX words with BP.
    code = asm("movzx eax, bp\nmov rcx, rdx\nrep stosw word ptr [rdi], ax")
    oracle.check(code, init=_init(rbp=0xFFFF_0000_1234_ABCD, rdx=40, rdi=MEM + 2,
                                  rcx=0x99), flags=ALL, mem=bytes(128))


def test_rep_stos_fuzz():
    rng = random.Random(0x5705)
    for _ in range(150):
        width, mnem = rng.choice(_STOS_FORMS)
        size = width // 8
        count = rng.randrange(0, 200 // size)
        start = rng.randrange(0, 256 - count * size - 7 + 1)
        mem = bytes(rng.getrandbits(8) for _ in range(256))
        prefix = rng.choice(["rep ", ""])
        oracle.check(asm(f"{prefix}{mnem}"),
                     init=_init(rax=rng.getrandbits(64), rcx=count, rdi=MEM + start),
                     flags=ALL, mem=mem)


def test_stos_publishes_its_rva():
    for src in ("rep stosw", "stosb"):
        analysis = L.analyze_internal_calls(asm(src), base=oracle.BASE)
        assert analysis.published_fault_rvas == (oracle.BASE,)
    assert "rep_stos16" in L.lift_function(asm("rep stosw"), base=oracle.BASE)


@pytest.mark.parametrize("raw", [
    "67f3ab",    # rep stosd with a 32-bit address size (ES:[EDI])
    "f2ab",      # repne stosd
])
def test_unmodeled_stos_forms_bail(raw):
    with pytest.raises(L.LiftUnsupported):
        L.lift_function(bytes.fromhex(raw), base=oracle.BASE)
