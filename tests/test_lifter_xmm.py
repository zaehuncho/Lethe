"""Legacy XMM data-movement lifting, differential-checked against Unicorn."""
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
pytest.importorskip("keystone")
pytest.importorskip("unicorn")

import daedalus_asm  # noqa: E402
import oracle  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from daedalus_ref import DaedalusError, RefVM  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)


def _asm(source: str, addr: int = oracle.BASE) -> bytes:
    encoded, _ = _KS.asm(source, addr=addr)
    return bytes(encoded)


def _gprs(**values: int) -> list[int]:
    result = [0] * 16
    for name, value in values.items():
        result[lifter.GPR_NAMES.index(name)] = value
    return result


def _xmms(**values: int) -> list[int]:
    result = [0] * 16
    for name, value in values.items():
        result[lifter.XMM_NAMES.index(name)] = value
    return result


def _memory(seed: int = 0, size: int = 256) -> bytearray:
    return bytearray((index * 29 + seed) & 0xFF for index in range(size))


@pytest.mark.parametrize(
    "instruction",
    [
        "movaps xmm0, xmm15",
        "movups xmm15, xmm0",
        "movdqa xmm7, xmm8",
        "movdqu xmm8, xmm7",
    ],
)
def test_full_register_moves_match_unicorn(instruction: str) -> None:
    initial = [
        ((index + 1) << 120) | (0x0102030405060708 * (index + 1))
        for index in range(16)
    ]
    oracle.check_xmm(_asm(instruction), xmm_init=initial)


@pytest.mark.parametrize("instruction", ["pxor", "xorps", "xorpd"])
def test_register_xor_and_self_zeroing_match_unicorn(instruction: str) -> None:
    oracle.check_xmm(
        _asm(f"{instruction} xmm0, xmm15; {instruction} xmm15, xmm15"),
        xmm_init=_xmms(
            xmm0=0xFFEEDDCCBBAA99887766554433221100,
            xmm15=0x0123456789ABCDEFFEDCBA9876543210,
        ),
    )


def test_movsd_register_copies_low_lane_and_preserves_high_lane() -> None:
    oracle.check_xmm(
        _asm("movsd xmm3, xmm4; movsd xmm4, xmm4"),
        xmm_init=_xmms(
            xmm3=0x00112233445566778899AABBCCDDEEFF,
            xmm4=0xFFEEDDCCBBAA99887766554433221100,
        ),
    )


def test_xmm_operations_do_not_disturb_integer_flags() -> None:
    oracle.check_xmm(
        _asm("cmp rax, rbx; xorps xmm0, xmm0; movaps xmm1, xmm0; movsd xmm2, xmm1"),
        init=_gprs(rax=1, rbx=2),
        xmm_init=_xmms(xmm2=(1 << 128) - 1),
    )


@pytest.mark.parametrize(
    ("instruction", "gprs", "xmms"),
    [
        ("movd xmm0, eax", _gprs(rax=0xFFEEDDCC89ABCDEF), _xmms(xmm0=(1 << 128) - 1)),
        ("movd r15d, xmm14", _gprs(r15=(1 << 64) - 1), _xmms(xmm14=0xFFEEDDCCBBAA99887766554489ABCDEF)),
        ("movq xmm15, rax", _gprs(rax=0xFFEEDDCC89ABCDEF), _xmms(xmm15=(1 << 128) - 1)),
        ("movq r15, xmm14", _gprs(r15=0x1111111111111111), _xmms(xmm14=0xFFEEDDCCBBAA99887766554433221100)),
        ("movq xmm0, xmm15", _gprs(), _xmms(xmm0=(1 << 128) - 1, xmm15=0xFFEEDDCCBBAA99887766554433221100)),
    ],
)
def test_movd_movq_gpr_and_register_transfers_match_unicorn(
    instruction: str, gprs: list[int], xmms: list[int]
) -> None:
    oracle.check_xmm(_asm(instruction), init=gprs, xmm_init=xmms)


def test_deterministic_register_sequence_fuzz_matches_unicorn() -> None:
    rng = random.Random(0x584D4D12)
    moves = ("movaps", "movups", "movdqa", "movdqu", "movsd")
    xors = ("pxor", "xorps", "xorpd")
    for _ in range(96):
        lines = []
        for _ in range(rng.randint(1, 12)):
            destination = rng.randrange(16)
            source = rng.randrange(16)
            operation = rng.choice(moves + xors)
            lines.append(f"{operation} xmm{destination}, xmm{source}")
        initial = [rng.getrandbits(128) for _ in range(16)]
        oracle.check_xmm(_asm("; ".join(lines)), xmm_init=initial)


@pytest.mark.parametrize(
    "instruction",
    [
        "movd xmm0, dword ptr [rax + 3]",
        "movd dword ptr [rax + 7], xmm15",
        "movq xmm15, qword ptr [rax + 5]",
        "movq qword ptr [rax + 9], xmm0",
        "movsd xmm15, qword ptr [rax + 5]",
        "movsd qword ptr [rax + 9], xmm0",
        "movups xmm0, xmmword ptr [rax + 1]",
        "movups xmmword ptr [rax + 3], xmm15",
        "movdqu xmm15, xmmword ptr [rax + 5]",
        "movdqu xmmword ptr [rax + 7], xmm0",
        "movaps xmm0, xmmword ptr [rax]",
        "movaps xmmword ptr [rax + 16], xmm15",
        "movdqa xmm15, xmmword ptr [rax + 32]",
        "movdqa xmmword ptr [rax + 48], xmm0",
    ],
)
def test_exact_memory_transfer_forms_match_unicorn(instruction: str) -> None:
    oracle.check_xmm(
        _asm(instruction),
        init=_gprs(rax=oracle.MEM_BASE),
        xmm_init=_xmms(
            xmm0=0x00112233445566778899AABBCCDDEEFF,
            xmm15=0xFFEEDDCCBBAA99887766554433221100,
        ),
        mem=_memory(7),
    )


@pytest.mark.parametrize("mnemonic", ["movups", "movdqu"])
@pytest.mark.parametrize("store", [False, True], ids=["load", "store"])
def test_randomized_unaligned_128_bit_transfers_match_unicorn(
    mnemonic: str, store: bool
) -> None:
    rng = random.Random(0x584D4D1300 + store + (mnemonic == "movdqu") * 2)
    for _ in range(48):
        offset = rng.randrange(1, 224)
        destination = rng.randrange(16)
        source = rng.randrange(16)
        memory = bytearray(rng.getrandbits(8) for _ in range(256))
        xmms = [rng.getrandbits(128) for _ in range(16)]
        instruction = (
            f"{mnemonic} xmmword ptr [rax + {offset}], xmm{source}"
            if store else
            f"{mnemonic} xmm{destination}, xmmword ptr [rax + {offset}]"
        )
        oracle.check_xmm(
            _asm(instruction), init=_gprs(rax=oracle.MEM_BASE),
            xmm_init=xmms, mem=memory,
        )


@pytest.mark.parametrize("mnemonic", ["movaps", "movdqa"])
@pytest.mark.parametrize("store", [False, True], ids=["load", "store"])
def test_randomized_aligned_128_bit_transfers_match_unicorn(
    mnemonic: str, store: bool
) -> None:
    rng = random.Random(0x584D4D1380 + store + (mnemonic == "movdqa") * 2)
    for _ in range(48):
        offset = rng.randrange(0, 15) * 16
        destination = rng.randrange(16)
        source = rng.randrange(16)
        memory = bytearray(rng.getrandbits(8) for _ in range(256))
        xmms = [rng.getrandbits(128) for _ in range(16)]
        instruction = (
            f"{mnemonic} xmmword ptr [rax + {offset}], xmm{source}"
            if store else
            f"{mnemonic} xmm{destination}, xmmword ptr [rax + {offset}]"
        )
        oracle.check_xmm(
            _asm(instruction), init=_gprs(rax=oracle.MEM_BASE),
            xmm_init=xmms, mem=memory,
        )


@pytest.mark.parametrize("mnemonic,width", [("movd", 4), ("movq", 8), ("movsd", 8)])
@pytest.mark.parametrize("store", [False, True], ids=["load", "store"])
def test_randomized_scalar_xmm_memory_transfers_match_unicorn(
    mnemonic: str, width: int, store: bool
) -> None:
    rng = random.Random(0x584D4D1340 + width + store + (mnemonic == "movsd") * 16)
    pointer = "dword" if width == 4 else "qword"
    for _ in range(48):
        base_offset = rng.randrange(0, 32)
        index = rng.randrange(0, 32)
        displacement = rng.randrange(0, 32)
        memory = bytearray(rng.getrandbits(8) for _ in range(256))
        xmms = [rng.getrandbits(128) for _ in range(16)]
        xmm = rng.randrange(16)
        instruction = (
            f"{mnemonic} {pointer} ptr [rax + rcx*4 + {displacement}], xmm{xmm}"
            if store else
            f"{mnemonic} xmm{xmm}, {pointer} ptr [rax + rcx*4 + {displacement}]"
        )
        oracle.check_xmm(
            _asm(instruction),
            init=_gprs(rax=oracle.MEM_BASE + base_offset, rcx=index),
            xmm_init=xmms,
            mem=memory,
        )


def test_movsd_load_zeroes_high_lane_and_store_writes_only_eight_bytes() -> None:
    oracle.check_xmm(
        _asm("movsd xmm3, qword ptr [rax]; movsd qword ptr [rax + 16], xmm4; "
             "movsd xmm4, xmm3"),
        init=_gprs(rax=oracle.MEM_BASE),
        xmm_init=_xmms(xmm3=(1 << 128) - 1,
                       xmm4=0xFFEEDDCCBBAA99887766554433221100),
        mem=_memory(3),
    )


def test_rip_relative_movsd_load_rebases_through_image_base() -> None:
    code_rva = 0x1000
    data_rva = 0x3000
    runtime_image_base = 0x180000000
    probe = _asm("movsd xmm1, qword ptr [rip]")
    displacement = data_rva - (code_rva + len(probe))
    oracle.check_xmm(
        _asm(f"movsd xmm1, qword ptr [rip + {displacement}]", addr=code_rva),
        xmm_init=_xmms(xmm1=(1 << 128) - 1),
        mem=bytes.fromhex("1122334455667788"),
        mem_base=runtime_image_base + data_rva,
        lift_base=code_rva,
        image_base=runtime_image_base,
        code_base=runtime_image_base + code_rva,
    )


@pytest.mark.parametrize(
    "code",
    [
        bytes.fromhex("a5"),            # movsd (string): dword [rdi] <- [rsi]
        bytes.fromhex("f3a5"),          # rep movsd
        bytes.fromhex("64f20f1000"),    # movsd xmm0,qword ptr fs:[rax]
        bytes.fromhex("67f20f1000"),    # movsd xmm0,qword ptr [eax]
    ],
)
def test_unmodeled_movsd_forms_fail_closed(code: bytes) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(code)


_BYTE_SHIFT_INIT = [
    ((index * 0x9E3779B97F4A7C15) << 64 | (index + 1) * 0xC2B2AE3D27D4EB4F)
    & ((1 << 128) - 1)
    for index in range(16)
]


@pytest.mark.parametrize("mnemonic", ["psrldq", "pslldq"])
@pytest.mark.parametrize("count", [*range(18), 0x7F, 0xFF])
def test_byte_shifts_match_unicorn_for_every_count(mnemonic: str, count: int) -> None:
    oracle.check_xmm(
        _asm(f"{mnemonic} xmm{count % 16}, {count}"), xmm_init=_BYTE_SHIFT_INIT)


def test_byte_shift_sequence_matches_unicorn() -> None:
    oracle.check_xmm(
        _asm("psrldq xmm0, 3; pslldq xmm0, 9; psrldq xmm15, 8; "
             "pslldq xmm7, 1; psrldq xmm7, 15"),
        xmm_init=_BYTE_SHIFT_INIT,
    )


def _int32_pairs() -> list[tuple[int, int]]:
    edges = {0, 1, -1, 2, -2, 3, 0x7FFFFFFF, -0x80000000, -0x7FFFFFFF}
    for bit in range(31):
        edges.update({1 << bit, -(1 << bit), (1 << bit) - 1, -(1 << bit) + 1,
                      (1 << bit) + 1, -(1 << bit) - 1})
    values = sorted(edges)
    pairs = list(zip(values, reversed(values)))
    rng = random.Random(0xC7D02FD)
    pairs += [(rng.randrange(-1 << 31, 1 << 31), rng.randrange(-1 << 31, 1 << 31))
              for _ in range(64)]
    return pairs


def _pack_int32_pair(low: int, high: int) -> int:
    return ((high & 0xFFFFFFFF) << 32) | (low & 0xFFFFFFFF)


@pytest.mark.parametrize("pair", _int32_pairs(), ids=lambda pair: f"{pair[0]}_{pair[1]}")
def test_cvtdq2pd_register_matches_unicorn(pair: tuple[int, int]) -> None:
    source = (0xA5A5A5A5DEADBEEF << 64) | _pack_int32_pair(*pair)
    oracle.check_xmm(
        _asm("cvtdq2pd xmm9, xmm2; cvtdq2pd xmm2, xmm2"),
        xmm_init=_xmms(xmm2=source, xmm9=(1 << 128) - 1),
    )


def test_cvtdq2pd_results_are_the_exact_doubles() -> None:
    # Independent of Unicorn: the lifted program's result equals struct's
    # IEEE-754 encoding for every edge pair.
    for low, high in _int32_pairs():
        expected = (
            struct.unpack("<Q", struct.pack("<d", float(high)))[0] << 64
            | struct.unpack("<Q", struct.pack("<d", float(low)))[0]
        )
        _regs, _flags, _memory_out, xmms = oracle.run_daedalus_xmm(
            _asm("cvtdq2pd xmm4, xmm4"),
            xmm_init=_xmms(xmm4=_pack_int32_pair(low, high)),
        )
        assert xmms[lifter.XMM_NAMES.index("xmm4")] == expected, (low, high)


def test_cvtdq2pd_memory_source_matches_unicorn() -> None:
    rng = random.Random(0xC7D02FD + 1)
    for _ in range(32):
        memory = bytearray(rng.getrandbits(8) for _ in range(256))
        displacement = rng.randrange(0, 64)
        index = rng.randrange(0, 32)
        oracle.check_xmm(
            _asm(f"cvtdq2pd xmm{rng.randrange(16)}, "
                 f"qword ptr [rax + rcx*4 + {displacement}]"),
            init=_gprs(rax=oracle.MEM_BASE, rcx=index),
            xmm_init=[rng.getrandbits(128) for _ in range(16)],
            mem=memory,
        )


@pytest.mark.parametrize(
    "instruction",
    [
        "vpsrldq xmm0, xmm1, 4",
        "vpslldq xmm0, xmm1, 4",
        "vcvtdq2pd xmm0, xmm1",
        "vcvtdq2pd ymm0, xmm1",
        "psrlq xmm0, 4",
        "psrlw xmm0, xmm1",
        "cvtdq2ps xmm0, xmm1",
    ],
)
def test_neighbouring_shift_and_convert_forms_fail_closed(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


_MASK64 = (1 << 64) - 1
_LOGICAL = {
    "pxor": "xor", "xorps": "xor", "xorpd": "xor",
    "pand": "and", "andps": "and", "andpd": "and",
    "por": "or", "orps": "or", "orpd": "or",
    "pandn": "andn", "andnps": "andn", "andnpd": "andn",
}
_UNPACK = {"unpcklpd": False, "punpcklqdq": False,
           "unpckhpd": True, "punpckhqdq": True}
_QWORD_ARITH = {"paddq": 1, "psubq": -1}
_BINARY_128 = [*_LOGICAL, *_UNPACK, *_QWORD_ARITH]


def _expected_128(mnemonic: str, destination: int, source: int) -> int:
    """What `mnemonic dst, src` leaves in dst, from the instruction's
    definition and not from either engine."""
    if mnemonic in _UNPACK:
        if _UNPACK[mnemonic]:
            return (destination >> 64) | ((source >> 64) << 64)
        return (destination & _MASK64) | ((source & _MASK64) << 64)
    if mnemonic in _QWORD_ARITH:
        # Each qword lane wraps on its own: no carry crosses into the next.
        sign = _QWORD_ARITH[mnemonic]
        lanes = [((destination >> shift) + sign * (source >> shift)) & _MASK64
                 for shift in (0, 64)]
        return lanes[0] | (lanes[1] << 64)
    operation = _LOGICAL[mnemonic]
    full = (1 << 128) - 1
    return {"xor": destination ^ source, "and": destination & source,
            "or": destination | source,
            "andn": (destination ^ full) & source}[operation]


@pytest.mark.parametrize("mnemonic", _BINARY_128)
def test_logical_and_unpack_register_forms_match_unicorn_and_the_definition(
        mnemonic: str) -> None:
    rng = random.Random(0xA11D + _BINARY_128.index(mnemonic))
    for destination, source in ((0, 1), (15, 8), (9, 2), (6, 6), (13, 13)):
        xmms = [rng.getrandbits(128) for _ in range(16)]
        code = _asm(f"{mnemonic} xmm{destination}, xmm{source}")
        _unicorn, (_regs, _flags, after) = oracle.check_xmm(code, xmm_init=xmms)
        expected = list(xmms)
        expected[destination] = _expected_128(
            mnemonic, xmms[destination], xmms[source])
        assert after == expected


@pytest.mark.parametrize("mnemonic", _BINARY_128)
def test_logical_and_unpack_aligned_memory_forms_match_unicorn_and_the_definition(
        mnemonic: str) -> None:
    rng = random.Random(0xA11E + _BINARY_128.index(mnemonic))
    for _ in range(12):
        offset = rng.randrange(0, 15) * 16
        destination = rng.randrange(16)
        memory = bytearray(rng.getrandbits(8) for _ in range(256))
        xmms = [rng.getrandbits(128) for _ in range(16)]
        code = _asm(f"{mnemonic} xmm{destination}, xmmword ptr [rax + {offset}]")
        _unicorn, (_regs, _flags, after) = oracle.check_xmm(
            code, init=_gprs(rax=oracle.MEM_BASE), xmm_init=xmms, mem=memory)
        expected = list(xmms)
        expected[destination] = _expected_128(
            mnemonic, xmms[destination],
            int.from_bytes(memory[offset:offset + 16], "little"))
        assert after == expected


def test_logical_and_unpack_sequence_keeps_integer_flags_and_matches_unicorn() -> None:
    rng = random.Random(0xA11F)
    for _ in range(40):
        lines = ["cmp rax, rbx"]
        for _ in range(8):
            mnemonic = rng.choice(_BINARY_128)
            destination = rng.randrange(16)
            if rng.random() < 0.3:
                lines.append(f"{mnemonic} xmm{destination}, "
                             f"xmmword ptr [rcx + {rng.randrange(0, 15) * 16}]")
            else:
                lines.append(f"{mnemonic} xmm{destination}, xmm{rng.randrange(16)}")
        oracle.check_xmm(
            _asm("; ".join(lines)),
            init=_gprs(rax=rng.getrandbits(64), rbx=rng.getrandbits(64),
                       rcx=oracle.MEM_BASE),
            xmm_init=[rng.getrandbits(128) for _ in range(16)],
            mem=bytearray(rng.getrandbits(8) for _ in range(256)))


@pytest.mark.parametrize("mnemonic", _BINARY_128)
def test_logical_and_unpack_unaligned_memory_faults_and_writes_nothing(
        mnemonic: str) -> None:
    # The legacy encodings raise #GP on an unaligned 128-bit operand.
    assembly = lifter.lift_function(_asm(f"{mnemonic} xmm15, xmmword ptr [rax + 8]"))
    assert assembly.count("load128a") == 1
    memory = bytes.fromhex("a5" * 32)
    vm = _vm_for(assembly, memory)
    vm.locals[0:8] = oracle.MEM_BASE.to_bytes(8, "little")
    offset = lifter.XMM_OFF[lifter.Register.XMM15]
    original = 0x00112233445566778899AABBCCDDEEFF
    vm.locals[offset:offset + 16] = original.to_bytes(16, "little")
    with pytest.raises(DaedalusError, match="aligned 128-bit .* is unaligned"):
        vm.run()
    assert bytes(vm.mem) == memory
    assert int.from_bytes(vm.locals[offset:offset + 16], "little") == original


@pytest.mark.parametrize("mnemonic", ["andps", "xorps", "unpcklpd", "pandn"])
def test_rip_relative_logical_operand_rebases_through_image_base(mnemonic: str) -> None:
    code_rva = 0x1000
    data_rva = 0x3000
    runtime_image_base = 0x180000000
    probe = _asm(f"{mnemonic} xmm7, xmmword ptr [rip]")
    displacement = data_rva - (code_rva + len(probe))
    code = _asm(f"{mnemonic} xmm7, xmmword ptr [rip + {displacement}]", addr=code_rva)
    data = bytes.fromhex("7fffffffffffffff7fffffffffffffff")     # the fabs mask
    value = 0xC0091EB851EB851FBFF0000000000000
    _unicorn, (_regs, _flags, after) = oracle.check_xmm(
        code, xmm_init=_xmms(xmm7=value), mem=data,
        mem_base=runtime_image_base + data_rva, lift_base=code_rva,
        image_base=runtime_image_base, code_base=runtime_image_base + code_rva)
    assert after[7] == _expected_128(mnemonic, value, int.from_bytes(data, "little"))


@pytest.mark.parametrize(
    "instruction",
    [
        # MMX registers share these mnemonics.
        "pand mm0, mm1", "pxor mm0, mm1", "por mm0, qword ptr [rax]",
        "pandn mm0, mm1",
        # VEX forms have three operands and zero the upper bits.
        "vandps xmm0, xmm1, xmm2", "vpand xmm0, xmm1, xmm2",
        "vunpcklpd xmm0, xmm1, xmm2", "vpunpcklqdq xmm0, xmm1, xmm2",
        "vandps ymm0, ymm1, ymm2",
        # Narrower unpacks interleave more than two elements.
        "unpcklps xmm0, xmm1", "unpckhps xmm0, xmm1", "punpckldq xmm0, xmm1",
        "punpcklbw xmm0, xmm1", "punpckhwd xmm0, xmm1",
        # Neighbours that are not bitwise or qword arithmetic.
        "paddd xmm0, xmm1", "psubd xmm0, xmm1", "paddq mm0, mm1",
        "vpaddq xmm0, xmm1, xmm2", "pcmpeqd xmm0, xmm1", "shufpd xmm0, xmm1, 1",
        "movlhps xmm0, xmm1",
    ],
)
def test_neighbours_of_the_logical_and_unpack_forms_fail_closed(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


def test_address_size_overridden_logical_operand_fails_closed() -> None:
    with pytest.raises(lifter.LiftUnsupported, match="64-bit GPR"):
        lifter.lift_function(bytes.fromhex("670f5400"))   # andps xmm0,[eax]


def _vm_for(assembly: str, memory: bytes) -> RefVM:
    blob = daedalus_asm.assemble(assembly)
    data_size = struct.unpack_from("<H", blob, 0)[0]
    return RefVM(
        blob[2 + data_size:], blob[2:2 + data_size],
        mem=memory, mem_base=oracle.MEM_BASE,
    )


def test_unaligned_128_store_uses_one_atomic_vm_store_operation() -> None:
    assembly = lifter.lift_function(_asm("movdqu xmmword ptr [rax + 1], xmm15"))
    assert assembly.count("store128") == 1
    memory = bytes.fromhex("a5" * 16)
    vm = _vm_for(assembly, memory)
    vm.locals[0:8] = oracle.MEM_BASE.to_bytes(8, "little")
    xmm = 0x00112233445566778899AABBCCDDEEFF
    offset = lifter.XMM_OFF[lifter.Register.XMM15]
    vm.locals[offset:offset + 16] = xmm.to_bytes(16, "little")
    with pytest.raises(DaedalusError, match="mem OOB"):
        vm.run()
    assert bytes(vm.mem) == memory


@pytest.mark.parametrize("mnemonic", ["movaps", "movdqa"])
@pytest.mark.parametrize("store", [False, True], ids=["load", "store"])
def test_aligned_128_transfer_fault_preserves_memory_and_xmm(
    mnemonic: str, store: bool
) -> None:
    instruction = (
        f"{mnemonic} xmmword ptr [rax + 1], xmm15"
        if store else f"{mnemonic} xmm15, xmmword ptr [rax + 1]"
    )
    assembly = lifter.lift_function(_asm(instruction))
    assert assembly.count("store128a" if store else "load128a") == 1
    memory = bytearray.fromhex("a5" * 32)
    vm = _vm_for(assembly, bytes(memory))
    vm.locals[0:8] = oracle.MEM_BASE.to_bytes(8, "little")
    offset = lifter.XMM_OFF[lifter.Register.XMM15]
    original = 0x00112233445566778899AABBCCDDEEFF
    vm.locals[offset:offset + 16] = original.to_bytes(16, "little")
    with pytest.raises(DaedalusError, match="aligned 128-bit .* is unaligned"):
        vm.run()
    assert bytes(vm.mem) == bytes(memory)
    assert int.from_bytes(vm.locals[offset:offset + 16], "little") == original


@pytest.mark.parametrize("mnemonic", ["movaps", "movdqa", "movups", "movdqu"])
def test_rip_relative_128_bit_transfer_rebases_through_image_base(mnemonic: str) -> None:
    code_rva = 0x1000
    data_rva = 0x3000
    runtime_image_base = 0x180000000
    probe = _asm(f"{mnemonic} xmm7, xmmword ptr [rip]")
    displacement = data_rva - (code_rva + len(probe))
    code = _asm(
        f"{mnemonic} xmm7, xmmword ptr [rip + {displacement}]", addr=code_rva
    )
    # RIP-relative images are 16-byte aligned in this fixture, so aligned forms
    # take their successful architectural path.
    data = bytes.fromhex("00112233445566778899aabbccddeeff")
    oracle.check_xmm(
        code,
        xmm_init=_xmms(xmm7=(1 << 128) - 1),
        mem=data,
        mem_base=runtime_image_base + data_rva,
        lift_base=code_rva,
        image_base=runtime_image_base,
        code_base=runtime_image_base + code_rva,
    )


@pytest.mark.parametrize(
    "instruction",
    [
        "movd xmm0, dword ptr fs:[rax]",
        "movq xmm0, qword ptr fs:[rax]",
        "movups xmm0, xmmword ptr fs:[rax]",
        "movdqu xmmword ptr fs:[rax], xmm0",
        "movaps xmm0, xmmword ptr fs:[rax]",
        "pxor xmm0, xmmword ptr fs:[rax]",
        "andps xmm0, xmmword ptr fs:[rax]",
        "unpcklpd xmm0, xmmword ptr fs:[rax]",
    ],
)
def test_unmodeled_xmm_memory_operands_fail_closed(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


@pytest.mark.parametrize(
    "code",
    [
        bytes.fromhex("67660f6e00"),  # movd xmm0,dword ptr [eax]
        bytes.fromhex("67f30f7e00"),  # movq xmm0,qword ptr [eax]
        bytes.fromhex("670f1000"),    # movups xmm0,xmmword ptr [eax]
        bytes.fromhex("67f30f6f00"),  # movdqu xmm0,xmmword ptr [eax]
        bytes.fromhex("670f2800"),    # movaps xmm0,xmmword ptr [eax]
        bytes.fromhex("67660f6f00"),  # movdqa xmm0,xmmword ptr [eax]
    ],
)
def test_address_size_overridden_xmm_memory_fails_closed(code: bytes) -> None:
    with pytest.raises(lifter.LiftUnsupported, match="64-bit GPR"):
        lifter.lift_function(code)


@pytest.mark.parametrize(
    "instruction",
    [
        "vmovaps xmm0, xmm1",
        "vmovdqa xmm0, xmm1",
        "vpxor xmm0, xmm1, xmm2",
        "vxorps xmm0, xmm1, xmm2",
        "vmovaps ymm0, ymm1",
    ],
)
def test_vex_and_ymm_forms_fail_closed(instruction: str) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))


@pytest.mark.parametrize(
    "code",
    [
        bytes.fromhex("62f17c4828c1"),  # vmovaps zmm0,zmm1
        bytes.fromhex("62f17548efc2"),  # vpxord zmm0,zmm1,zmm2
    ],
)
def test_evex_and_zmm_forms_fail_closed(code: bytes) -> None:
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(code)


@pytest.mark.parametrize(
    "instruction",
    ["addps xmm0, xmm1", "mulss xmm0, xmm1", "divpd xmm0, xmm1"],
)
def test_simd_fp_arithmetic_fails_closed(instruction: str) -> None:
    # Scalar-double arithmetic lifts (tests/test_lifter_fp_scalar.py, which
    # also holds the full refused list); scalar single and packed do not.
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(_asm(instruction))
