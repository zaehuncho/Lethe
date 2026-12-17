"""Lifting the single-precision moves and conversions and PTEST:
CVTSD2SS and CVTPD2PS (through the host-executed f64tof32 opcode), MOVSS and
PTEST (integer VM operations only).

Unicorn proves operand routing, lane handling, memory forms and flags. It
does not apply FTZ to these conversions (a real CPU does), so it is compared
in the modes without FTZ only; the FTZ results come from daedalus_fp, which
tests/test_fp64_hardware.py holds to the live CPU, and the native
interpreter's f64tof32 is compared with the CPU over the whole narrowing
corpus in tests/test_lifter_native_fp_runtime.py.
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
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("unicorn")

import daedalus_fp as fp  # noqa: E402
import fp64_corpus as corpus  # noqa: E402
import oracle  # noqa: E402
import x64_lifter as lifter  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
MASK128 = (1 << 128) - 1
# nearest; up + DAZ; down; zero + DAZ; nearest with sticky flags set (no FTZ)
UNICORN_MODES = (0x1F80, 0x5FC0, 0x3F80, 0x7FC0, 0x1FBF)
FTZ_MODES = (0x9F80, 0xFFC0, 0xBF80)

# Doubles at the float32 boundaries: exact, halfway, overflow (and just below
# it, where rounding up overflows), the normal/denormal edge, the denormal
# range, below the smallest denormal, double denormals, zeros, infinities and
# NaNs.
_DOUBLES = (
    0x3FF0000000000000, 0xC00921FB54442D18, 0x3FF0000010000000,
    0x3FF0000030000000, 0x47EFFFFFE0000000, 0x47EFFFFFF0000000,
    0xC7F0000000000000, 0x3810000000000000, 0x380FFFFFFFFFFFFF,
    0x37F0000000000000, 0x36A0000000000000, 0x3690000000000000,
    0x0000000000000001, 0x800FFFFFFFFFFFFF, 0x0000000000000000,
    0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
    0x7FF8000000000000, 0x7FF4000000000001, 0xFFF0000020000000,
)


def _asm(source: str) -> bytes:
    encoded, _ = _KS.asm(source, addr=oracle.BASE)
    return bytes(encoded)


def _gprs(**values: int) -> list[int]:
    result = [0] * 16
    for name, value in values.items():
        result[lifter.GPR_NAMES.index(name)] = value
    result[lifter.GPR_NAMES.index("rsp")] = oracle.STACK
    return result


def _lane_flags(values, mxcsr):
    flags = 0
    for value in values:
        flags |= fp.compute("cvtsd2ss", 0, value, mxcsr)[1]
    return flags


# --- CVTSD2SS ------------------------------------------------------------------

@pytest.mark.parametrize("mxcsr", UNICORN_MODES)
def test_cvtsd2ss_register_form_matches_unicorn_and_the_model(mxcsr: int) -> None:
    code = _asm("cvtsd2ss xmm3, xmm9")
    assert "f64tof32" in lifter.lift_function(code)
    rng = random.Random(mxcsr)
    for value in _DOUBLES:
        xmm = [rng.getrandbits(128) for _ in range(16)]
        xmm[9] = value | (rng.getrandbits(64) << 64)
        single, flags = fp.compute("cvtsd2ss", 0, value, mxcsr)
        _u, (_r, _f, out), _m = oracle.check_fp(
            code, xmm_init=xmm, mxcsr=mxcsr, expect_mxcsr=mxcsr | flags)
        assert out[3] == (xmm[3] & ~MASK32 & MASK128) | single


@pytest.mark.parametrize("mxcsr", FTZ_MODES)
def test_cvtsd2ss_under_ftz_gives_the_hardware_checked_model(mxcsr: int) -> None:
    code = _asm("cvtsd2ss xmm3, xmm9")
    for value in _DOUBLES:
        xmm = [0] * 16
        xmm[9] = value
        xmm[3] = 0x1111222233334444_5555666677778888
        _regs, _flags, _mem, out, final = oracle.run_daedalus_fp(
            code, [0] * 16, xmm, mxcsr=mxcsr, require_clean_halt=True)
        single, flags = fp.compute("cvtsd2ss", 0, value, mxcsr)
        assert out[3] == (xmm[3] & ~MASK32 & MASK128) | single, hex(value)
        assert final == mxcsr | flags


def test_cvtsd2ss_memory_form_reads_a_qword() -> None:
    code = _asm("cvtsd2ss xmm0, qword ptr [rax + 8]")
    memory = bytearray((index * 29 + 3) & 0xFF for index in range(64))
    struct.pack_into("<Q", memory, 8, 0x3FF8000000000000)          # 1.5
    _u, (_r, _f, out), _m = oracle.check_fp(
        code, init=_gprs(rax=oracle.MEM_BASE), xmm_init=[0] * 16, mem=memory,
        expect_mxcsr=0x1F80)
    assert out[0] & MASK32 == 0x3FC00000


# --- CVTPD2PS ------------------------------------------------------------------

@pytest.mark.parametrize("mxcsr", UNICORN_MODES)
def test_cvtpd2ps_rounds_both_lanes_and_zeroes_the_high_qword(mxcsr: int) -> None:
    code = _asm("cvtpd2ps xmm3, xmm9")
    assert lifter.lift_function(code).split().count("f64tof32") == 2
    rng = random.Random(mxcsr ^ 0x2D)
    for low in _DOUBLES:
        high = rng.choice(_DOUBLES)
        xmm = [rng.getrandbits(128) for _ in range(16)]
        xmm[9] = low | (high << 64)
        expected = (fp.compute("cvtsd2ss", 0, low, mxcsr)[0]
                    | fp.compute("cvtsd2ss", 0, high, mxcsr)[0] << 32)
        _u, (_r, _f, out), _m = oracle.check_fp(
            code, xmm_init=xmm, mxcsr=mxcsr,
            expect_mxcsr=mxcsr | _lane_flags((low, high), mxcsr))
        assert out[3] == expected


def test_cvtpd2ps_in_place_and_from_aligned_memory() -> None:
    xmm = [0] * 16
    xmm[5] = 0x3FF0000000000000 | (0xC000000000000000 << 64)       # 1.0, -2.0
    _u, (_r, _f, out), _m = oracle.check_fp(_asm("cvtpd2ps xmm5, xmm5"), xmm_init=xmm)
    assert out[5] == 0x3F800000 | (0xC0000000 << 32)
    memory = bytearray(64)
    struct.pack_into("<QQ", memory, 16, 0x4000000000000000, 0x3FE0000000000000)
    _u, (_r, _f, out), _m = oracle.check_fp(
        _asm("cvtpd2ps xmm1, xmmword ptr [rax + 16]"), init=_gprs(rax=oracle.MEM_BASE),
        xmm_init=[MASK128] * 16, mem=memory)
    assert out[1] == 0x40000000 | (0x3F000000 << 32)


def test_cvtpd2ps_unaligned_memory_faults_before_the_destination_changes() -> None:
    text = lifter.lift_function(_asm("cvtpd2ps xmm1, xmmword ptr [rax + 8]"))
    assert "load128a" in text.split()


# --- MOVSS ---------------------------------------------------------------------

@pytest.mark.parametrize("source", [
    "movss xmm3, xmm9", "movss xmm3, xmm3", "movss xmm3, dword ptr [rax + 4]",
    "movss dword ptr [rax + 12], xmm9", "movss xmm15, dword ptr [rax + 60]",
])
def test_movss_forms_match_unicorn(source: str) -> None:
    rng = random.Random(source)
    for _ in range(8):
        xmm = [rng.getrandbits(128) for _ in range(16)]
        memory = bytearray(rng.getrandbits(8) for _ in range(64))
        oracle.check_fp(_asm(source), init=_gprs(rax=oracle.MEM_BASE),
                        xmm_init=xmm, mem=memory)


def test_movss_load_zeroes_bits_32_to_127_and_register_form_keeps_them() -> None:
    memory = bytearray(64)
    struct.pack_into("<I", memory, 0, 0x3F800000)
    xmm = [MASK128] * 16
    _u, (_r, _f, out), _m = oracle.check_fp(
        _asm("movss xmm2, dword ptr [rax]\nmovss xmm4, xmm2"),
        init=_gprs(rax=oracle.MEM_BASE), xmm_init=xmm, mem=memory)
    assert out[2] == 0x3F800000
    assert out[4] == (MASK128 & ~MASK32) | 0x3F800000


# --- PTEST ---------------------------------------------------------------------

_PTEST_FLAGS = ("ZF", "CF", "SF", "OF", "PF")


@pytest.mark.parametrize("source", [
    "ptest xmm3, xmm9", "ptest xmm3, xmm3", "ptest xmm1, xmmword ptr [rax + 16]",
])
def test_ptest_sets_zf_and_cf_and_clears_the_rest(source: str) -> None:
    rng = random.Random(source)
    # Flags read by SETcc so they stay live; a prior ADD leaves SF/OF/PF set.
    code = _asm("mov r10, 0x7fffffffffffffff\nmov r11, 1\nadd r10, r11\n"
                + source + "\nsetz al\nsetc bl\nsets cl\nseto dl\nsetp sil")
    for trial in range(48):
        xmm = [rng.getrandbits(128) for _ in range(16)]
        memory = bytearray(rng.getrandbits(8) for _ in range(64))
        shape = trial % 4
        if shape == 0:                        # source inside dest: CF = 1
            xmm[9] = xmm[3] & rng.getrandbits(128)
            struct.pack_into("<QQ", memory, 16, xmm[1] & MASK64 & rng.getrandbits(64),
                             (xmm[1] >> 64) & rng.getrandbits(64))
        elif shape == 1:                      # disjoint: ZF = 1
            xmm[9] = ~xmm[3] & MASK128
            struct.pack_into("<QQ", memory, 16, ~xmm[1] & MASK64,
                             ~(xmm[1] >> 64) & MASK64)
        elif shape == 2:                      # zero source: ZF = CF = 1
            xmm[9] = 0
            memory[16:32] = bytes(16)
        oracle.check_fp(code, init=_gprs(rax=oracle.MEM_BASE), xmm_init=xmm,
                        mem=memory, flags=_PTEST_FLAGS)


def test_ptest_writes_no_register() -> None:
    # Every access to an XMM slot goes through `local_addr`: PTEST reads
    # XMM3's two lanes and writes neither (each would add a third access).
    text = lifter.lift_function(_asm("ptest xmm3, xmm9\nsetz al"))
    lines = [line.strip() for line in text.splitlines()]
    for lane in (0, 8):
        slot = lifter.XMM_OFF[lifter.Register.XMM3] + lane
        assert lines.count(f"local_addr {slot}") == 2, slot   # ZF and CF reads


def test_ptest_memory_source_uses_the_aligned_load() -> None:
    assert "load128a" in lifter.lift_function(
        _asm("ptest xmm1, xmmword ptr [rax + 8]\nsetz al")).split()


# --- neighbours stay refused ------------------------------------------------------

@pytest.mark.parametrize("source", [
    "vcvtsd2ss xmm0, xmm1, xmm2", "vcvtpd2ps xmm0, xmm1", "vmovss xmm0, xmm1, xmm2",
    "vptest xmm0, xmm1", "vptest ymm0, ymm1", "cvtps2pd xmm0, xmm1",
    "cvtsd2si eax, xmm0", "cvtpd2dq xmm0, xmm1",
])
def test_neighbours_stay_refused(source: str) -> None:
    try:
        code = _asm(source)
    except Exception:
        pytest.skip(f"the assembler refuses {source!r} itself")
    with pytest.raises(lifter.LiftUnsupported):
        lifter.lift_function(code)


def test_narrowing_corpus_is_kept_out_of_the_recorded_fixture() -> None:
    assert "cvtsd2ss" not in corpus.OPS and "cvtss2sd" not in corpus.OPS
    assert corpus.case_count("cvtsd2ss") > 10_000
