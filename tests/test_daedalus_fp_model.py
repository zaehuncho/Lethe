"""daedalus_fp must reproduce what real hardware returned, case for case.

The digests and named vectors in tests/vectors/fp64_hardware_v1.json were
recorded from a CPU (tests/test_fp64_hardware.py). The model has to produce the
identical stream for every instruction: value, full MXCSR and arithmetic flags,
over every rounding mode, DAZ, FTZ and preset sticky flags. This runs
everywhere, with no CPU dependence, and is what makes the reference VM's f64
opcodes trustworthy as an oracle where Unicorn is not.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

import daedalus_fp as fp  # noqa: E402
import fp64_corpus as corpus  # noqa: E402

FIXTURE = json.loads(
    (ROOT / "tests/vectors/fp64_hardware_v1.json").read_text(encoding="utf-8"))


def test_fixture_matches_the_corpus() -> None:
    assert FIXTURE["corpus_sha256"] == corpus.CORPUS_SHA256
    assert int(FIXTURE["eflags_mask"], 16) == corpus.EFLAGS_MASK
    assert {op: s["cases"] for op, s in FIXTURE["streams"].items()} == {
        op: corpus.case_count(op) for op in corpus.OPS}


@pytest.mark.parametrize("op", corpus.OPS)
def test_model_reproduces_the_hardware_stream(op: str) -> None:
    stream = corpus.model_stream(op, fp)
    assert corpus.stream_sha256(stream) == FIXTURE["streams"][op]["sha256"]


def test_model_reproduces_every_named_hardware_vector() -> None:
    for name, (op, a, b, mxcsr) in corpus.NAMED.items():
        recorded = FIXTURE["named"][name]
        assert (recorded["op"], int(recorded["a"], 16), int(recorded["b"], 16),
                int(recorded["mxcsr"], 16)) == (op, a, b, mxcsr), name
        value, flags = fp.compute(op, a, b, mxcsr)
        # A compare leaves its outcome in EFLAGS; the value slot records 0.
        assert (0 if op in corpus.COMPARES else value) == int(
            recorded["value"], 16), name
        assert mxcsr | flags == int(recorded["mxcsr_out"], 16), name
        assert corpus.expected_eflags(op, value) == int(recorded["eflags"], 16), name


def test_named_vectors_pin_the_rules_they_are_named_for() -> None:
    named = FIXTURE["named"]

    def out(name):
        entry = named[name]
        return int(entry["value"], 16), int(entry["mxcsr_out"], 16) & fp.STATUS

    assert out("nan_first_operand_wins") == (corpus.QNAN_PAYLOAD, 0)
    assert out("snan_first_quieted_over_qnan") == (corpus.SNAN | fp.QUIET, fp.IE)
    assert out("snan_second_ignored_value_but_invalid") == (corpus.QNAN_PAYLOAD, fp.IE)
    assert out("nan_with_denormal_no_de") == (corpus.QNAN, 0)
    assert out("div_by_zero") == (corpus.INF, fp.ZE)
    assert out("div_denormal_by_zero_no_de") == (corpus.NEG_INF, fp.ZE)
    assert out("denormal_operand_sets_de")[1] == fp.DE | fp.PE
    assert out("denormal_operand_daz") == (corpus.ONE, 0)
    assert out("inf_plus_denormal_sets_de") == (corpus.INF, fp.DE)
    assert out("tiny_after_rounding_nearest") == (corpus.MIN_NORMAL, fp.PE | fp.DE)
    assert out("tiny_after_rounding_zero") == (
        corpus.MAX_DENORMAL, fp.UE | fp.PE | fp.DE)
    assert out("exact_tiny_no_flags") == (0x0008000000000000, 0)
    assert out("exact_tiny_flushed") == (0, fp.UE | fp.PE)
    assert out("inexact_tiny_flushed_negative") == (corpus.NEG_ZERO, fp.UE | fp.PE)
    assert out("overflow_nearest") == (corpus.INF, fp.OE | fp.PE)
    assert out("overflow_down") == (corpus.MAX_FINITE, fp.OE | fp.PE)
    assert out("overflow_up_negative") == (
        corpus.MAX_FINITE | corpus.NEG_ZERO, fp.OE | fp.PE)
    assert out("exact_zero_sum_nearest") == (corpus.ZERO, 0)
    assert out("exact_zero_sum_down") == (corpus.NEG_ZERO, 0)
    assert out("inf_minus_inf") == (fp.DEFAULT_NAN, fp.IE)
    assert out("sticky_flags_kept")[1] == 0x3F
    assert out("sticky_flags_accumulate")[1] == 0x15 | fp.PE
    assert out("max_zeros_returns_second") == (corpus.NEG_ZERO, 0)
    assert out("max_zeros_returns_second_swapped") == (corpus.ZERO, 0)
    assert out("max_nan_first_returns_second") == (corpus.ONE, fp.IE)
    assert out("max_nan_second_returns_second") == (corpus.QNAN_PAYLOAD, fp.IE)
    assert out("min_snan_second_returned_unquieted") == (corpus.SNAN, fp.IE)
    assert out("max_daz_returns_zero_for_denormal") == (corpus.ZERO, 0)
    assert out("max_daz_nan_returns_converted_second") == (corpus.NEG_ZERO, fp.IE)
    assert int(named["comisd_qnan_invalid"]["eflags"], 16) == fp.COMI_UNORDERED
    assert out("comisd_qnan_invalid")[1] == fp.IE
    assert out("ucomisd_qnan_quiet")[1] == 0
    assert out("ucomisd_snan_invalid")[1] == fp.IE
    assert int(named["comisd_greater"]["eflags"], 16) == fp.COMI_GREATER
    assert int(named["comisd_less"]["eflags"], 16) == fp.COMI_LESS
    assert int(named["comisd_equal_zeros"]["eflags"], 16) == fp.COMI_EQUAL
    assert out("cvtsi2sd64_tie_even") == (corpus.d(2.0 ** 53), fp.PE)
    assert out("cvtsi2sd64_tie_up") == (corpus.d(2.0 ** 53) + 1, fp.PE)
    assert out("cvtsi2sd32_ignores_high_half") == (corpus.d(-2147483648.0), 0)
    assert out("cvttsd2si32_truncates") == (0xFFFFFFFE, fp.PE)
    assert out("cvttsd2si32_in_range_edge") == (0x80000000, fp.PE)
    assert out("cvttsd2si32_out_of_range") == (0x80000000, fp.IE)
    assert out("cvttsd2si32_denormal_no_de") == (0, fp.PE)
    assert out("cvttsd2si64_out_of_range") == (1 << 63, fp.IE)
    assert out("cvttsd2si64_exact") == (1 << 63, 0)


def test_execute_accumulates_status_and_keeps_control_bits() -> None:
    value, mxcsr = fp.execute("f64div", corpus.ONE, corpus.d(3.0), 0x7F80 | fp.IE)
    assert value == 0x3FD5555555555555
    assert mxcsr == 0x7F80 | fp.IE | fp.PE
    # unary opcodes read only the top operand
    assert fp.execute("f64sqrt", 0xDEAD, corpus.d(9.0), 0x1F80) == (
        corpus.d(3.0), 0x1F80)
    assert fp.execute("i64tof64", 0xDEAD, fp.MASK64, 0x1F80) == (
        corpus.d(-1.0), 0x1F80)
    assert fp.execute("f64toi32t", 0xDEAD, corpus.d(-1.0), 0x1F80) == (
        0xFFFFFFFF, 0x1F80)
    assert fp.execute("f64toi64t", 0xDEAD, corpus.d(-1.0), 0x1F80) == (
        fp.MASK64, 0x1F80)


@pytest.mark.parametrize("mask_bit", [7, 8, 9, 10, 11, 12])
def test_execute_refuses_every_unmasked_exception(mask_bit: int) -> None:
    for mnemonic in sorted(fp.OPCODES):
        with pytest.raises(fp.FpUnmasked):
            fp.execute(mnemonic, corpus.ONE, corpus.ONE, 0x1F80 & ~(1 << mask_bit))


def test_execute_rejects_unknown_opcodes_and_reserved_mxcsr_bits() -> None:
    with pytest.raises(ValueError):
        fp.execute("f64rem", 0, 0, 0x1F80)
    with pytest.raises(ValueError):
        fp.execute("f64add", 0, 0, 0x11F80)
    assert set(fp.X86_TO_VM.values()) == fp.OPCODES


def test_unicorn_divergence_names_only_the_three_documented_corners() -> None:
    div = fp.unicorn_divergence
    assert div("addsd", corpus.ONE, corpus.ONE, 0x9F80) is None
    assert div("mulsd", corpus.MIN_NORMAL, corpus.d(0.5), 0x9F80) == "ftz-tiny"
    assert div("mulsd", corpus.MIN_NORMAL, corpus.d(0.5), 0x1F80) is None
    # A tiny result that rounds to zero anyway is the same value flushed.
    assert div("mulsd", corpus.MIN_DENORMAL, corpus.d(0.25), 0xFF80) is None
    assert div("maxsd", corpus.NEG_ZERO, corpus.MIN_DENORMAL, 0x1FC0) == "minmax-daz"
    assert div("maxsd", corpus.NEG_ZERO, corpus.MIN_DENORMAL, 0x1F80) is None
    assert div("maxsd", corpus.ONE, corpus.MIN_DENORMAL, 0x1FC0) is None
    assert div("addsd", corpus.QNAN, corpus.QNAN_PAYLOAD, 0x1F80) == "two-nan"
    assert div("addsd", corpus.QNAN_PAYLOAD, corpus.QNAN, 0x1F80) is None
    assert div("addsd", corpus.SNAN, corpus.QNAN, 0x1F80) == "two-nan"
    assert div("addsd", corpus.QNAN, corpus.ONE, 0x1F80) is None
    assert div("comisd", corpus.QNAN, corpus.SNAN, 0xFFC0) is None
    assert div("cvttsd2si32", 0, corpus.QNAN, 0xFFC0) is None
