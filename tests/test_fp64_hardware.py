"""The live CPU against the recorded scalar-double truth.

tests/vectors/fp64_hardware_v1.json holds what a real x64 CPU returned for the
whole corpus of tests/fp64_corpus.py: one digest per instruction and a set of
named cases with full values. This test runs the same corpus on the CPU
executing the suite and requires the same answers, so a processor that
disagrees with the recording (it was made on one AMD Zen 3) fails here with the
first differing case instead of surfacing as a wrong virtualized result.
tests/test_daedalus_fp_model.py holds the reference model to the same file.

Record the fixture again (only on real hardware, after a corpus change) with:
    uv run python tests/test_fp64_hardware.py --record
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

import daedalus_fp  # noqa: E402
import fp64_corpus as corpus  # noqa: E402
import fp64_hardware as hardware  # noqa: E402

FIXTURE = ROOT / "tests/vectors/fp64_hardware_v1.json"

pytestmark = pytest.mark.skipif(
    not hardware.available(), reason="runs real SSE2 instructions: Windows x64 only")
pytest.importorskip("keystone")
pytest.importorskip("iced_x86")


def load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _first_difference(op: str, live) -> str:
    """Describe the first case where this CPU and the reference model differ."""
    for index, (a, b, mxcsr) in enumerate(corpus.cases(op)):
        value, flags = daedalus_fp.compute(op, a, b, mxcsr)
        eflags = corpus.expected_eflags(op, value)
        want = ((0 if op in corpus.COMPARES else value),
                (mxcsr | flags) | (eflags << 32))
        got = (live[2 * index], live[2 * index + 1])
        if got != want:
            return (f"{op} a=0x{a:016X} b=0x{b:016X} mxcsr=0x{mxcsr:04X}: "
                    f"this CPU value=0x{got[0]:016X} mxcsr=0x{got[1] & 0xFFFFFFFF:04X} "
                    f"eflags=0x{got[1] >> 32:03X}; recorded model "
                    f"value=0x{want[0]:016X} mxcsr=0x{want[1] & 0xFFFFFFFF:04X} "
                    f"eflags=0x{want[1] >> 32:03X}")
    return f"{op}: this CPU matches the reference model on every case"


def test_fixture_was_recorded_for_this_corpus() -> None:
    fixture = load_fixture()
    assert fixture["corpus_sha256"] == corpus.CORPUS_SHA256
    assert set(fixture["streams"]) == set(corpus.OPS)
    assert set(fixture["named"]) == set(corpus.NAMED)


@pytest.mark.parametrize("op", corpus.OPS)
def test_live_cpu_reproduces_the_recorded_stream(op: str) -> None:
    fixture = load_fixture()
    live = hardware.run_array(op, corpus.input_array(op))
    assert len(live) == 2 * fixture["streams"][op]["cases"]
    if corpus.stream_sha256(live) != fixture["streams"][op]["sha256"]:
        pytest.fail(
            f"this CPU ({hardware.cpu_name()}) does not reproduce the stream "
            f"recorded on {fixture['cpu']}. First difference from the model: "
            + _first_difference(op, live))


def test_live_cpu_reproduces_every_named_vector() -> None:
    fixture = load_fixture()
    for name, (op, a, b, mxcsr) in corpus.NAMED.items():
        recorded = fixture["named"][name]
        value, mxcsr_out, eflags = hardware.run_one(op, a, b, mxcsr)
        assert (value, mxcsr_out, eflags) == (
            int(recorded["value"], 16), int(recorded["mxcsr_out"], 16),
            int(recorded["eflags"], 16)), (
            f"{name} on {hardware.cpu_name()}: value=0x{value:016X} "
            f"mxcsr=0x{mxcsr_out:04X} eflags=0x{eflags:03X}, recorded {recorded}")


def test_runner_restores_the_callers_mxcsr_and_refuses_unmasked_modes() -> None:
    # An inexact divide under round-toward-zero leaves status flags and a
    # non-default mode in MXCSR inside the runner; none of it may leak out.
    probe = [(corpus.ONE, corpus.d(3.0), 0x7F80)]
    before = hardware.run("addsd", [(corpus.ONE, corpus.ONE, 0x1F80)])
    hardware.run("divsd", probe)
    after = hardware.run("addsd", [(corpus.ONE, corpus.ONE, 0x1F80)])
    assert list(before) == list(after)
    with pytest.raises(ValueError):
        hardware.run("divsd", [(corpus.ONE, corpus.ZERO, 0x1D80)])   # ZM clear
    with pytest.raises(ValueError):
        hardware.run("divsd", [(corpus.ONE, corpus.ZERO, 0x11F80)])


def record() -> None:
    streams = {}
    for op in corpus.OPS:
        live = hardware.run_array(op, corpus.input_array(op))
        model = corpus.model_stream(op, daedalus_fp)
        if live != model:
            raise SystemExit("refusing to record: " + _first_difference(op, live))
        streams[op] = {"cases": corpus.case_count(op),
                       "sha256": corpus.stream_sha256(live)}
    named = {}
    for name, (op, a, b, mxcsr) in corpus.NAMED.items():
        value, mxcsr_out, eflags = hardware.run_one(op, a, b, mxcsr)
        named[name] = {
            "op": op, "a": f"0x{a:016X}", "b": f"0x{b:016X}",
            "mxcsr": f"0x{mxcsr:04X}", "value": f"0x{value:016X}",
            "mxcsr_out": f"0x{mxcsr_out:04X}", "eflags": f"0x{eflags:03X}",
        }
    FIXTURE.write_text(json.dumps({
        "format": 1,
        "cpu": hardware.cpu_name(),
        "corpus_sha256": corpus.CORPUS_SHA256,
        "eflags_mask": f"0x{corpus.EFLAGS_MASK:03X}",
        "streams": streams,
        "named": named,
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"recorded {sum(s['cases'] for s in streams.values())} cases, "
          f"{len(named)} named vectors on {hardware.cpu_name()}")


if __name__ == "__main__":
    if sys.argv[1:] != ["--record"]:
        raise SystemExit("usage: test_fp64_hardware.py --record")
    record()


# CVTSS2SD (the f32tof64 opcode): the model widens exactly and decides #I/#D
# and DAZ; held here to the live CPU over every float32 class, every MXCSR
# mode the suite uses, and junk in the source's upper dword.
_F32_SPECIALS = (
    0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x007FFFFF, 0x807FFFFF,
    0x00800000, 0x7F7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC00001,
    0x7F800001, 0x7FA00001, 0xFFBFFFFF, 0x3F800000, 0xBF800000, 0x3EAAAAAB,
    0x00000010, 0x00400000,
)


def test_live_cpu_cvtss2sd_matches_the_model() -> None:
    import random

    rng = random.Random(0xC55D)
    values = list(_F32_SPECIALS) + [rng.getrandbits(32) for _ in range(2000)]
    for mxcsr in (0x1F80, 0x5FC0, 0xBF80, 0xFFC0, 0x1FBF, 0x1FC0, 0x9F80):
        for value in values:
            source = value | (rng.getrandbits(32) << 32)
            cpu_value, cpu_mxcsr, _flags = hardware.run_one("cvtss2sd", 0, source, mxcsr)
            assert (cpu_value, cpu_mxcsr) == daedalus_fp.execute("f32tof64", 0, source, mxcsr), (
                f"cvtss2sd 0x{value:08X} under MXCSR 0x{mxcsr:04X}")


def test_live_cpu_cvtsd2ss_matches_the_model_over_the_narrowing_corpus() -> None:
    # Every rounding mode with and without DAZ/FTZ, at every float32 edge.
    for a, b, mxcsr in corpus.cases("cvtsd2ss"):
        value, mxcsr_out, _flags = hardware.run_one("cvtsd2ss", a, b, mxcsr)
        single, flags = daedalus_fp.compute("cvtsd2ss", a, b, mxcsr)
        assert (value, mxcsr_out) == (single, mxcsr | flags), (
            f"cvtsd2ss 0x{b:016X} under MXCSR 0x{mxcsr:04X}")
