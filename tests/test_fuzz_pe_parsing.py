"""Fuzzing the packer's PE parsing on mutated copies of a real x64 EXE.

``packer.pe_analyze.analyze_pe`` documents one failure mode for bad input:
``ValueError`` (``PEArchError`` included). This test holds it to that on
structure-aware and byte-level mutations of ``tests/build/sample_exe.exe``,
and runs ``extract_overlay`` and ``payload.build_payload`` on whatever it
accepts. LIEF is native code, so the cases run in a worker process: a crash
(nonzero exit), a hang (timeout) or a ``MemoryError`` is a failure, and the
mutated file that caused it is kept for the report.

``LETHE_FUZZ_ITERATIONS`` / ``LETHE_FUZZ_SEED`` scale it (tests/fuzz_support.py).
The sample comes from ``LETHE_NATIVE_SAMPLE_EXE`` or ``tests/build`` (built by
``tests/build_samples.ps1``); without it the test skips.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests import fuzz_support as fz  # noqa: E402


def _sample() -> Path | None:
    for raw in (os.environ.get("LETHE_NATIVE_SAMPLE_EXE", ""),
                str(ROOT / "tests/build/sample_exe.exe")):
        if raw and Path(raw).is_file():
            return Path(raw)
    return None


# ---------------------------------------------------------------------------
# Structure-aware mutation: the header, section-table and data-directory
# fields the parser trusts first, then the bytes those directories point at.
# ---------------------------------------------------------------------------
def _field_offsets(data: bytes) -> tuple[list[tuple[int, str]], list[tuple[int, int]]]:
    """``(field offset, struct fmt)`` for every interesting header field, and
    ``(file offset, size)`` of every directory's bytes."""
    fields: list[tuple[int, str]] = [(0x3C, "<I")]
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    fh = pe + 4
    fields += [(fh + 2, "<H"), (fh + 16, "<H"), (fh + 18, "<H"), (fh, "<H")]
    opt = fh + 20
    opt_size = struct.unpack_from("<H", data, fh + 16)[0]
    fields += [(opt, "<H"), (opt + 16, "<I"), (opt + 24, "<Q"), (opt + 32, "<I"),
               (opt + 36, "<I"), (opt + 56, "<I"), (opt + 60, "<I"), (opt + 68, "<H"),
               (opt + 70, "<H"), (opt + 108, "<I")]
    dirs = opt + 112
    count = struct.unpack_from("<I", data, opt + 108)[0]
    sections_at = opt + opt_size
    nsec = struct.unpack_from("<H", data, fh + 2)[0]
    section_map = []
    for i in range(nsec):
        s = sections_at + 40 * i
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s + 8)
        section_map.append((va, vsize, raw_ptr, raw_size))
        fields += [(s + 8, "<I"), (s + 12, "<I"), (s + 16, "<I"), (s + 20, "<I"),
                   (s + 36, "<I")]
    regions = []
    for i in range(min(count, 16)):
        rva, size = struct.unpack_from("<II", data, dirs + 8 * i)
        fields += [(dirs + 8 * i, "<I"), (dirs + 8 * i + 4, "<I")]
        for va, vsize, raw_ptr, raw_size in section_map:
            if size and va <= rva < va + max(vsize, raw_size):
                offset = raw_ptr + rva - va
                regions.append((offset, min(size, len(data) - offset)))
    return fields, [r for r in regions if r[1] > 0]


_VALUES = (0, 1, 2, 0x10, 0x40, 0x200, 0x1000, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
           0x7FFFFFFF, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)


def mutate_pe(r, data: bytes, fields, regions) -> bytes:
    buf = bytearray(data)
    for _ in range(r.randint(1, 4)):
        choice = r.randrange(10)
        if choice < 4:
            offset, fmt = r.choice(fields)
            if offset + struct.calcsize(fmt) > len(buf):
                continue                          # an earlier round truncated the file
            limit = (1 << (8 * struct.calcsize(fmt))) - 1
            old = struct.unpack_from(fmt, buf, offset)[0]
            value = r.choice((r.choice(_VALUES), old + r.choice((-1, 1, 8, -8, 0x1000)),
                              old ^ (1 << r.randrange(8 * struct.calcsize(fmt))),
                              r.randrange(limit + 1)))
            struct.pack_into(fmt, buf, offset, value & limit)
        elif choice < 8 and regions:
            offset, size = r.choice(regions)
            region = bytes(buf[offset:offset + size])
            mutated = fz.mutate_bytes(r, region, rounds=r.randint(1, 3))[:len(region)]
            buf[offset:offset + len(mutated)] = mutated
        else:
            buf = bytearray(fz.mutate_bytes(r, bytes(buf), max_size=len(data) + 4096,
                                            rounds=1))
            if len(buf) < 0x200:
                buf += bytes(0x200 - len(buf))
    return bytes(buf)


# ---------------------------------------------------------------------------
# Worker: runs cases and reports one JSON line per case.
# ---------------------------------------------------------------------------
def _worker(case_dir: str) -> int:
    import lief
    from packer import payload as payload_mod
    from packer import pe_analyze
    lief.logging.disable()                    # LIEF warns on stderr for every bad header
    stats: dict[str, int] = {}
    cases = sorted(Path(case_dir).glob("case-*.exe"))
    for path in cases:
        print(json.dumps({"start": path.name}), flush=True)
        outcome = "accepted"
        detail = ""
        try:
            parsed = pe_analyze.analyze_pe(str(path))
            pe_analyze.extract_overlay(str(path))
            payload_mod.build_payload(parsed, payload_mod.PayloadOptions(),
                                      master_key=bytes(32))
        except MemoryError:
            outcome, detail = "memory_error", "MemoryError"
        except ValueError as exc:
            outcome, detail = "rejected", type(exc).__name__
        except Exception as exc:                            # noqa: BLE001
            import traceback
            outcome = "uncontrolled"
            detail = "".join(traceback.format_exception(exc))[-1500:]
        stats[outcome] = stats.get(outcome, 0) + 1
        print(json.dumps({"done": path.name, "outcome": outcome, "detail": detail}),
              flush=True)
    print(json.dumps({"stats": stats}), flush=True)
    return 0


def _run(case_dir: Path, timeout: float) -> list[dict]:
    proc = subprocess.run([sys.executable, __file__, "--worker", str(case_dir)],
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, cwd=str(ROOT))
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
    if proc.returncode != 0:
        started = [line["start"] for line in lines if "start" in line]
        finished = {line["done"] for line in lines if "done" in line}
        crashed = [name for name in started if name not in finished]
        pytest.fail(f"PE parser worker died (exit {proc.returncode:#x}) on "
                    f"{crashed[-1:] or 'startup'} in {case_dir}\n{proc.stderr[-2000:]}")
    return [line for line in lines if "done" in line]


@pytest.mark.skipif(_sample() is None, reason="tests/build/sample_exe.exe is not built")
def test_mutated_pe_inputs_fail_with_value_error_only(tmp_path):
    sample = _sample().read_bytes()
    fields, regions = _field_offsets(sample)
    r = fz.rng("pe_analyze")
    count = fz.iterations(300)
    case_dir = tmp_path / "cases"
    case_dir.mkdir()
    (case_dir / "case-0000000-original.exe").write_bytes(sample)
    for index in range(1, count + 1):
        (case_dir / f"case-{index:07d}.exe").write_bytes(mutate_pe(r, sample, fields, regions))
    # ~1 ms per case; the timeout only has to catch a hang.
    results = _run(case_dir, timeout=120 + count * 0.25)
    assert len(results) == count + 1
    assert results[0]["outcome"] == "accepted", results[0]
    bad = [line for line in results if line["outcome"] in ("uncontrolled", "memory_error")]
    assert not bad, (f"{len(bad)} uncontrolled failures (seed {fz.seed()}), first "
                     f"{bad[0]['done']} kept in {case_dir}:\n{bad[0]['detail']}")
    outcomes: dict[str, int] = {}
    for line in results:
        outcomes[line["outcome"]] = outcomes.get(line["outcome"], 0) + 1
    print(f"pe fuzz outcomes (seed {fz.seed()}): {outcomes}")
    # The mutator reaches the validators and still produces accepted variants.
    assert outcomes.get("rejected") and outcomes.get("accepted", 0) > 1


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "--worker":
    raise SystemExit(_worker(sys.argv[2]))
