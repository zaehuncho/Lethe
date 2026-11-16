#!/usr/bin/env python3
"""Measure what the Lethe obfuscator costs and whether it survives codegen.

For every corpus program (and the compute-bound bench/bench_kernels.c) this
builds level 0..3 (all transforms) plus each transform alone at level 2,
through the same driver flow the oracle uses, and reports:

  * code size: executable-section bytes of the .obj (llvm-objdump -h)
  * IR growth: basic blocks / instructions before -> after (lethe-obf stats)
  * runtime: best-of-N wall time (bench kernels; corpus programs are too short
    for this to mean much and are reported only as a sanity number)
  * survival in the final machine code: dispatcher case constants found in
    the asm, opaque-global loads, and bitwise-op growth from MBA -- and the
    same numbers when the output is (wrongly) re-optimized with -O2

Every obfuscated binary's (exit code, stdout) is also compared to baseline.

Usage:  python obfuscation/tools/measure_obf.py [--runs 5] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import obf_toolchain as T  # noqa: E402

SEED = "measure-0xA11CE"
CONFIGS = [
    ("L0", 0, None),
    ("L1", 1, None),
    ("L2", 2, None),
    ("L3", 3, None),
    ("L2 flatten", 2, dict(flatten=True, opaque=False, mba=False, bcf=False)),
    ("L2 opaque", 2, dict(flatten=False, opaque=True, mba=False, bcf=False)),
    ("L2 mba", 2, dict(flatten=False, opaque=False, mba=True, bcf=False)),
    ("L2 bcf", 2, dict(flatten=False, opaque=False, mba=False, bcf=True)),
]
BITWISE = ("and", "or", "xor", "not", "andn")


def timed(exe: Path, args: "list[str]", runs: int) -> float:
    best = float("inf")
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run([str(exe), *args], capture_output=True, timeout=600)
        best = min(best, time.perf_counter() - t0)
    return best


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()

    tc, why = T.discover()
    if tc is None:
        print("toolchain missing:", why)
        return 2
    work = Path(tempfile.mkdtemp(prefix="lethe_measure_"))
    srcs = T.corpus() + [T.HERE / "bench" / "bench_kernels.c"]
    if a.only:
        srcs = [s for s in srcs if s.stem in a.only]
    results = {}
    for src in srcs:
        d = work / src.stem
        d.mkdir()
        base_exe = d / f"base{T.EXE}"
        tc.build_baseline(src, base_exe)
        want = T.run_exe(base_exe)
        bc = d / "O2.bc"
        tc.emit_bc(src, bc)
        per = {}
        for name, level, toggles in CONFIGS:
            tag = name.replace(" ", "_")
            obc = d / f"{tag}.bc"
            stats = T.parse_stats(tc.obfuscate(bc, obc, level=level, seed=SEED,
                                               toggles=toggles, stats=True))
            obj, asm, exe = d / f"{tag}.obj", d / f"{tag}.asm", d / f"{tag}{T.EXE}"
            tc.codegen(obc, obj, src, asm=asm)
            tc.link(obj, exe, src)
            ok = T.run_exe(exe) == want
            asm_text = asm.read_text(errors="replace")
            ir = tc.disassemble_ir(obc)
            cases = T.dispatcher_case_constants(ir)
            imms = T.asm_immediates(asm_text)
            rows = [r for r in stats if r["b0"] is not None]
            entry = {
                "correct": ok,
                "text_bytes": tc.text_size(obj),
                "asm_insts": T.count_instructions(asm_text),
                "blocks": [sum(r["b0"] for r in rows), sum(r["b1"] for r in rows)],
                "insts": [sum(r["i0"] for r in rows), sum(r["i1"] for r in rows)],
                "flattened": sum(r["flat"] == "yes" for r in rows),
                "functions": len(stats),
                "mba": sum(r["mba"] for r in rows),
                "opaque": sum(r["opaque"] for r in rows),
                "bcf": sum(r["bcf"] for r in rows),
                "dispatch_states": len(cases),
                "dispatch_states_in_asm": sum(c in imms for c in cases),
                "opaque_refs_in_asm": asm_text.count(".Llethe.opaque]"),
                "bitwise_ops_in_asm": T.count_mnemonics(asm_text, BITWISE),
            }
            if src.stem == "bench_kernels":
                entry["kernel_s"] = [timed(exe, [str(k)], a.runs) for k in range(5)]
            else:
                entry["wall_s"] = timed(exe, [], max(1, a.runs // 2))
            if level == 3 and toggles is None or name == "L2 mba":
                # what a second -O2 pipeline would do (the mistake to avoid)
                rasm = d / f"{tag}.reopt.asm"
                tc.codegen(obc, d / f"{tag}.reopt.obj", src, asm=rasm, reoptimize=True)
                rtext = rasm.read_text(errors="replace")
                entry["reoptimized"] = {
                    "dispatch_states_in_asm": sum(c in T.asm_immediates(rtext) for c in cases),
                    "opaque_refs_in_asm": rtext.count(".Llethe.opaque]"),
                    "bitwise_ops_in_asm": T.count_mnemonics(rtext, BITWISE),
                    "asm_insts": T.count_instructions(rtext),
                }
            per[name] = entry
            print(f"{src.name:20s} {name:11s} ok={ok!s:5s} text={entry['text_bytes']:7d} "
                  f"blocks={entry['blocks'][0]}->{entry['blocks'][1]} "
                  f"states_in_asm={entry['dispatch_states_in_asm']}/{entry['dispatch_states']} "
                  f"opaque_refs={entry['opaque_refs_in_asm']} bitwise={entry['bitwise_ops_in_asm']}"
                  + (f" kernels={[round(x, 3) for x in entry['kernel_s']]}" if "kernel_s" in entry
                     else f" wall={entry['wall_s']:.4f}s"),
                  flush=True)
        results[src.name] = per

    # summary: geometric-mean code-size and bench slowdown per config
    print("\nconfig       size_x(geomean, corpus+bench)  bench_slowdown_x(per kernel)  all_correct")
    for name, _, _ in CONFIGS:
        ratios = [r[name]["text_bytes"] / r["L0"]["text_bytes"] for r in results.values()
                  if r["L0"]["text_bytes"]]
        gm = statistics.geometric_mean(ratios) if ratios else float("nan")
        bench = results.get("bench_kernels.c")
        slow = ([round(x / y, 2) for x, y in zip(bench[name]["kernel_s"], bench["L0"]["kernel_s"])]
                if bench else [])
        allok = all(r[name]["correct"] for r in results.values())
        print(f"{name:12s} {gm:8.2f}                        {slow}  {allok}")
    if a.json:
        a.json.write_text(json.dumps(results, indent=1), encoding="utf-8")
        print("wrote", a.json)
    print("work dir:", work)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
