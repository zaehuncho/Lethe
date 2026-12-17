#!/usr/bin/env python3
"""Pack-time and peak-memory benchmark for the Python packer.

Each run is a fresh ``python lethe.py --stub-path STUB INPUT OUTPUT`` process
(what a user runs), measured from CreateProcess to exit.  The interpreter
itself reports its peak working set and peak private commit
(GetProcessMemoryInfo) after lethe.py's main() returns, because a venv
python.exe is only a redirector process.  ``--tree DIR`` runs another copy of
the repository (for example ``git archive HEAD`` extracted) for before/after.
Inputs are the same as bench_startup.py (probes are built on demand).

``--profile INPUT`` instead runs one in-process pack under cProfile and prints
the top functions by cumulative and internal time.

    python tools/bench/bench_pack.py --stub .test-bench/stubs/base.dll
    python tools/bench/bench_pack.py --stub .test-bench/stubs/base.dll --profile node
"""
from __future__ import annotations

import argparse
import cProfile
import io
import os
import pstats
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402
import bench_startup as bs  # noqa: E402


# A venv python.exe is a redirector that starts the real interpreter as a
# child, so the parent-side counters would describe the redirector. The pack
# therefore runs inside this wrapper, which reports the interpreter's own peak
# working set and peak private commit after lethe.py's main() returns.
_PEAK_WRAPPER = r"""
import ctypes, ctypes.wintypes as w, runpy, sys
class C(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("faults", w.DWORD)] + [
        (n, ctypes.c_size_t) for n in ("peak_ws", "ws", "qpp", "qp", "qpnp",
                                       "qnp", "pf", "peak_pf")]
script = sys.argv[1]
sys.argv = sys.argv[1:]
sys.path.insert(0, __import__("os").path.dirname(script))
code = 0
try:
    runpy.run_path(script, run_name="__main__")
except SystemExit as exc:
    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
c = C(); c.cb = ctypes.sizeof(c)
k = ctypes.WinDLL("kernel32")
k.GetCurrentProcess.restype = w.HANDLE
k.K32GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD]
k.K32GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(c), c.cb)
print(f"LETHE_PEAK ws={c.peak_ws} commit={c.peak_pf}", flush=True)
sys.exit(code)
"""
PEAK_RE = re.compile(rb"LETHE_PEAK ws=(\d+) commit=(\d+)")


def resolve_input(name: str, out: Path, env_box: dict) -> Path | None:
    if name in bs.PROBE_INPUTS:
        if "env" not in env_box:
            env_box["env"] = bc.msvc_environment()
        return bs.build_probe(out, bs.PROBE_INPUTS[name], env_box["env"])
    if name in bs.REAL_INPUTS:
        path = bs.REAL_INPUTS[name][0]
        return path if path.is_file() else None
    raise bc.BenchError(f"unknown input {name}")


def profile(stub: Path, source: Path, out: Path, top: int) -> None:
    sys.path.insert(0, str(bc.ROOT))
    from packer import orchestrator  # noqa: PLC0415
    target = out / "packed" / f"{source.stem}.profile.exe"
    target.parent.mkdir(parents=True, exist_ok=True)
    profiler = cProfile.Profile()
    started = time.perf_counter()
    profiler.enable()
    result = orchestrator.pack_file(
        str(source),
        orchestrator.PackOptions(output_path=str(target), is_dll=False,
                                 stub_path=str(stub)),
        lambda _line: None)
    profiler.disable()
    elapsed = time.perf_counter() - started
    if not result.ok:
        raise bc.BenchError(f"profiled pack failed: {result.error}")
    for key in ("cumulative", "tottime"):
        stream = io.StringIO()
        pstats.Stats(profiler, stream=stream).sort_stats(key).print_stats(top)
        print(f"\n--- top {top} by {key} (pack {elapsed:.2f} s under cProfile) ---")
        print("\n".join(line for line in stream.getvalue().splitlines()
                        if line.strip())[:12000])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stub", type=Path, required=True)
    parser.add_argument("--inputs", default="probe-small,probe-8m,probe-64m,gh,node")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--runs-large", type=int, default=3,
                        help="runs for inputs larger than 16 MiB")
    parser.add_argument("--level", type=int, default=9, help="--level passed to lethe")
    parser.add_argument("--profile", metavar="INPUT")
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--tree", type=Path, default=bc.ROOT,
                        help="repository tree whose lethe.py runs (e.g. a git-archive of HEAD)")
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        bc.require_quiet_host(args.force)
        out = args.out.resolve()
        stub = args.stub.resolve()
        env_box: dict = {}
        if args.profile:
            source = resolve_input(args.profile, out, env_box)
            if source is None:
                raise bc.BenchError(f"{args.profile} is not present on this machine")
            profile(stub, source, out, args.top)
            return 0
        report: dict[str, object] = {"stub": str(stub), "level": args.level, "inputs": {}}
        for name in [item.strip() for item in args.inputs.split(",") if item.strip()]:
            source = resolve_input(name, out, env_box)
            if source is None:
                print(f"[skip] {name}: not present")
                continue
            size = source.stat().st_size
            runs = args.runs_large if size > (16 << 20) else args.runs
            target = out / "packed" / f"{source.stem}.packbench.exe"
            target.parent.mkdir(parents=True, exist_ok=True)
            wall, peak_ws, peak_commit = [], [], []
            for _ in range(runs):
                if target.exists():
                    target.unlink()
                result = bc.run_measured(
                    [sys.executable, "-c", _PEAK_WRAPPER, args.tree.resolve() / "lethe.py",
                     "--stub-path", stub, "--level", str(args.level), source, target],
                    cwd=args.tree.resolve(),
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
                peak = PEAK_RE.search(result.stdout)
                if result.exit_code != 0 or peak is None:
                    raise bc.BenchError(f"pack of {name} failed:\n"
                                        + (result.stdout + result.stderr).decode(
                                            errors="replace")[-2000:])
                wall.append(result.wall_ms / 1000.0)
                peak_ws.append(int(peak.group(1)) / 1048576)
                peak_commit.append(int(peak.group(2)) / 1048576)
            entry = {
                "input_bytes": size,
                "output_bytes": target.stat().st_size,
                "seconds": bc.summarize(wall),
                "peak_working_set_mib": bc.summarize(peak_ws),
                "peak_commit_mib": bc.summarize(peak_commit),
            }
            report["inputs"][name] = entry
            print(f"{name:<12} {size / 1048576:7.1f} MiB -> "
                  f"{entry['output_bytes'] / 1048576:6.1f} MiB  "
                  f"time {bc.fmt(entry['seconds'], 's')}  "
                  f"peakWS {entry['peak_working_set_mib']['median']:.0f} MiB  "
                  f"peakCommit {entry['peak_commit_mib']['median']:.0f} MiB")
        target = args.json or (out / f"pack-{time.strftime('%Y%m%d-%H%M%S')}.json")
        bc.write_json(target, report)
        print(f"JSON: {target}")
    except bc.BenchError as exc:
        print(f"bench_pack: FAILED\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
