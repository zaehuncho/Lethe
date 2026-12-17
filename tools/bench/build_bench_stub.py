#!/usr/bin/env python3
"""Build a benchmark copy of the native stub from the current worktree sources.

The stub is configured exactly like a normal Release build except for an
optional fixed opcode-shuffle seed (so two builds being compared run identical
handler variants) and the optional diagnostic ``LETHE_BENCH_TIMING`` switch.
The DLL and a bench-only manifest (needed by the virtualization path) are
copied to ``<out>/stubs/<name>.dll``.  Tracked prebuilt files are never touched.

    python tools/bench/build_bench_stub.py --name base
    python tools/bench/build_bench_stub.py --name base-timing --timing
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402

sys.path.insert(0, str(bc.ROOT))
from daedalus import shuffle_opcodes  # noqa: E402


def build(name: str, seed: str, timing: bool, out: Path) -> Path:
    if re.fullmatch(r"(?:[0-9a-f]{2})+", seed) is None:
        raise bc.BenchError("--seed must be an even-length lowercase hex string")
    build_dir = out / f"build-{name}"
    if build_dir.exists():
        shutil.rmtree(build_dir)
    bc.check_call([
        "cmake", "-S", bc.ROOT / "stub", "-B", build_dir,
        "-G", "Visual Studio 17 2022", "-A", "x64",
        f"-DPython3_EXECUTABLE={sys.executable}",
        f"-DDVM_SHUFFLE_SEED={seed}",
        "-DBUILD_TESTING=OFF",
        f"-DLETHE_BENCH_TIMING={'ON' if timing else 'OFF'}",
    ])
    bc.check_call(["cmake", "--build", build_dir, "--config", "Release",
                   "--parallel", "4"])
    built = build_dir / "Release" / "lethe_stub_x64.dll"
    if not built.is_file():
        raise bc.BenchError(f"stub build produced no DLL: {built}")
    stubs = out / "stubs"
    stubs.mkdir(parents=True, exist_ok=True)
    target = stubs / f"{name}.dll"
    shutil.copyfile(built, target)
    data = target.read_bytes()
    shuffled = shuffle_opcodes.generate_shuffle(bytes.fromhex(seed))
    manifest = {
        "schema": 1,
        "artifact": target.name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "dvm_shuffle_seed": seed,
        "dvm_handler_variant_sha256": shuffled["handler_variant_sha256"],
        "dvm_rolling": False,
        "dvm_paged_runtime": True,
        "dvm_block_runtime": True,
        "bench_timing": timing,
        "provenance_status": "bench-only",
    }
    Path(str(target) + ".manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="ascii")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", required=True)
    parser.add_argument("--seed", default="5a" * 32,
                        help="64 hex digits (virtualization requires a 32-byte seed)")
    parser.add_argument("--timing", action="store_true",
                        help="compile with -DLETHE_BENCH_TIMING=ON (never ship)")
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    args = parser.parse_args(argv)
    try:
        target = build(args.name, args.seed, args.timing, args.out.resolve())
    except bc.BenchError as exc:
        print(f"build_bench_stub: FAILED\n{exc}", file=sys.stderr)
        return 1
    print(f"{target}  sha256={hashlib.sha256(target.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
