#!/usr/bin/env python3
"""Packed-EXE startup overhead versus the unpacked original.

For every input the harness packs one copy per ``--stub`` and then runs the
original and every packed copy in interleaved rounds (ABAB...), so host drift
hits all variants equally.  Reported per variant (median / p10 / p90 / spread):

* ``wall``  -- CreateProcess until the process has exited and its pipes drained.
* ``main``  -- CreateProcess until the probe's main() (probe inputs only; the
  probe prints its QueryPerformanceCounter value, which shares CPython's
  perf_counter timeline).
* stub phases -- when a stub was built with ``-DLETHE_BENCH_TIMING=ON``
  (``build_bench_stub.py --timing``) it writes one LETHE_STUB_TIMING line to
  stderr; the harness reports the median of every phase, plus
  ``pre_stub`` = CreateProcess until pe_loader_run was entered.

Inputs: ``probe-small`` (no payload), ``probe-8m`` / ``probe-64m`` (probe plus
8 / 64 MiB of half-random, half-text read-only data), and real binaries found on
this machine (``gh`` = GitHub CLI, Go; ``node`` = Node.js, MSVC C++), which run
``--version``.  Real binaries are packed from a copy and never modified.

    python tools/bench/bench_startup.py --stub base=.test-bench/stubs/base.dll \
        --stub opt=.test-bench/stubs/opt.dll --inputs probe-small,probe-8m,gh
"""
from __future__ import annotations

import argparse
import hashlib
import random
import re
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PROBE_RE = re.compile(rb"LETHE_PROBE main_qpc=(\d+) freq=(\d+) blob=(\d+)")
TIMING_RE = re.compile(rb"LETHE_STUB_TIMING v1([^\r\n]*)")
REAL_INPUTS = {
    "gh": (Path(r"C:\Program Files\GitHub CLI\gh.exe"), ["--version"]),
    "node": (Path(r"C:\Program Files\nodejs\node.exe"), ["--version"]),
}
PROBE_INPUTS = {"probe-small": 0, "probe-8m": 8 << 20, "probe-64m": 64 << 20}
PHASES = (
    "derive_key", "key_scatter", "meta_decrypt", "meta_inflate", "meta_validate",
    "sections", "headers", "imports", "relocs", "lcfg_restore", "tls", "pdata",
    "memguard", "protect", "lcfg_targets", "antidump", "tls_attach", "done",
)
SECTION_PARTS = (
    "sec_key", "sec_scratch", "sec_gcm", "sec_inflate", "sec_wipe",
    "sec_migrate", "sec_wipe_stored", "tls_threads", "tls_callbacks",
)


def write_blob_obj(path: Path, size: int, seed: int = 0x1E7E) -> None:
    """Emit a one-section AMD64 COFF object defining ``g_bench_blob``.

    Layout of the section: u64 length, then ``size`` bytes alternating 4 KiB
    blocks of seeded random bytes and repeated text (about 2:1 compressible).
    """
    rng = random.Random(seed)
    text = (b"Lethe startup benchmark payload; deterministic filler text. " * 80)[:4096]
    blocks = []
    for index in range((size + 4095) // 4096):
        blocks.append(rng.randbytes(4096) if index % 2 == 0 else text)
    data = struct.pack("<Q", size) + b"".join(blocks)[:size]
    name = b"g_bench_blob\0"
    header_size = 20 + 40
    symtab_offset = header_size + len(data)
    file_header = struct.pack("<HHIIIHH", 0x8664, 1, 0, symtab_offset, 1, 0, 0)
    characteristics = 0x40000040 | 0x00500000  # INIT_DATA | READ | ALIGN_16
    section = struct.pack("<8sIIIIIIHHI", b".rdata", 0, 0, len(data),
                          header_size, 0, 0, 0, 0, characteristics)
    symbol = struct.pack("<IIIhHBB", 0, 4, 0, 1, 0, 2, 0)
    strings = struct.pack("<I", 4 + len(name)) + name
    path.write_bytes(file_header + section + data + symbol + strings)


def build_probe(out: Path, blob_size: int, env: dict[str, str]) -> Path:
    fixtures = out / "fixtures"
    fixtures.mkdir(parents=True, exist_ok=True)
    name = "probe-small" if blob_size == 0 else f"probe-{blob_size >> 20}m"
    exe = fixtures / f"{name}.exe"
    if exe.is_file():
        return exe
    argv = ["cl.exe", "/nologo", "/O2", "/MT", "/W4", "/WX",
            str(FIXTURES / "startup_probe.c"), f"/Fo{fixtures / (name + '.obj')}",
            f"/Fe{exe}"]
    if blob_size:
        blob = fixtures / f"{name}-blob.obj"
        write_blob_obj(blob, blob_size)
        argv[5:5] = ["/DPROBE_WITH_BLOB"]
        argv.append(str(blob))
    argv += ["/link", "/DYNAMICBASE", "/NXCOMPAT", "/INCREMENTAL:NO"]
    bc.check_call(argv, cwd=fixtures, env=env)
    return exe


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(source: Path, stub: Path, out: Path, label: str,
         tree: Path = bc.ROOT, extra: tuple[str, ...] = ()) -> tuple[Path, float]:
    packed_dir = out / "packed"
    packed_dir.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256((sha256(source) + sha256(stub) + str(tree)
                          + " ".join(extra)).encode()).hexdigest()[:12]
    target = packed_dir / f"{source.stem}.{label}.{key}.exe"
    if target.is_file():
        return target, 0.0
    started = time.perf_counter()
    result = bc.run_measured([bc.python_exe(), tree / "lethe.py",
                              "--stub-path", stub, *extra, source, target], cwd=tree)
    elapsed = time.perf_counter() - started
    if result.exit_code != 0 or not target.is_file():
        raise bc.BenchError(
            f"pack failed for {source.name} with {label}: "
            + (result.stdout + result.stderr).decode(errors="replace")[-2000:])
    return target, elapsed


@dataclass
class Variant:
    label: str
    exe: Path
    argv: list[str]
    wall: list[float] = field(default_factory=list)
    main: list[float] = field(default_factory=list)
    pre_stub: list[float] = field(default_factory=list)
    phases: dict[str, list[float]] = field(default_factory=dict)
    failures: int = 0


def parse_timing(stderr: bytes, start_ns: int) -> tuple[dict[str, float], float] | None:
    match = TIMING_RE.search(stderr)
    if not match:
        return None
    fields = dict(item.split("=", 1) for item in match.group(1).decode().split())
    freq = int(fields["freq"])
    to_ms = 1000.0 / freq
    phases = {name: int(fields[name]) * to_ms
              for name in PHASES + SECTION_PARTS if name in fields}
    phases["stub_total"] = sum(int(fields[name]) for name in PHASES) * to_ms
    for name in ("sections_n", "stored_bytes", "plain_bytes"):
        phases[name] = float(fields.get(name, 0))
    pre_stub = (bc.qpc_to_perf_ns(int(fields["entry_qpc"]), freq) - start_ns) / 1e6
    return phases, pre_stub


def run_variant(variant: Variant, reference: bytes | None) -> bytes:
    result = bc.run_measured([variant.exe, *variant.argv], cwd=variant.exe.parent,
                             timeout=120)
    if result.exit_code != 0:
        variant.failures += 1
    variant.wall.append(result.wall_ms)
    probe = PROBE_RE.search(result.stdout)
    if probe:
        main_ns = bc.qpc_to_perf_ns(int(probe.group(1)), int(probe.group(2)))
        variant.main.append((main_ns - result.start_ns) / 1e6)
    timing = parse_timing(result.stderr, result.start_ns)
    if timing:
        phases, pre_stub = timing
        variant.pre_stub.append(pre_stub)
        for name, value in phases.items():
            variant.phases.setdefault(name, []).append(value)
    stdout = PROBE_RE.sub(b"", result.stdout)
    if reference is not None and stdout.strip() != reference.strip():
        variant.failures += 1
    return stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stub", action="append", required=True,
                        help="LABEL=PATH; repeatable")
    parser.add_argument("--tree", action="append", default=[],
                        help="LABEL=DIR: pack that label with another repository tree")
    parser.add_argument("--pack-args", action="append", default=[],
                        help="LABEL=ARGS: extra lethe.py options for that label, "
                             "space-separated (e.g. 'm-mg=--memory-guard')")
    parser.add_argument("--inputs", default="probe-small,probe-8m,probe-64m,gh,node")
    parser.add_argument("--runs", type=int, default=25)
    parser.add_argument("--runs-large", type=int, default=9,
                        help="rounds for inputs whose packed run exceeds 0.5 s")
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        bc.require_quiet_host(args.force)
        out = args.out.resolve()
        stubs = []
        for item in args.stub:
            label, _, path = item.partition("=")
            stubs.append((label, Path(path).resolve()))
        env = None
        report: dict[str, object] = {"inputs": {}, "stubs": {
            label: {"path": str(path), "sha256": sha256(path)} for label, path in stubs}}
        for name in [item.strip() for item in args.inputs.split(",") if item.strip()]:
            if name in PROBE_INPUTS:
                env = env or bc.msvc_environment()
                source, run_args = build_probe(out, PROBE_INPUTS[name], env), []
            elif name in REAL_INPUTS:
                source, run_args = REAL_INPUTS[name]
                if not source.is_file():
                    print(f"[skip] {name}: {source} not present")
                    continue
            else:
                raise bc.BenchError(f"unknown input {name}")
            variants = [Variant("original", source, run_args)]
            pack_seconds = {}
            trees = dict(item.split("=", 1) for item in args.tree)
            extras = {label: tuple(value.split()) for label, value in
                      (item.split("=", 1) for item in args.pack_args)}
            for label, stub in stubs:
                packed, seconds = pack(source, stub, out, label,
                                       Path(trees.get(label, bc.ROOT)).resolve(),
                                       extras.get(label, ()))
                pack_seconds[label] = seconds
                variants.append(Variant(label, packed, run_args))
            reference = run_variant(variants[0], None)
            for variant in variants[1:]:
                run_variant(variant, reference)        # warm-up, discarded below
            for variant in variants:
                variant.wall.clear(); variant.main.clear(); variant.pre_stub.clear()
                variant.phases.clear(); variant.failures = 0
            started = time.perf_counter()
            rounds = args.runs
            for round_index in range(rounds):
                for variant in variants:
                    run_variant(variant, reference)
                if round_index == 0 and max(variants, key=lambda v: v.wall[-1]).wall[-1] > 500:
                    rounds = max(args.runs_large, 1)
                if round_index + 1 >= rounds:
                    break
            entry = {"source": str(source), "source_bytes": source.stat().st_size,
                     "rounds": rounds, "elapsed_s": time.perf_counter() - started,
                     "variants": {}}
            print(f"\n== {name} ({source.stat().st_size / 1048576:.1f} MiB, {rounds} rounds) ==")
            base_wall = bc.summarize(variants[0].wall)["median"]
            base_main = (bc.summarize(variants[0].main)["median"]
                         if variants[0].main else None)
            for variant in variants:
                data: dict[str, object] = {
                    "exe_bytes": variant.exe.stat().st_size,
                    "failures": variant.failures,
                    "wall_ms": bc.summarize(variant.wall),
                }
                line = f"  {variant.label:<12} wall {bc.fmt(data['wall_ms'])}"
                if variant.label != "original":
                    line += f"  [+{data['wall_ms']['median'] - base_wall:.2f} ms]"
                    data["pack_seconds"] = pack_seconds.get(variant.label)
                if variant.main:
                    data["main_ms"] = bc.summarize(variant.main)
                    line += f"\n  {'':<12} main {bc.fmt(data['main_ms'])}"
                    if base_main is not None and variant.label != "original":
                        line += f"  [+{data['main_ms']['median'] - base_main:.2f} ms]"
                if variant.failures:
                    line += f"  !! {variant.failures} output/exit mismatches"
                print(line)
                if variant.pre_stub:
                    data["pre_stub_ms"] = bc.summarize(variant.pre_stub)
                    data["phases_ms"] = {k: bc.summarize(v)
                                         for k, v in variant.phases.items()}
                    phases = data["phases_ms"]
                    print(f"  {'':<12} pre_stub {data['pre_stub_ms']['median']:.2f} ms;"
                          f" stub_total {phases['stub_total']['median']:.2f} ms")
                    parts = [f"{k}={phases[k]['median']:.2f}" for k in PHASES + SECTION_PARTS
                             if k in phases and phases[k]["median"] >= 0.005]
                    print(f"  {'':<12} phases(ms): " + " ".join(parts))
                entry["variants"][variant.label] = data
            report["inputs"][name] = entry
        target = args.json or (out / f"startup-{time.strftime('%Y%m%d-%H%M%S')}.json")
        bc.write_json(target, report)
        print(f"\nJSON: {target}")
    except bc.BenchError as exc:
        print(f"bench_startup: FAILED\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
