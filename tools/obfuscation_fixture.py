#!/usr/bin/env python3
"""Build the compile-time obfuscation release fixture and check it.

Compiles one first-party program (default ``obfuscation/tests/release_fixture.cpp``,
which wraps ``corpus/mini_app.cpp``)
twice with the LLVM 18 toolchain: a plain ``/O2`` build and a build through the
``lethe-obf`` driver (``-lethe-obf-level``, a fixed seed, string encryption).
The obfuscated build must:

* exit 0 and print exactly what the plain build prints;
* have a larger code section (``.text``) than the plain build;
* not contain a string literal the plain build contains (string encryption).

Writes ``plain.exe``, ``obfuscated.exe`` and ``obfuscation_fixture.json`` (tool,
level, seed, hashes, sizes, the checks) to ``--out-dir`` and exits 1 when any
check fails. ``tests/production_corpus.ps1`` runs it for the
``obfuscation.compile_time`` row; the release capture packs ``obfuscated.exe``
with ``--v1-release``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "obfuscation" / "tests"))

import obf_toolchain as T  # noqa: E402

DEFAULT_SOURCE = ROOT / "obfuscation" / "tests" / "release_fixture.cpp"
DEFAULT_SEED = "0x1e7e0bf0f1c57a11"
# A literal mini_app.cpp uses only from instructions, so string encryption
# must take it out of the file.
DEFAULT_PROBE = "arity mismatch calling '"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def text_size(exe: Path) -> int:
    """Virtual size of the PE's ``.text`` section."""
    data = exe.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional = struct.unpack_from("<H", data, pe + 20)[0]
    table = pe + 24 + optional
    for index in range(sections):
        entry = table + 40 * index
        if data[entry:entry + 8].rstrip(b"\0") == b".text":
            return struct.unpack_from("<I", data, entry + 8)[0]
    raise ValueError(f"{exe} has no .text section")


def build(out_dir: Path, *, source: Path, level: int, seed: str,
          strings: bool, probe: str) -> dict:
    toolchain, reason = T.discover()
    if toolchain is None:
        raise RuntimeError(reason)
    out_dir.mkdir(parents=True, exist_ok=True)
    plain = out_dir / "plain.exe"
    obfuscated = out_dir / "obfuscated.exe"
    for stale in (plain, obfuscated):
        stale.unlink(missing_ok=True)
    toolchain.build_baseline(source, plain)
    with tempfile.TemporaryDirectory(dir=out_dir) as work:
        bc = Path(work) / "in.bc"
        obf_bc = Path(work) / "out.bc"
        obj = Path(work) / "out.obj"
        toolchain.emit_bc(source, bc)
        toolchain.obfuscate(bc, obf_bc, level=level, seed=seed,
                            toggles={"strenc": strings})
        toolchain.codegen(obf_bc, obj, source)
        toolchain.link(obj, obfuscated, source)

    plain_exit, plain_out = T.run_exe(plain)
    obf_exit, obf_out = T.run_exe(obfuscated)
    plain_text = text_size(plain)
    obf_text = text_size(obfuscated)
    needle = probe.encode("ascii")
    checks = {
        "plain_exits_zero": plain_exit == 0,
        "plain_prints_output": bool(plain_out.strip()),
        "obfuscated_matches_plain": (obf_exit, obf_out) == (plain_exit, plain_out),
        "code_grew": obf_text > plain_text,
        "probe_in_plain": needle in plain.read_bytes(),
        "probe_hidden": (not strings) or needle not in obfuscated.read_bytes(),
    }
    return {
        "schema": 1,
        "source": source.relative_to(ROOT).as_posix() if source.is_relative_to(ROOT) else source.name,
        "source_sha256": _sha256(source),
        "driver_sha256": _sha256(toolchain.driver),
        "level": level,
        "seed": seed,
        "strings": strings,
        "plain": {"sha256": _sha256(plain), "text_bytes": plain_text, "exit_code": plain_exit},
        "obfuscated": {"sha256": _sha256(obfuscated), "text_bytes": obf_text, "exit_code": obf_exit},
        "stdout_sha256": hashlib.sha256(obf_out.encode("utf-8")).hexdigest(),
        "checks": checks,
        "ok": all(checks.values()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--level", type=int, choices=(1, 2, 3), default=3)
    parser.add_argument("--seed", default=DEFAULT_SEED)
    parser.add_argument("--no-strings", dest="strings", action="store_false")
    parser.add_argument("--probe", default=DEFAULT_PROBE,
                        help="a string literal the source uses only from code")
    args = parser.parse_args(argv)
    try:
        record = build(args.out_dir.resolve(), source=args.source.resolve(),
                       level=args.level, seed=args.seed, strings=args.strings,
                       probe=args.probe)
    except (RuntimeError, OSError, ValueError, T.subprocess.SubprocessError) as exc:
        print(f"obfuscation fixture: {exc}", file=sys.stderr)
        return 1
    (args.out_dir / "obfuscation_fixture.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
