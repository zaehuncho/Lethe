#!/usr/bin/env python3
"""Differential oracle for the Lethe LLVM obfuscation pass plugin.

The pass (``obfuscation/src/LetheObfuscation.cpp``) is only useful if it is
semantics-preserving: every transform it applies (control-flow flattening,
opaque predicates, MBA substitution, bogus control flow) must leave a
program's observable behavior identical. This module proves that directly,
the same way ``tests/test_mba.py`` proves the Daedalus VM's MBA rewriter:
compile a small C corpus once with no plugin (the baseline) and once per
``(LETHE_OBF_LEVEL, transform-toggle combination)``, run both, and assert the
captured ``(exit_code, stdout)`` is byte-identical.

This is a build/runtime oracle, not a unit test of the pass's C++ internals
-- it needs a real `clang` and a real compiled plugin binary to mean
anything. On a box without an LLVM toolchain it must no-op cleanly.

Environment contract
---------------------
- ``clang`` (or ``clang-cl``) must be resolvable via ``shutil.which`` on
  ``PATH``.
- The compiled plugin is located via the ``LETHE_OBF_PLUGIN`` environment
  variable (an explicit path to ``LetheObfuscation.dll``/``.so``/``.dylib``).
  If unset, this module falls back to the same two conventional locations
  ``lethe.py --llvm-obf-level`` checks: ``stub/prebuilt/`` and
  ``obfuscation/build/`` (including a ``Release`` subdirectory, for the
  Visual Studio generator).
- If either is missing, every test in this module is SKIPPED (not failed,
  not errored) with a message naming what is missing. Running
  ``pytest obfuscation/tests/test_oracle.py`` on a machine with no LLVM
  install must exit clean.

See ``obfuscation/BUILD.md`` for how to build the plugin and point this
test at it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
CORPUS_DIR = HERE / "corpus"

CLANG = shutil.which("clang") or shutil.which("clang-cl")

_PLUGIN_NAMES = (
    "LetheObfuscation.dll",
    "LetheObfuscation.so",
    "LetheObfuscation.dylib",
)


def _find_plugin() -> "Path | None":
    """Resolve the compiled plugin the same way ``lethe.py`` does.

    ``LETHE_OBF_PLUGIN`` wins if set (and must point at an existing file);
    otherwise fall back to ``stub/prebuilt/`` and ``obfuscation/build/``
    (plus the Visual Studio ``Release``/``Debug`` subdirectories).
    """
    env = os.environ.get("LETHE_OBF_PLUGIN")
    if env:
        candidate = Path(env)
        return candidate if candidate.is_file() else None

    search_dirs = (
        REPO_ROOT / "stub" / "prebuilt",
        REPO_ROOT / "obfuscation" / "build",
        REPO_ROOT / "obfuscation" / "build" / "Release",
        REPO_ROOT / "obfuscation" / "build" / "Debug",
    )
    for base in search_dirs:
        for name in _PLUGIN_NAMES:
            candidate = base / name
            if candidate.is_file():
                return candidate
    return None


PLUGIN = _find_plugin()
CORPUS = sorted(CORPUS_DIR.glob("*.c"))

_SKIP_REASON = (
    "LLVM toolchain not available for the obfuscation oracle: "
    + ("clang/clang-cl not found on PATH" if CLANG is None else "clang OK")
    + "; "
    + (
        "LetheObfuscation plugin not found (set LETHE_OBF_PLUGIN=path/to/"
        "LetheObfuscation.dll or build it into stub/prebuilt/ or "
        "obfuscation/build/)"
        if PLUGIN is None
        else "plugin OK"
    )
    + " -- see obfuscation/BUILD.md"
)

_needs_llvm = pytest.mark.skipif(CLANG is None or PLUGIN is None, reason=_SKIP_REASON)

# One single-transform-only toggle per transform (isolation), plus the
# all-on combination exercised by the default pass behavior.
TOGGLE_SETS = {
    "all_on": dict(flatten=True, opaque=True, mba=True, bcf=True),
    "flatten_only": dict(flatten=True, opaque=False, mba=False, bcf=False),
    "opaque_only": dict(flatten=False, opaque=True, mba=False, bcf=False),
    "mba_only": dict(flatten=False, opaque=False, mba=True, bcf=False),
    "bcf_only": dict(flatten=False, opaque=False, mba=False, bcf=True),
}

LEVELS = (1, 2, 3)

EXE_SUFFIX = ".exe" if os.name == "nt" else ""

# Fixed per-run seed: this oracle checks CORRECTNESS (same input -> same
# output), not seed variation, so every obfuscated compile in this module
# uses one fixed seed to keep the matrix deterministic and reproducible.
FIXED_SEED = "0xC0FFEE1234ABCDEF"

_COMPILE_TIMEOUT_S = 120
_RUN_TIMEOUT_S = 30


def _compile(src: Path, out: Path, *, plugin: "Path | None" = None,
             level: "int | None" = None, toggles: "dict[str, bool] | None" = None,
             seed: str = FIXED_SEED) -> None:
    cmd = [CLANG, "-O2", str(src), "-o", str(out)]
    if plugin is not None:
        cmd.append(f"-fpass-plugin={plugin}")
        cmd += ["-mllvm", f"-lethe-seed={seed}"]
        if level is not None:
            cmd += ["-mllvm", f"-lethe-obf-level={level}"]
        if toggles:
            for name, enabled in toggles.items():
                cmd += ["-mllvm", f"-lethe-{name}={'true' if enabled else 'false'}"]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=_COMPILE_TIMEOUT_S)
    if proc.returncode != 0:
        raise RuntimeError(
            f"clang failed compiling {src.name} "
            f"(plugin={plugin}, level={level}, toggles={toggles}, seed={seed}):\n"
            f"cmd: {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )


def _run(exe: Path) -> "tuple[int, str]":
    proc = subprocess.run(
        [str(exe)], capture_output=True, text=True, timeout=_RUN_TIMEOUT_S)
    return proc.returncode, proc.stdout


@pytest.fixture(scope="module")
def baselines(tmp_path_factory):
    """Compile every corpus file once with NO plugin at -O2; this is the
    ground truth every obfuscated build must match exactly."""
    if CLANG is None or PLUGIN is None:
        pytest.skip(_SKIP_REASON)
    out_dir = tmp_path_factory.mktemp("lethe_obf_baseline")
    results = {}
    for src in CORPUS:
        exe = out_dir / (src.stem + EXE_SUFFIX)
        _compile(src, exe)
        results[src.name] = _run(exe)
    return results


def test_corpus_is_nonempty():
    """Guard against a silently-empty corpus directory making the matrix
    below collect zero real tests."""
    assert CORPUS, f"no .c files found in {CORPUS_DIR}"


@_needs_llvm
@pytest.mark.parametrize("src", CORPUS, ids=lambda p: p.stem)
@pytest.mark.parametrize("level", LEVELS, ids=lambda n: f"level{n}")
@pytest.mark.parametrize("toggle_name", sorted(TOGGLE_SETS))
def test_obfuscated_binary_matches_baseline(
        tmp_path, baselines, src, level, toggle_name):
    """For every corpus file, LETHE_OBF_LEVEL, and transform-toggle
    combination, the obfuscated binary's (exit_code, stdout) must be
    byte-identical to the unobfuscated -O2 baseline."""
    toggles = TOGGLE_SETS[toggle_name]
    exe = tmp_path / (src.stem + EXE_SUFFIX)
    _compile(src, exe, plugin=PLUGIN, level=level, toggles=toggles)
    got = _run(exe)
    want = baselines[src.name]
    assert got == want, (
        f"{src.name} diverged from baseline at level={level} "
        f"toggles={toggle_name} ({toggles}): "
        f"baseline={want!r} obfuscated={got!r}"
    )


@_needs_llvm
@pytest.mark.parametrize("src", CORPUS, ids=lambda p: p.stem)
def test_level_zero_is_a_no_op(tmp_path, baselines, src):
    """LETHE_OBF_LEVEL=0 disables the pass entirely; loading the plugin at
    level 0 must still produce behavior identical to the unobfuscated
    baseline (belt-and-suspenders on top of the per-level matrix above)."""
    exe = tmp_path / (src.stem + EXE_SUFFIX)
    _compile(src, exe, plugin=PLUGIN, level=0)
    got = _run(exe)
    want = baselines[src.name]
    assert got == want, (
        f"{src.name} diverged from baseline at level=0 (should be a no-op): "
        f"baseline={want!r} obfuscated={got!r}"
    )


def _main() -> int:
    """Allow ``python obfuscation/tests/test_oracle.py`` directly, mirroring
    ``tests/test_mba.py``'s standalone runner."""
    import sys
    return pytest.main([str(HERE / "test_oracle.py"), "-q", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(_main())
