#!/usr/bin/env python3
"""Differential oracle for the Lethe LLVM obfuscation pass.

The pass (``obfuscation/src/LetheObfuscation.cpp``) is only useful if it is
semantics-preserving: every transform it applies (control-flow flattening,
opaque predicates, MBA substitution, bogus control flow) must leave a
program's observable behaviour identical. This module proves that directly:
build every corpus program once with no obfuscation (the baseline) and once
per ``(level, transform toggles, seed)``, run both, and assert the captured
``(exit_code, stdout)`` is byte-identical.

It runs the flow that works on Windows with the prebuilt LLVM 18 release --
the standalone ``lethe-obf`` driver between an optimizing ``clang-cl`` step
and a codegen-only ``clang-cl`` step (see ``obf_toolchain.py`` and
``obfuscation/BUILD.md``). The pass-plugin flow is exercised too, but only
where plugins work (not the Windows release; see BUILD.md) or when
``LETHE_OBF_TEST_PLUGIN=1`` asks for it explicitly.

Beyond output equality it also checks that the pass really ran (IR changed,
functions flattened), that unsupported constructs are skipped rather than
transformed, that seeds are reproducible and distinct, that the transforms
survive codegen into the final object, and that no tool-identifying string
leaks into the binaries.

With no toolchain every test that needs one is SKIPPED; set
``LETHE_OBF_REQUIRE=1`` to turn that into a failure (CI). Confirm a real run
by looking for ``N passed`` rather than ``N skipped``.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import obf_toolchain as T  # noqa: E402

TOOLCHAIN, _WHY = T.discover()
CORPUS = T.corpus()

if TOOLCHAIN is None and os.environ.get("LETHE_OBF_REQUIRE") == "1":
    raise RuntimeError(f"LETHE_OBF_REQUIRE=1 but the toolchain is missing: {_WHY}")

_SKIP_REASON = ("Lethe obfuscation toolchain not available: " + _WHY
                + " -- see obfuscation/BUILD.md")
_needs_toolchain = pytest.mark.skipif(TOOLCHAIN is None, reason=_SKIP_REASON)

# One single-transform toggle per transform (isolation), plus all-on.
# String encryption is off by default in the pass; all_on turns it on.
TOGGLE_SETS = {
    "all_on": dict(flatten=True, opaque=True, mba=True, bcf=True, strenc=True),
    "flatten_only": dict(flatten=True, opaque=False, mba=False, bcf=False),
    "opaque_only": dict(flatten=False, opaque=True, mba=False, bcf=False),
    "mba_only": dict(flatten=False, opaque=False, mba=True, bcf=False),
    "bcf_only": dict(flatten=False, opaque=False, mba=False, bcf=True),
    "strenc_only": dict(flatten=False, opaque=False, mba=False, bcf=False,
                        strenc=True),
}
LEVELS = (1, 2, 3)
FIXED_SEED = "0xC0FFEE1234ABCDEF"
EXTRA_SEEDS = ("1", "0xDEADBEEF", "9f1c2e7-release-2026.11")


def _ids(p: Path) -> str:
    return p.name.replace(".", "_")


# ---------------------------------------------------------------------------
# shared, per-session artifacts: one baseline exe + one optimized .bc per file
# ---------------------------------------------------------------------------

class _Artifacts:
    def __init__(self, root: Path):
        self.root = root
        self._baseline: "dict[str, tuple[int, str]]" = {}
        self._bc: "dict[str, Path]" = {}

    def baseline(self, src: Path) -> "tuple[int, str]":
        if src.name not in self._baseline:
            exe = self.root / f"{src.stem}.base{T.EXE}"
            TOOLCHAIN.build_baseline(src, exe)
            self._baseline[src.name] = T.run_exe(exe)
        return self._baseline[src.name]

    def bitcode(self, src: Path) -> Path:
        if src.name not in self._bc:
            bc = self.root / f"{src.stem}.O2.bc"
            TOOLCHAIN.emit_bc(src, bc)
            self._bc[src.name] = bc
        return self._bc[src.name]


@pytest.fixture(scope="session")
def art(tmp_path_factory) -> _Artifacts:
    if TOOLCHAIN is None:
        pytest.skip(_SKIP_REASON)
    return _Artifacts(tmp_path_factory.mktemp("lethe_obf_oracle"))


def _obf_build(art: _Artifacts, src: Path, out: Path, *, level: int, seed: str,
               toggles: "dict[str, bool] | None" = None, stats: bool = False,
               asm: bool = False) -> "tuple[tuple[int, str], dict]":
    """bitcode -> lethe-obf -> codegen -> link -> run."""
    out.mkdir(parents=True, exist_ok=True)
    obc = out / f"{src.stem}.obf.bc"
    report = TOOLCHAIN.obfuscate(art.bitcode(src), obc, level=level, seed=seed,
                                 toggles=toggles, stats=stats)
    obj = out / f"{src.stem}.obf.obj"
    asm_path = out / f"{src.stem}.obf.asm" if asm else None
    TOOLCHAIN.codegen(obc, obj, src, asm=asm_path)
    exe = out / f"{src.stem}.obf{T.EXE}"
    TOOLCHAIN.link(obj, exe, src)
    info = {"bc": obc, "obj": obj, "exe": exe, "asm": asm_path,
            "stats": T.parse_stats(report) if stats else None}
    return T.run_exe(exe), info


# ---------------------------------------------------------------------------
# corpus sanity (no toolchain needed)
# ---------------------------------------------------------------------------

def test_corpus_is_nonempty_and_covers_the_required_shapes():
    names = {p.name for p in CORPUS}
    required = {
        "cxx_exceptions.cpp",   # invoke / funclet EH pads
        "cxx_virtual.cpp",      # virtual calls, variadic musttail thunk
        "switch_vm.c",          # switch-heavy
        "loops_phi.c",          # loops with PHIs
        "recursion.c",          # recursion
        "int64_edges.c",        # 64-bit arithmetic edges
        "threads.cpp",          # multi-threaded
        "mini_app.cpp",         # mid-sized real-world-shaped program
        "computed_goto.c",      # indirectbr / blockaddress
        "asm_goto.c",           # callbr
        "musttail.c",           # musttail
        "seh.c",                # SEH funclets + localescape
        "dynamic_alloca.c",     # non-entry alloca / VLA
        "mba_exhaustive.c",     # every MBA site over all uint8 pairs
        "strings.c",            # string encryption: wide, races, skips
    }
    assert required <= names, f"corpus is missing {sorted(required - names)}"


# ---------------------------------------------------------------------------
# the differential matrix
# ---------------------------------------------------------------------------

@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
@pytest.mark.parametrize("level", LEVELS, ids=lambda n: f"level{n}")
@pytest.mark.parametrize("toggle_name", sorted(TOGGLE_SETS))
def test_obfuscated_binary_matches_baseline(art, tmp_path, src, level, toggle_name):
    """Every (file, level, toggle set) must reproduce the baseline exactly."""
    toggles = TOGGLE_SETS[toggle_name]
    got, _ = _obf_build(art, src, tmp_path, level=level, seed=FIXED_SEED,
                        toggles=toggles)
    want = art.baseline(src)
    assert got == want, (
        f"{src.name} diverged at level={level} toggles={toggle_name}: "
        f"baseline={want!r} obfuscated={got!r}")


@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
def test_level_zero_is_a_no_op(art, tmp_path, src):
    """Level 0 must leave the IR untouched (not just behave the same)."""
    bc = art.bitcode(src)
    out = tmp_path / f"{src.stem}.l0.bc"
    TOOLCHAIN.obfuscate(bc, out, level=0, seed=FIXED_SEED)
    assert TOOLCHAIN.disassemble_ir(out).splitlines()[1:] == \
        TOOLCHAIN.disassemble_ir(bc).splitlines()[1:]
    got, _ = _obf_build(art, src, tmp_path / "run", level=0, seed=FIXED_SEED)
    assert got == art.baseline(src)


# ---------------------------------------------------------------------------
# the pass really runs, and skips what it must skip
# ---------------------------------------------------------------------------

@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
def test_pass_actually_transforms_the_ir(art, tmp_path, src):
    """A zero exit code proves nothing: show the IR changed and at least one
    function per file was flattened and tangled."""
    bc = art.bitcode(src)
    out = tmp_path / f"{src.stem}.l3.bc"
    rows = T.parse_stats(TOOLCHAIN.obfuscate(bc, out, level=3, seed=FIXED_SEED,
                                             stats=True))
    assert rows, "lethe-obf printed no per-function report"
    if sum(r["i0"] or 0 for r in rows) < 10:
        pytest.skip(f"{src.name} has < 10 IR instructions after -O2; nothing to prove")
    assert TOOLCHAIN.disassemble_ir(out).splitlines()[1:] != \
        TOOLCHAIN.disassemble_ir(bc).splitlines()[1:]
    assert sum((r["mba"] or 0) + (r["opaque"] or 0) + (r["bcf"] or 0)
               for r in rows) > 0
    flattened = [r for r in rows if r["flat"] == "yes"]
    for r in flattened:
        assert r["b1"] > r["b0"], r
    # Every multi-block function is either flattened or names the construct
    # that made flattening refuse it.
    unexplained = [r for r in rows if r["b0"] and r["b0"] > 1
                   and r["flat"] in (None, "no:single-block", "no:off")]
    assert not unexplained, unexplained
    assert flattened or all(r["flat"] != "no:single-block"
                            for r in rows if r["b0"] and r["b0"] > 1), rows


# (file, expected flatten skip reason, function-name predicate)
_SKIP_CASES = [
    ("cxx_exceptions.cpp", "invoke", lambda fn: True),
    ("mini_app.cpp", "invoke", lambda fn: True),
    ("seh.c", "invoke", lambda fn: fn == "guarded"),
    ("computed_goto.c", "blockaddress", lambda fn: fn == "interp"),
    # classify() is inlined into main at -O2; the callbr travels with it
    ("asm_goto.c", "callbr", lambda fn: fn in ("classify", "main")),
    ("musttail.c", "musttail", lambda fn: fn == "step_even"),
    ("musttail.c", "musttail", lambda fn: fn == "step_odd"),
    ("cxx_virtual.cpp", "musttail", lambda fn: "?vf@VC@@" in fn),
]


@_needs_toolchain
@pytest.mark.parametrize("case", _SKIP_CASES,
                         ids=[f"{c[0]}-{c[1]}-{i}" for i, c in enumerate(_SKIP_CASES)])
def test_unsupported_constructs_are_skipped_not_transformed(art, tmp_path, case):
    name, reason, pick = case
    src = T.CORPUS_DIR / name
    rows = T.parse_stats(TOOLCHAIN.obfuscate(
        art.bitcode(src), tmp_path / "o.bc", level=3, seed=FIXED_SEED, stats=True))
    hits = [r for r in rows if r["fn"] and pick(r["fn"])]
    assert hits, f"no matching function in {name}: {[r['fn'] for r in rows]}"
    assert any(r["flat"] == f"no:{reason}" for r in hits), (
        f"expected flatten=no:{reason} in {name}, got "
        f"{[(r['fn'], r['flat']) for r in hits]}")


# ---------------------------------------------------------------------------
# seeds: reproducible for one seed, different across seeds, all correct
# ---------------------------------------------------------------------------

@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
def test_seeds_are_reproducible_distinct_and_correct(art, tmp_path, src):
    want = art.baseline(src)
    bc = art.bitcode(src)
    digests = {}
    for i, seed in enumerate(EXTRA_SEEDS):
        a, b = tmp_path / f"s{i}a.bc", tmp_path / f"s{i}b.bc"
        TOOLCHAIN.obfuscate(bc, a, level=2, seed=seed)
        TOOLCHAIN.obfuscate(bc, b, level=2, seed=seed)
        assert a.read_bytes() == b.read_bytes(), f"seed {seed!r} not reproducible"
        digests[seed] = a.read_bytes()
        got, _ = _obf_build(art, src, tmp_path / f"run{i}", level=2, seed=seed)
        assert got == want, f"{src.name} diverged with seed {seed!r}"
    blobs = list(digests.values())
    assert len(set(blobs)) == len(blobs), f"two seeds produced identical code for {src.name}"


SWEEP_SEEDS = int(os.environ.get("LETHE_OBF_SWEEP_SEEDS", "8"))


@pytest.mark.slow
@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
def test_seed_sweep(art, tmp_path, src):
    """Which blocks get split / predicated / MBA'd is seed-driven, so a bug
    can hide behind one seed. Sweep LETHE_OBF_SWEEP_SEEDS seeds (default 8)
    at levels 1 and 3, all transforms on."""
    from concurrent.futures import ThreadPoolExecutor

    want = art.baseline(src)
    art.bitcode(src)  # build once before fanning out

    def one(job):
        i, level = job
        got, _ = _obf_build(art, src, tmp_path / f"{level}_{i}", level=level,
                            seed=f"sweep-{i}")
        return job, got

    jobs = [(i, lv) for i in range(SWEEP_SEEDS) for lv in (1, 3)]
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        bad = [(job, got) for job, got in ex.map(one, jobs) if got != want]
    assert not bad, f"{src.name}: {len(bad)}/{len(jobs)} seeds diverged, e.g. {bad[0]}"


@_needs_toolchain
@pytest.mark.parametrize("src", [T.CORPUS_DIR / "switch_vm.c", T.CORPUS_DIR / "mini_app.cpp"],
                         ids=_ids)
def test_object_file_is_reproducible_for_a_seed(art, tmp_path, src):
    """Same seed -> byte-identical .obj (/Brepro): a release can be rebuilt
    exactly for a crash repro. A different seed -> a different .text."""
    _, i1 = _obf_build(art, src, tmp_path / "a", level=3, seed="build-42")
    _, i2 = _obf_build(art, src, tmp_path / "b", level=3, seed="build-42")
    _, i3 = _obf_build(art, src, tmp_path / "c", level=3, seed="build-43")
    assert i1["obj"].read_bytes() == i2["obj"].read_bytes()
    assert i1["obj"].read_bytes() != i3["obj"].read_bytes()


# ---------------------------------------------------------------------------
# the transforms survive into the final object
# ---------------------------------------------------------------------------

_SURVIVAL_FILES = [T.CORPUS_DIR / n for n in
                   ("arithmetic.c", "switch_vm.c", "loops_phi.c", "mini_app.cpp")]


@_needs_toolchain
@pytest.mark.parametrize("src", _SURVIVAL_FILES, ids=_ids)
def test_dispatcher_and_predicates_survive_codegen(art, tmp_path, src):
    """Every dispatcher case constant and every opaque-predicate load must
    still be in the final -O2 machine code (nothing folded them away)."""
    got, info = _obf_build(art, src, tmp_path, level=2, seed=FIXED_SEED,
                           stats=True, asm=True)
    assert got == art.baseline(src)
    asm = info["asm"].read_text(errors="replace")
    ir = TOOLCHAIN.disassemble_ir(info["bc"])
    cases = T.dispatcher_case_constants(ir)
    assert cases, "no flattening dispatcher in the obfuscated IR"
    imms = T.asm_immediates(asm)
    missing = [c for c in cases if c not in imms]
    assert not missing, f"{len(missing)}/{len(cases)} dispatcher states folded away"
    predicates = sum(r["opaque"] + r["bcf"] for r in info["stats"] if r["opaque"] is not None)
    loads = asm.count(".Llethe.opaque]")
    # one volatile load per predicate, plus a load+store in each bogus block
    assert predicates > 0 and loads >= predicates, (predicates, loads)


@_needs_toolchain
@pytest.mark.parametrize("src", [T.CORPUS_DIR / "arithmetic.c", T.CORPUS_DIR / "int64_edges.c"],
                         ids=_ids)
def test_mba_survives_codegen(art, tmp_path, src):
    """MBA rewrites must still be in the machine code: every identity turns one
    instruction into at least three, so the final instruction count must grow
    by at least one per rewrite even after the DAG combiner, CSE of shared
    sub-terms and lea-forming. Folding them back would show ~0 growth."""
    _, base = _obf_build(art, src, tmp_path / "b", level=0, seed=FIXED_SEED, asm=True)
    _, mba = _obf_build(art, src, tmp_path / "m", level=3, seed=FIXED_SEED, asm=True,
                        stats=True, toggles=TOGGLE_SETS["mba_only"])
    rewrites = sum(r["mba"] for r in mba["stats"] if r["mba"] is not None)
    grew = (T.count_instructions(mba["asm"].read_text(errors="replace"))
            - T.count_instructions(base["asm"].read_text(errors="replace")))
    assert rewrites > 0
    assert grew >= rewrites, f"only +{grew} instructions for {rewrites} MBA rewrites"


@_needs_toolchain
def test_reoptimizing_the_output_undoes_part_of_the_mba(art, tmp_path):
    """Documents WHY codegen uses -disable-llvm-passes: re-running -O2 on the
    obfuscated bitcode lets InstCombine fold several MBA identities (the
    xor/and/or forms) back, so the machine code shrinks toward the original."""
    src = T.CORPUS_DIR / "arithmetic.c"
    _, mba = _obf_build(art, src, tmp_path / "m", level=3, seed=FIXED_SEED,
                        toggles=TOGGLE_SETS["mba_only"], asm=True)
    asm_re = tmp_path / "re.asm"
    TOOLCHAIN.codegen(mba["bc"], tmp_path / "re.obj", src, asm=asm_re, reoptimize=True)
    _, base = _obf_build(art, src, tmp_path / "b", level=0, seed=FIXED_SEED, asm=True)
    kept = T.count_instructions(mba["asm"].read_text(errors="replace"))
    refolded = T.count_instructions(asm_re.read_text(errors="replace"))
    baseline = T.count_instructions(base["asm"].read_text(errors="replace"))
    assert kept > refolded >= baseline * 0.5, (kept, refolded, baseline)


@_needs_toolchain
@pytest.mark.parametrize("src", [T.CORPUS_DIR / "switch_vm.c", T.CORPUS_DIR / "cxx_exceptions.cpp",
                                 T.CORPUS_DIR / "strings.c"],
                         ids=_ids)
@pytest.mark.parametrize("strenc", (False, True), ids=("default", "strenc"))
def test_no_tool_identifying_strings_in_binaries(art, tmp_path, src, strenc):
    """IR names (lethe.*), the private opaque global and the string-encryption
    helper and globals must not reach the object or the linked image."""
    _, info = _obf_build(art, src, tmp_path, level=3, seed=FIXED_SEED,
                         toggles={"strenc": True} if strenc else None)
    for f in (info["obj"], info["exe"]):
        blob = f.read_bytes().lower()
        assert b"lethe" not in blob.replace(b"lethe_skip", b""), f"'lethe' found in {f.name}"


# ---------------------------------------------------------------------------
# string encryption
# ---------------------------------------------------------------------------

_SECRETS = ("corpus-secret-zero", "corpus-secret-one", "corpus-secret-race-",
            "corpus-secret-wprintf")


def _contains(blob: bytes, text: str) -> bool:
    return text.encode("ascii") in blob or text.encode("utf-16-le") in blob


@_needs_toolchain
@pytest.mark.parametrize("level", LEVELS, ids=lambda n: f"level{n}")
def test_strenc_removes_plaintext_and_keeps_behaviour(art, tmp_path, level):
    """With -lethe-strenc the guarded strings are absent from the object and the
    image, the output is unchanged (32 threads race to the first use of one
    string), and what the pass must leave alone stays: a lethe_skip function's
    literal and strings reached through a global initializer."""
    src = T.CORPUS_DIR / "strings.c"
    plain, plain_info = _obf_build(art, src, tmp_path / "off", level=level,
                                   seed=FIXED_SEED)
    for secret in _SECRETS:
        assert _contains(plain_info["exe"].read_bytes(), secret), secret
    got, info = _obf_build(art, src, tmp_path / "on", level=level, seed=FIXED_SEED,
                           toggles={"strenc": True}, stats=True)
    assert got == art.baseline(src) == plain
    assert "race=32" in got[1]
    for f in (info["obj"], info["exe"]):
        blob = f.read_bytes()
        leaked = [s for s in _SECRETS if _contains(blob, s)]
        assert not leaked, (f.name, leaked)
        assert _contains(blob, "corpus-skip-literal"), f.name
        assert _contains(blob, "corpus-table-beta"), f.name


@_needs_toolchain
def test_strenc_reports_and_skips(art, tmp_path):
    src = T.CORPUS_DIR / "strings.c"
    report = TOOLCHAIN.obfuscate(art.bitcode(src), tmp_path / "o.bc", level=1,
                                 seed=FIXED_SEED, toggles={"strenc": True}, stats=True)
    line = next(l for l in report.splitlines() if "strenc strings=" in l)
    fields = dict(kv.split("=") for kv in line.split()[2:])
    assert int(fields["strings"]) >= 5 and int(fields["skipped"]) >= 3, line


@_needs_toolchain
@pytest.mark.parametrize("src", CORPUS, ids=_ids)
def test_strenc_seed_sweep(art, tmp_path, src):
    """The keys are seed-driven: every corpus program stays correct with string
    encryption on across several seeds, alone and with every transform."""
    want = art.baseline(src)
    for i, seed in enumerate(EXTRA_SEEDS):
        for name in ("strenc_only", "all_on"):
            got, _ = _obf_build(art, src, tmp_path / f"{name}{i}", level=2, seed=seed,
                                toggles=TOGGLE_SETS[name])
            assert got == want, f"{src.name} diverged: seed={seed!r} toggles={name}"


@_needs_toolchain
@pytest.mark.skipif(not T.IS_WINDOWS, reason="clang-cl /Zi path is Windows-specific")
@pytest.mark.parametrize("src", [T.CORPUS_DIR / "loops_phi.c", T.CORPUS_DIR / "cxx_exceptions.cpp"],
                         ids=_ids)
def test_debug_info_build_is_valid_and_correct(art, tmp_path, src):
    """/Zi: flattening demotes values that dbg intrinsics refer to; the driver's
    verifier and codegen must accept it and behaviour must not change."""
    bc = tmp_path / "g.bc"
    TOOLCHAIN.emit_bc(src, bc, extra=["/Zi"])
    obc = tmp_path / "g.obf.bc"
    TOOLCHAIN.obfuscate(bc, obc, level=3, seed=FIXED_SEED)
    obj = tmp_path / "g.obj"
    TOOLCHAIN.codegen(obc, obj, src, extra=["/Zi"])
    exe = tmp_path / f"g{T.EXE}"
    TOOLCHAIN.link(obj, exe, src, extra=["/Zi"])
    assert T.run_exe(exe) == art.baseline(src)


# ---------------------------------------------------------------------------
# optional: the pass-plugin flow, where plugins work
# ---------------------------------------------------------------------------

PLUGIN = T.find_plugin()
_PLUGIN_OK = PLUGIN is not None and (not T.IS_WINDOWS
                                     or os.environ.get("LETHE_OBF_TEST_PLUGIN") == "1")


@_needs_toolchain
@pytest.mark.skipif(not _PLUGIN_OK, reason=(
    "pass-plugin flow not tested here: no plugin built, or Windows (the "
    "prebuilt clang.exe exports no LLVM symbols; loading the plugin crashes "
    "clang -- see BUILD.md). Set LETHE_OBF_TEST_PLUGIN=1 to try anyway."))
@pytest.mark.parametrize("src", CORPUS if _PLUGIN_OK else CORPUS[:1], ids=_ids)
def test_plugin_flow_matches_baseline(art, tmp_path, src):
    exe = tmp_path / f"{src.stem}.plug{T.EXE}"
    env = {**os.environ, "LETHE_OBF_SEED": FIXED_SEED, "LETHE_OBF_LEVEL": "2"}
    if T.IS_WINDOWS:
        cmd = [TOOLCHAIN.cc, *TOOLCHAIN._lang_flags(src), f"/clang:-fpass-plugin={PLUGIN}",
               str(src), f"/Fe{exe}"]
    else:
        cmd = [TOOLCHAIN.cc, *TOOLCHAIN._lang_flags(src), f"-fpass-plugin={PLUGIN}",
               str(src), "-o", str(exe), "-pthread"]
        if TOOLCHAIN.is_cxx(src):
            cmd.append("-lstdc++")
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env,
                          timeout=T.COMPILE_TIMEOUT_S, errors="replace")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert T.run_exe(exe) == art.baseline(src)


def _main() -> int:
    """Allow ``python obfuscation/tests/test_oracle.py`` directly."""
    return pytest.main([str(HERE / "test_oracle.py"), "-q", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(_main())
