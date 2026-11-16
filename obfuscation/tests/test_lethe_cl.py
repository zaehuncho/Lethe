"""obfuscation/tools/lethe_cl.py: the clang-cl compiler launcher.

Parsing tests need no toolchain; the build tests run real compiles through
the launcher and compare the program against the plain -O2 baseline.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import obf_toolchain as T  # noqa: E402

LAUNCHER = HERE.parent / "tools" / "lethe_cl.py"


@pytest.fixture(scope="module")
def cl():
    spec = importlib.util.spec_from_file_location("lethe_cl_under_test", LAUNCHER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_not_a_compile_is_passed_through(cl):
    assert cl.split_args(["a.obj", "/Fe:a.exe"]) is None
    assert cl.split_args(["/E", "/c", "a.c"]) is None


def test_case_sensitive_msvc_options(cl):
    plan = cl.split_args(["/c", "a.c", "-fomit-frame-pointer", "/Fobuild\\a.obj",
                          "/C", "/clang:-mavx2", "/clang:-MD", "/clang:-MFa.d"])
    assert plan["obj_out"] == "build\\a.obj"
    assert "-fomit-frame-pointer" in plan["common"]
    assert "/C" in plan["common"]
    assert "/clang:-mavx2" in plan["common"]          # codegen flag: both steps
    assert plan["step1"] == ["/clang:-MD", "/clang:-MFa.d"]  # deps: step 1 only


def test_language_and_dependency_flags_never_reach_codegen(cl):
    plan = cl.split_args(["/nologo", "/TP", "/EHsc", "/showIncludes", "/c",
                          "/Tpweird.inl", "/Fo:x.obj", "/FA", "/Fax.asm",
                          "/Yustdafx.h", "-Xclang", "-fno-foo", "/D", "X=1"])
    assert plan["sources"] == ["weird.inl"]
    assert plan["obj_out"] == "x.obj"
    for flag in ("/TP", "/showIncludes", "/Yustdafx.h"):
        assert flag in plan["step1"] and flag not in plan["common"]
    assert plan["step3"] == ["/FA", "/Fax.asm"]
    assert plan["common"][-4:] == ["-Xclang", "-fno-foo", "/D", "X=1"]


def test_cmake_ninja_command_shape(cl):
    """Exactly what CMake's Ninja generator emits for clang-cl (seen in this
    repo's own build log): deps via -clang:-M*, then "-c -- <src>"."""
    args = ["/nologo", "-TP", "-DUNICODE", "-ID:\\llvm\\include", "/O2", "-MD", "/GR-",
            "-clang:-MD", "-clang:-MTfoo.cpp.obj", "-clang:-MFfoo.cpp.obj.d",
            "/Fofoo.cpp.obj", "/Fdfoo.pdb", "-c", "--", "C:\\src\\foo.cpp"]
    plan = cl.split_args(args)
    assert plan["sources"] == ["C:\\src\\foo.cpp"]
    assert plan["obj_out"] == "foo.cpp.obj"
    assert "--" not in plan["common"]
    assert "-MD" in plan["common"]  # the CRT flag, NOT a dependency flag
    assert plan["step1"] == ["-TP", "-clang:-MD", "-clang:-MTfoo.cpp.obj",
                             "-clang:-MFfoo.cpp.obj.d"]


def test_compile_without_a_source_fails_loudly(cl):
    with pytest.raises(SystemExit):
        cl.split_args(["/c", "/O2", "notasource.txt"])


def test_response_file_is_expanded(cl, tmp_path):
    rsp = tmp_path / "args.rsp"
    rsp.write_text('/O2 /c "dir with space\\a.c" /Foout.obj', encoding="utf-8")
    plan = cl.split_args(cl._expand_rsp([f"@{rsp}"]))
    assert plan["sources"] == ["dir with space\\a.c"]
    assert plan["obj_out"] == "out.obj" and "/O2" in plan["common"]


TOOLCHAIN, _WHY = T.discover()


@pytest.mark.skipif(TOOLCHAIN is None or not T.IS_WINDOWS,
                    reason="needs lethe-obf + clang-cl (Windows): " + _WHY)
@pytest.mark.parametrize("name,flags", [
    ("switch_vm.c", ["/O2"]),
    ("cxx_exceptions.cpp", ["/O2", "/EHsc", "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"]),
    ("int64_edges.c", ["/O2", "/TP"]),  # /TP must not reach the bitcode step
])
def test_launcher_builds_an_obfuscated_program(tmp_path, name, flags):
    src = T.CORPUS_DIR / name
    base = tmp_path / f"base{T.EXE}"
    subprocess.run([TOOLCHAIN.cc, "/nologo", *flags, str(src), f"/Fe{base}"],
                   check=True, capture_output=True)
    obj = tmp_path / "out" / "x.obj"
    obj.parent.mkdir()
    env = {**os.environ, "LETHE_OBF_LEVEL": "2", "LETHE_OBF_SEED": "launcher-test",
           "LETHE_OBF_STATS": "1", "LETHE_OBF_DRIVER": str(TOOLCHAIN.driver)}
    proc = subprocess.run([sys.executable, str(LAUNCHER), TOOLCHAIN.cc, "/nologo", *flags,
                           "/c", str(src), f"/Fo{obj}"],
                          capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rows = T.parse_stats(proc.stderr)
    assert any(r["flat"] == "yes" for r in rows), proc.stderr  # it really ran
    exe = tmp_path / f"obf{T.EXE}"
    subprocess.run([TOOLCHAIN.cc, "/nologo", str(obj), f"/Fe{exe}"],
                   check=True, capture_output=True)
    assert T.run_exe(exe) == T.run_exe(base)
