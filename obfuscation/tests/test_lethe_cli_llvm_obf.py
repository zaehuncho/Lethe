"""lethe.py --llvm-obf-level / --llvm-obf-seed plumbing (no toolchain needed).

Lethe never runs the compiler itself; these flags record a hint and print the
commands that apply it at compile time. The commands must describe the flow
that actually works (the lethe-obf driver on Windows -- see BUILD.md), not
``clang-cl -fpass-plugin=...``, which clang-cl 18 ignores with only a warning.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def lethe():
    spec = importlib.util.spec_from_file_location("lethe_cli_under_test", REPO / "lethe.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _touch(p: Path) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"x")
    return p


def test_driver_is_found_and_preferred_over_plugin(lethe, tmp_path):
    exe = "lethe-obf.exe" if os.name == "nt" else "lethe-obf"
    plug = "LetheObfuscation.dll" if os.name == "nt" else "LetheObfuscation.so"
    _touch(tmp_path / "obfuscation" / "build" / plug)
    drv = _touch(tmp_path / "obfuscation" / "build" / exe)
    assert lethe._find_llvm_obf_tool(str(tmp_path)) == ("driver", str(drv))


def test_prebuilt_driver_wins_over_local_build(lethe, tmp_path):
    exe = "lethe-obf.exe" if os.name == "nt" else "lethe-obf"
    _touch(tmp_path / "obfuscation" / "build" / exe)
    pre = _touch(tmp_path / "stub" / "prebuilt" / exe)
    assert lethe._find_llvm_obf_driver(str(tmp_path)) == str(pre)


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific plugin rejection")
def test_plugin_alone_is_not_accepted_on_windows(lethe, tmp_path):
    _touch(tmp_path / "obfuscation" / "build" / "LetheObfuscation.dll")
    assert lethe._find_llvm_obf_plugin(str(tmp_path)) is not None
    assert lethe._find_llvm_obf_tool(str(tmp_path)) is None


def test_driver_usage_is_the_three_step_flow(lethe):
    text = lethe._llvm_obf_usage("driver", "C:/x/lethe-obf.exe", 2, "abc123")
    assert "-Xclang -emit-llvm-bc" in text
    assert "-lethe-obf-level=2" in text and "-lethe-seed=abc123" in text
    assert "-disable-llvm-passes" in text
    assert "-fpass-plugin" not in text and "-mllvm" not in text


def test_usage_names_the_matching_clang(lethe, tmp_path):
    exe = "lethe-obf.exe" if os.name == "nt" else "lethe-obf"
    cc = "clang-cl.exe" if os.name == "nt" else "clang-cl"
    drv = _touch(tmp_path / "build" / exe)
    clang = _touch(tmp_path / "llvm" / "bin" / cc)
    (tmp_path / "build" / "lethe-obf-toolchain.json").write_text(
        json.dumps({"llvm_bin": str(clang.parent)}), encoding="utf-8")
    assert lethe._llvm_obf_matching_clang(str(drv)) == str(clang)
    assert str(clang) in lethe._llvm_obf_usage("driver", str(drv), 1, None)
    (tmp_path / "build" / "lethe-obf-toolchain.json").unlink()
    assert lethe._llvm_obf_matching_clang(str(drv)) == "clang-cl"


def test_hint_record_names_the_flow(lethe, tmp_path):
    path = lethe._record_llvm_obf_hint(str(tmp_path), 3, "seed-x",
                                       ("driver", "D:/t/lethe-obf.exe"))
    rec = json.loads(Path(path).read_text(encoding="utf-8"))
    assert rec["level"] == 3 and rec["seed"] == "seed-x"
    assert rec["flow"] == "driver" and rec["tool"] == "D:/t/lethe-obf.exe"


def test_cli_errors_cleanly_without_the_driver(lethe, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lethe, "_SCRIPT_DIR", str(tmp_path))
    inp = _touch(tmp_path / "in.exe")
    rc = lethe.main([str(inp), str(tmp_path / "out.exe"), "--llvm-obf-level", "2"])
    assert rc == lethe.EXIT_USAGE
    assert "lethe-obf driver" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["-1", "4", "x"])
def test_level_is_validated(lethe, bad):
    with pytest.raises(SystemExit):
        lethe.build_parser().parse_args(["in.exe", "--llvm-obf-level", bad])


def test_strings_flag_reaches_usage_and_record(lethe, tmp_path):
    text = lethe._llvm_obf_usage("driver", "C:/x/lethe-obf.exe", 1, None, strings=True)
    assert "-lethe-strenc=true" in text
    assert "LETHE_OBF_STRENC=1" in lethe._llvm_obf_usage("plugin", "p.so", 1, None, strings=True)
    assert "strenc" not in lethe._llvm_obf_usage("driver", "C:/x/lethe-obf.exe", 1, None)
    path = lethe._record_llvm_obf_hint(str(tmp_path), 1, None, strings=True)
    assert json.loads(Path(path).read_text(encoding="utf-8"))["strings"] is True


def test_obfuscation_hints_are_allowed_in_v1_release(lethe, tmp_path, monkeypatch, capsys):
    # Compile-time obfuscation is approved for release builds
    # (obfuscation.compile_time): the hint is not an experimental option.
    # No driver under this script dir, so the hint stops with its own error.
    monkeypatch.setattr(lethe, "_SCRIPT_DIR", str(tmp_path))
    inp = _touch(tmp_path / "in.exe")
    rc = lethe.main([str(inp), str(tmp_path / "out.exe"), "--v1-release",
                     "--llvm-obf-strings"])
    assert rc == lethe.EXIT_USAGE
    err = capsys.readouterr().err
    assert "--v1-release excludes" not in err
    assert "lethe-obf driver" in err
