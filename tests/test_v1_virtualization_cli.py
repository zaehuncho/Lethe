"""--v1-release admits virtualization as approved opt-in.

In v1 a selection, the paged format and --virtualize-all need no experimental
acknowledgment and no explicit stub (the bundled stub carries the manifest
virtualization needs). Pack-time lift verification cannot be skipped there,
and the experimental acknowledgment itself is refused. Paged and
whole-program packs carry their own PackInfo build-record bits, so the
release gate can tell the variants apart from the packed file.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import lethe  # noqa: E402
from packer import container, orchestrator, report  # noqa: E402

FUNCTION = "f:0x1000:0x40"
ACK = "--acknowledge-unproven-indirect-targets"


def _fake_pack(seen: dict):
    def fake(_path, options, progress=None):
        seen["options"] = options
        return SimpleNamespace(
            input_path="input.exe", output_path="out.exe", ok=True, error=None,
            original_size=1, packed_size=1, ratio=1.0, elapsed_ms=1.0,
            build_id="a" * 64)
    return fake


@pytest.fixture
def input_exe(tmp_path):
    path = tmp_path / "input.exe"
    path.write_bytes(b"fixture")
    return path


def test_v1_virtualization_needs_no_acknowledgment_or_stub(monkeypatch, input_exe,
                                                           tmp_path, capsys) -> None:
    seen: dict = {}
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack(seen))
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"), "--v1-release",
                       "--virtualize-function", FUNCTION, ACK, "--json"]) == lethe.EXIT_OK
    options = seen["options"]
    assert options.v1_release is True
    assert [spec.name for spec in options.virtualization_specs] == ["f"]
    assert options.use_block_vm is True
    assert options.stub_path is None          # the packer uses the bundled stub
    assert options.lift_verification != "skip"


def test_v1_admits_the_paged_format(monkeypatch, input_exe, tmp_path, capsys) -> None:
    seen: dict = {}
    monkeypatch.setattr(orchestrator, "pack_file", _fake_pack(seen))
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"), "--v1-release",
                       "--virtualize-function", FUNCTION, ACK, "--virtualize-paged",
                       "--json"]) == lethe.EXIT_OK
    assert seen["options"].use_block_vm is False
    assert seen["options"].virtualize_whole_program is False


@pytest.mark.parametrize("extra, code", [
    (["--enable-experimental-virtualization"], "v1_release_excludes_experimental"),
    (["--skip-lift-verification"], "v1_release_requires_lift_verification"),
])
def test_v1_refuses_the_experimental_virtualization_options(input_exe, tmp_path, capsys,
                                                           extra, code) -> None:
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"), "--v1-release",
                       "--virtualize-function", FUNCTION, ACK, *extra,
                       "--json"]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


def test_v1_virtualize_all_needs_only_the_indirect_target_acknowledgment(
        input_exe, tmp_path, capsys) -> None:
    out = str(tmp_path / "out.exe")
    assert lethe.main([str(input_exe), out, "--v1-release", "--virtualize-all",
                       "--json"]) == lethe.EXIT_USAGE
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["code"] == "virtualize_all_missing_acknowledgements"
    assert "--acknowledge-unproven-indirect-targets" in error["message"]
    assert "--stub-path" not in error["message"]
    assert "--enable-experimental-virtualization" not in error["message"]
    # With it, selection starts (and refuses this placeholder input).
    assert lethe.main([str(input_exe), out, "--v1-release", "--virtualize-all", ACK,
                       "--json"]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "virtualize_all_failed"


def test_v1_virtualization_still_needs_the_indirect_target_acknowledgment(
        input_exe, tmp_path, capsys) -> None:
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"), "--v1-release",
                       "--virtualize-function", FUNCTION, "--json"]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "indirect_targets_not_acknowledged"


def test_outside_v1_virtualization_is_still_experimental(input_exe, tmp_path, capsys) -> None:
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"),
                       "--virtualize-function", FUNCTION, ACK, "--json"]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "virtualization_not_acknowledged"
    assert lethe.main([str(input_exe), str(tmp_path / "out.exe"),
                       "--enable-experimental-virtualization",
                       "--virtualize-function", FUNCTION, ACK, "--json"]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == \
        "virtualization_needs_stub_path"


NATIVE_STUB = os.environ.get("LETHE_NATIVE_STUB_PATH")
NATIVE_SAMPLE = os.environ.get("LETHE_NATIVE_SAMPLE_EXE")


@pytest.mark.skipif(not NATIVE_STUB or not NATIVE_SAMPLE
                    or not Path(f"{NATIVE_STUB}.manifest.json").is_file(),
                    reason="set LETHE_NATIVE_STUB_PATH (with its .manifest.json) and "
                           "LETHE_NATIVE_SAMPLE_EXE")
@pytest.mark.parametrize("variant", ["block", "paged", "all"])
def test_v1_virtualized_packs_record_their_variant(tmp_path, variant) -> None:
    """Native: the v1 packs the release gate captures carry FLAG_PAGED_DVM and
    exactly the variant's build-record bit, and still run like the sample."""
    sample = Path(NATIVE_SAMPLE)
    selection = tmp_path / "sample.args"
    chosen = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "virtualization_select.py"), "--json",
         "--acknowledge-padding-gaps", "--emit-args", str(selection), str(sample)],
        capture_output=True, text=True, check=True, timeout=600)
    gaps = []
    for gap in json.loads(chosen.stdout)["coverage_gaps_requiring_acknowledgement"]:
        gaps += ["--virtualization-gap", f"0x{gap['rva']:X}:0x{gap['size']:X}:first-party-sample-gap"]
    chooser = {"block": ["--selection-args", str(selection)],
               "paged": ["--selection-args", str(selection), "--virtualize-paged"],
               "all": ["--virtualize-all", "--acknowledge-padding-gaps"]}[variant]
    out = tmp_path / f"{variant}.exe"
    packed = subprocess.run(
        [sys.executable, str(ROOT / "lethe.py"), "--v1-release", "--stub-path", NATIVE_STUB,
         *chooser, ACK, *gaps, str(sample), str(out)],
        capture_output=True, text=True, timeout=1800)
    assert packed.returncode == 0, packed.stdout + packed.stderr
    validation = report.validate_packed_bytes(out.read_bytes(), v1=True)
    assert validation.ok, validation.reason
    bits = validation.flags & (container.FLAG_DVM_PAGED_FORMAT | container.FLAG_DVM_WHOLE_PROGRAM)
    assert validation.flags & container.FLAG_PAGED_DVM
    assert bits == {"block": 0, "paged": container.FLAG_DVM_PAGED_FORMAT,
                    "all": container.FLAG_DVM_WHOLE_PROGRAM}[variant]
    original = subprocess.run([str(sample)], capture_output=True, text=True, timeout=120)
    run = subprocess.run([str(out)], capture_output=True, text=True, timeout=300)
    assert (run.returncode, run.stdout) == (original.returncode, original.stdout)
