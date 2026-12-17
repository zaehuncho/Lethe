"""scripts/vm_matrix_capture_all.ps1: every clean-Windows capture in one run.

No hypervisor is touched. The capture runs use a stand-in for
scripts/vm_matrix_run.ps1 built from the real script with only the Windows
Sandbox call replaced, so the evidence each capture writes, and the
aggregation and validation that follow, are the real ones.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import vm_matrix_validate

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "vm_matrix_capture_all.ps1"
RUN_SCRIPT = ROOT / "scripts" / "vm_matrix_run.ps1"
pytestmark = pytest.mark.skipif(
    os.name != "nt" or shutil.which("powershell.exe") is None,
    reason="Windows PowerShell is required")

SUFFIXES = ("anti_debug", "memory_guard", "memory_guard_bind", "tamper_monitor",
            "process_hardening", "virtualization", "strict_dll_search",
            "virtualization_paged", "virtualization_all", "obfuscation")
ROWS = {suffix: f"hardening.{suffix}" for suffix in (
    "anti_debug", "memory_guard", "memory_guard_bind", "tamper_monitor",
    "process_hardening", "strict_dll_search")}
ROWS.update({
    "virtualization": "virtualization.selected_functions",
    "virtualization_paged": "virtualization.paged_format",
    "virtualization_all": "virtualization.whole_program",
    "obfuscation": "obfuscation.compile_time",
})
# Fixed flags; the virtualization variants' flags come from -VirtualizeArgs and
# -VirtualizationGap, and obfuscation packs another input with no feature flag.
FEATURE_FLAGS = {
    "anti_debug": ["--anti-debug", "on"],
    "memory_guard": ["--memory-guard", "--memory-guard-evict"],
    "memory_guard_bind": ["--anti-debug", "on", "--memory-guard", "--memory-guard-bind"],
    "tamper_monitor": ["--tamper-monitor"],
    "process_hardening": ["--process-hardening"],
    "strict_dll_search": ["--process-hardening", "--strict-dll-search"],
}
COMMIT = "c" * 40


def virtualization_flags(selection: Path | str, profile: str = "v1-release",
                         gaps: tuple[str, ...] = ()) -> list[str]:
    flags = ["--selection-args", str(selection), "--acknowledge-unproven-indirect-targets"]
    for gap in gaps:
        flags += ["--virtualization-gap", gap]
    if profile != "v1-release":
        flags.append("--enable-experimental-virtualization")
    return flags


def pack_flags(suffix: str, selection: Path | str, profile: str = "v1-release",
               gaps: tuple[str, ...] = ()) -> list[str]:
    if suffix == "virtualization":
        return virtualization_flags(selection, profile, gaps)
    if suffix == "virtualization_paged":
        return virtualization_flags(selection, profile, gaps) + ["--virtualize-paged"]
    if suffix == "virtualization_all":
        flags = ["--virtualize-all", "--acknowledge-padding-gaps",
                 "--acknowledge-unproven-indirect-targets"]
        for gap in gaps:
            flags += ["--virtualization-gap", gap]
        if profile != "v1-release":
            flags.append("--enable-experimental-virtualization")
        return flags
    if suffix == "obfuscation":
        return []
    return FEATURE_FLAGS[suffix]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


# Replaces the Sandbox capture: returns what a clean guest harness reports,
# logs each call, and fails a capture whose artifact is named in
# LETHE_FAKE_FAIL. Inserted before the real script's main section, so the
# parameter checks and the evidence written are vm_matrix_run.ps1's own.
_FAKE_CAPTURE = r'''
function Capture-ViaSandbox {
    param([string]$HostArtifact, [string]$ExpectedArtifactSha256, [string]$GuestStaging,
          [int]$TimeoutSec, [string]$HostDllHost = '', [string]$ExpectedHostSha256 = '')
    $call = @{ artifact = $HostArtifact; dll_host = $HostDllHost; feature = $Feature; vm = $VmName
               timeout = $TimeoutSec } | ConvertTo-Json -Compress
    [IO.File]::AppendAllText($env:LETHE_FAKE_LOG, $call + "`n")
    if ($env:LETHE_FAKE_FAIL -and (Split-Path -Leaf $HostArtifact) -eq $env:LETHE_FAKE_FAIL) {
        throw 'Windows Sandbox: the guest harness wrote no evidence (fake failure).'
    }
    $now = (Get-Date).ToUniversalTime()
    $guest = @{
        guest_artifact_sha256 = $ExpectedArtifactSha256
        launch_exit_code = 0; launch_duration_ms = 10; launch_crash_dump_path = $null
        defender_signature_date = $now.AddHours(-2).ToString('yyyy-MM-ddTHH:mm:ssZ')
        defender_signature_age_hours = 2; defender_scan_verdict = 'clean'
        defender_scan_output = 'No threats'; authenticode_status = 'NotSigned'
        authenticode_signer = ''; authenticode_timestamp_valid = $false
        windows_version = '10.0.26100'; evidence_captured_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ($HostDllHost) { $guest.guest_host_sha256 = $ExpectedHostSha256 }
    return ($guest | ConvertTo-Json | ConvertFrom-Json)
}
'''


def _fake_run_script(tmp_path: Path) -> Path:
    source = RUN_SCRIPT.read_text(encoding="utf-8")
    head, main = source.split("# --- main ---", 1)
    path = tmp_path / "fake_vm_matrix_run.ps1"
    path.write_text(head + _FAKE_CAPTURE + "# --- main ---" + main, encoding="utf-8-sig")
    return path


class Inputs:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.stub = tmp_path / "lethe_stub_x64.dll"
        self.stub.write_bytes(b"MZ candidate stub")
        self.exe = tmp_path / "release" / "App.packed.exe"
        self.dll_dir = tmp_path / "release" / "dll"
        self.dll = self.dll_dir / "sample_dll.dll"
        self.host = self.dll_dir / "static_host.exe"
        self.features = tmp_path / "release" / "features"
        self.dll_dir.mkdir(parents=True)
        self.features.mkdir(parents=True)
        self.exe.write_bytes(b"MZ packed release exe")
        self.dll.write_bytes(b"MZ packed release dll")
        self.host.write_bytes(b"MZ host exe")
        for suffix in SUFFIXES:
            (self.features / f"{suffix}.exe").write_bytes(f"MZ packed {suffix}".encode())
        self.selection = tmp_path / "selection.args"
        self.selection.write_text("# lethe-selection-v1 test\n", encoding="utf-8")
        self.obfuscated = tmp_path / "obf" / "obfuscated.exe"
        self.obfuscated.parent.mkdir()
        self.obfuscated.write_bytes(b"MZ obfuscated build")
        self.record = self.obfuscated.parent / "obfuscation_fixture.json"
        self.record.write_text(json.dumps({
            "ok": True, "obfuscated": {"sha256": _sha256(self.obfuscated)}}), encoding="utf-8")

        self.evidence = tmp_path / "release-evidence"
        self.log = tmp_path / "calls.log"
        self.log.write_text("", encoding="utf-8")
        self.fake = _fake_run_script(tmp_path)

    def pack_inputs(self) -> list[str]:
        """The -Pack inputs every feature needs besides -PackInput."""
        return ["-VirtualizeArgs", str(self.selection),
                "-ObfuscatedInput", str(self.obfuscated),
                "-ObfuscationRecord", str(self.record)]

    def write_manifest(self, *, stub_sha256: str | None = None, profile: str = "v1-release",
                       overrides: dict | None = None) -> Path:
        features = {
            suffix: {"feature": ROWS[suffix], "flags": pack_flags(suffix, self.selection),
                     "output": f"{suffix}.exe",
                     "output_sha256": _sha256(self.features / f"{suffix}.exe")}
            for suffix in SUFFIXES
        }
        for suffix, value in (overrides or {}).items():
            if value is None:
                del features[suffix]
            else:
                features[suffix]["output_sha256"] = value
        path = self.features / "features.json"
        path.write_text(json.dumps({
            "schema": "lethe.vm_matrix_features/1", "profile": profile,
            "input": "App.exe", "input_sha256": "e" * 64,
            "stub_sha256": stub_sha256 or _sha256(self.stub), "features": features,
        }), encoding="utf-8-sig")
        return path

    def args(self, *extra: str, release: bool = True, features: bool = True) -> list[str]:
        args = ["-StubPath", str(self.stub), "-SourceCommit", COMMIT,
                "-EvidenceRoot", str(self.evidence), "-Python", sys.executable,
                "-CaptureScript", str(self.fake)]
        if release:
            args += ["-ReleaseExe", str(self.exe), "-ReleaseDll", str(self.dll),
                     "-DllHost", str(self.host)]
        if features:
            args += ["-FeatureDir", str(self.features)]
        return [*args, *extra]

    def calls(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


def _run(inputs: Inputs, args: list[str], *, fail: str = "", timeout: int = 300
         ) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, LETHE_FAKE_LOG=str(inputs.log), LETHE_FAKE_FAIL=fail)
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT),
         *args],
        capture_output=True, text=True, check=False, timeout=timeout, env=env)


def _plan(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, result.stdout + result.stderr
    text = result.stdout
    return json.loads(text[text.index("{"):])


def _validate(matrix_path: Path, **kwargs) -> dict:
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    vm_matrix_validate.validate(matrix, required_vms=("w11-24h2|w11-25h2",),
                                max_sig_age_hours=48, allow_unsigned=True,
                                require_guest_hash=True, **kwargs)
    return matrix


def test_one_run_writes_every_gate_evidence_file(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    inputs.write_manifest()
    result = _run(inputs, inputs.args())
    output = result.stdout + result.stderr
    assert result.returncode == 0, output

    calls = inputs.calls()
    assert [Path(call["artifact"]).name for call in calls] == [
        "App.packed.exe", "sample_dll.dll", *(f"{s}.exe" for s in SUFFIXES)]
    assert calls[1]["dll_host"] == str(inputs.host)
    assert [call["feature"] for call in calls] == [
        "", "", *(ROWS[s] for s in SUFFIXES)]
    assert {call["vm"] for call in calls} == {"W11-24H2"}

    stub = _sha256(inputs.stub)
    exe = _validate(inputs.evidence / "vm_matrix.json", expected_artifact_kind="exe",
                    expected_stub_sha256=stub, expected_artifact_sha256=_sha256(inputs.exe))
    assert "feature" not in exe and all("feature" not in e for e in exe["vms"])
    assert (inputs.evidence / "per-vm" / "W11-24H2.json").is_file()
    dll = _validate(inputs.evidence / "vm_matrix_dll.json", expected_artifact_kind="dll",
                    expected_stub_sha256=stub, expected_artifact_sha256=_sha256(inputs.dll))
    assert dll["dll_name"] == "sample_dll.dll" and dll["host_sha256"] == _sha256(inputs.host)
    for suffix in SUFFIXES:
        feature = ROWS[suffix]
        path = inputs.evidence / vm_matrix_validate.feature_evidence_name(feature)
        assert path.name == f"vm_matrix_feature_{suffix}.json"
        matrix = _validate(path, expected_artifact_kind="exe", expected_feature=feature,
                           expected_stub_sha256=stub,
                           expected_artifact_sha256=_sha256(inputs.features / f"{suffix}.exe"))
        assert matrix["feature"] == feature
        assert all(entry["feature"] == feature for entry in matrix["vms"])
        assert (inputs.evidence / f"per-vm-feature-{suffix}" / "W11-24H2.json").is_file()
    assert output.count(": ok") >= 7


def test_a_failed_capture_does_not_stop_the_others(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    # Evidence left by an earlier run of the failing capture is set aside, so
    # it cannot be aggregated as if this run had produced it.
    stale_dir = inputs.evidence / "per-vm-feature-tamper_monitor"
    stale_dir.mkdir(parents=True)
    (stale_dir / "W11-24H2.json").write_text("{}", encoding="utf-8")
    result = _run(inputs, inputs.args(), fail="tamper_monitor.exe")
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert len(inputs.calls()) == 2 + len(SUFFIXES)
    assert "hardening.tamper_monitor: capture failed" in output
    assert not (inputs.evidence / "vm_matrix_feature_tamper_monitor.json").exists()
    assert not (stale_dir / "W11-24H2.json").exists()
    assert (stale_dir / "W11-24H2.json.previous").read_text(encoding="utf-8") == "{}"
    for name in ("vm_matrix.json", "vm_matrix_dll.json",
                 "vm_matrix_feature_process_hardening.json"):
        assert (inputs.evidence / name).is_file(), name


def test_without_a_manifest_the_flags_are_unchecked_but_capture_runs(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    result = _run(inputs, inputs.args("-Only", "anti_debug"), )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "features.json not found" in result.stdout + result.stderr
    assert [call["feature"] for call in inputs.calls()] == ["hardening.anti_debug"]


@pytest.mark.parametrize("problem", ["missing", "rebuilt", "other_stub", "no_entry"])
def test_feature_exes_are_checked_before_anything_runs(tmp_path: Path, problem: str) -> None:
    inputs = Inputs(tmp_path)
    expected = {
        "missing": "Feature EXE memory_guard.exe not found",
        "rebuilt": "is not the EXE -Pack built for hardening.memory_guard",
        "other_stub": "were packed with another stub",
        "no_entry": "has no entry for memory_guard",
    }[problem]
    if problem == "missing":
        (inputs.features / "memory_guard.exe").unlink()
    elif problem == "rebuilt":
        inputs.write_manifest(overrides={"memory_guard": "0" * 64})
    elif problem == "other_stub":
        inputs.write_manifest(stub_sha256="0" * 64)
    else:
        inputs.write_manifest(overrides={"memory_guard": None})
    result = _run(inputs, inputs.args())
    assert result.returncode != 0
    assert expected in result.stdout + result.stderr
    assert inputs.calls() == []
    assert not inputs.evidence.exists()


def test_each_capture_needs_its_own_artifact(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    shutil.copyfile(inputs.exe, inputs.features / "anti_debug.exe")
    result = _run(inputs, inputs.args())
    assert result.returncode != 0
    assert "Captures 'exe' and 'anti_debug' have the same artifact" in result.stdout + result.stderr
    assert inputs.calls() == []


@pytest.mark.parametrize(("only", "args", "message"), [
    ("dll", ["-ReleaseDll", "{dll}"], "-DllHost is required"),
    ("exe,dll", [], "-ReleaseExe is required"),
    ("anti_debug", [], "-FeatureDir is required"),
    ("exe,runtime_layers", [], "-Only: unknown capture 'runtime_layers'"),
])
def test_only_the_selected_captures_need_inputs(tmp_path: Path, only, args, message) -> None:
    inputs = Inputs(tmp_path)
    base = inputs.args(release=False, features=False)
    args = [arg.format(dll=inputs.dll) for arg in args]
    result = _run(inputs, [*base, "-Only", only, *args])
    assert result.returncode != 0 and message in result.stdout + result.stderr
    plan = _plan(_run(inputs, [*base, "-Only", "dll", "-ReleaseDll", str(inputs.dll),
                               "-DllHost", str(inputs.host), "-DryRun"]))
    assert [c["id"] for c in plan["captures"]] == ["dll"]


def test_dry_run_plans_every_capture_and_writes_nothing(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    inputs.write_manifest()
    plan = _plan(_run(inputs, inputs.args("-DryRun")))
    assert inputs.calls() == [] and not inputs.evidence.exists()
    assert plan["hypervisor"] == "sandbox" and plan["vm_name"] == "W11-24H2"
    assert plan["feature_pack_profile"] == "v1-release"
    captures = {c["id"]: c for c in plan["captures"]}
    assert list(captures) == ["exe", "dll", *SUFFIXES]
    for capture in captures.values():
        run = capture["run"]
        assert run[run.index("-Hypervisor") + 1] == "sandbox"
        assert run[run.index("-VmSnapshot") + 1] == "windows-sandbox-fresh"
        assert run[run.index("-SourceCommit") + 1] == COMMIT
        assert run[run.index("-EvidenceOut") + 1] == capture["per_vm"]
        validate = capture["validate"]
        assert "--require-guest-hash" in validate and "--allow-unsigned" in validate
        assert validate[validate.index("--expected-artifact-sha256") + 1] == (
            capture["artifact_sha256"])
        assert validate[validate.index("--expected-stub-sha256") + 1] == _sha256(inputs.stub)
        assert validate[validate.index("--required") + 1] == "w11-24h2|w11-25h2"
        assert capture["aggregate"][-1] == capture["matrix"]
    assert "-Feature" not in captures["exe"]["run"] and "-DllHost" not in captures["exe"]["run"]
    assert captures["exe"]["matrix"].endswith(r"release-evidence\vm_matrix.json")
    assert captures["dll"]["run"][captures["dll"]["run"].index("-DllHost") + 1] == str(inputs.host)
    assert captures["dll"]["matrix"].endswith(r"release-evidence\vm_matrix_dll.json")
    assert "--expected-feature" not in captures["dll"]["validate"]
    for suffix in SUFFIXES:
        capture = captures[suffix]
        feature = ROWS[suffix]
        assert capture["run"][capture["run"].index("-Feature") + 1] == feature
        assert capture["validate"][capture["validate"].index("--expected-feature") + 1] == feature
        assert capture["validate"][capture["validate"].index("--expected-artifact-kind") + 1] == "exe"
        assert capture["per_vm"].endswith(rf"release-evidence\per-vm-feature-{suffix}")
        assert capture["matrix"].endswith(rf"release-evidence\vm_matrix_feature_{suffix}.json")


def test_signed_artifacts_drop_allow_unsigned(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    plan = _plan(_run(inputs, inputs.args("-Signed", "-DryRun", "-Only", "exe")))
    (capture,) = plan["captures"]
    assert "--allow-unsigned" not in capture["validate"]
    assert "--allow-unsigned" not in capture["aggregate"]


def test_never_handles_a_password(tmp_path: Path) -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    code = source.split("\n#>\n", 1)[1]  # the help text explains why Hyper-V is absent
    for word in ("Credential", "Read-Host", "LETHE_VMWARE", "SecureString", "-vp", "PASS"):
        assert word not in code, word
    assert "[ValidateSet('sandbox', 'vmware')][string]$Hypervisor = 'sandbox'" in source
    inputs = Inputs(tmp_path)
    result = _run(inputs, inputs.args("-Hypervisor", "hyperv", "-DryRun"))
    assert result.returncode != 0
    result = _run(inputs, inputs.args("-Hypervisor", "vmware", "-DryRun"))
    assert result.returncode != 0
    assert "-Hypervisor vmware needs -TargetVm" in result.stdout + result.stderr
    plan = _plan(_run(inputs, inputs.args("-Hypervisor", "vmware", "-TargetVm", "W11-25H2",
                                          "-VmSnapshot", "clean", "-VmName", "W11-25H2",
                                          "-DryRun", "-Only", "anti_debug")))
    run = plan["captures"][0]["run"]
    assert run[run.index("-Hypervisor") + 1] == "vmware"
    assert "-Credential" not in run


def test_source_commit_is_required_for_capture(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    args = inputs.args("-DryRun")
    del args[2:4]
    result = _run(inputs, args)
    assert result.returncode != 0
    assert "-SourceCommit" in result.stdout + result.stderr
    result = _run(inputs, [*args, "-SourceCommit", "abc"])
    assert result.returncode != 0


# --- Pack mode -----------------------------------------------------------------

def test_pack_flags_are_lethe_flags_and_the_script_table_matches() -> None:
    import lethe
    source = SCRIPT.read_text(encoding="utf-8")
    table = source.split("$featureFlags = [ordered]@{", 1)[1].split("\n}", 1)[0]
    rows = {}
    for line in table.strip().splitlines():
        if line.strip().startswith("#"):
            continue
        name, value = line.split("=", 1)
        value = value.strip().removeprefix("@(").removesuffix(")")
        rows[name.strip()] = [v.strip().strip("'") for v in value.split(",")] if value else []
    # The virtualization variants' flags are filled in Pack mode.
    assert rows == {**FEATURE_FLAGS, "virtualization": [], "virtualization_paged": [],
                    "virtualization_all": [], "obfuscation": []}
    assert tuple(rows) == vm_matrix_validate.FEATURE_SUFFIXES
    rows_table = source.split("$featureRows = @{", 1)[1].split("\n}", 1)[0]
    assert {name.strip(): value.strip().strip("'") for name, value in
            (line.split("=", 1) for line in rows_table.strip().splitlines())} == ROWS
    assert set(ROWS.values()) == set(vm_matrix_validate.FEATURE_IDS)
    args = lethe.build_parser().parse_args(
        ["in.exe", "out.exe", *virtualization_flags("sel.args")])
    assert args.selection_args == "sel.args" and args.acknowledge_unproven_indirect_targets
    args = lethe.build_parser().parse_args(
        ["in.exe", "out.exe", *pack_flags("virtualization_paged", "sel.args")])
    assert args.virtualize_format == "paged"
    args = lethe.build_parser().parse_args(
        ["in.exe", "out.exe", *pack_flags("virtualization_all", "sel.args")])
    assert args.virtualize_all and args.acknowledge_padding_gaps
    for suffix, flags in FEATURE_FLAGS.items():
        args = lethe.build_parser().parse_args(["in.exe", "out.exe", *flags])
        assert {
            "anti_debug": args.anti_debug == "on",
            "memory_guard": args.memory_guard and args.memory_guard_evict,
            "memory_guard_bind": args.memory_guard and args.memory_guard_bind,
            "tamper_monitor": args.tamper_monitor,
            "process_hardening": args.process_hardening,
            "strict_dll_search": args.process_hardening and args.strict_dll_search,
        }[suffix], suffix


@pytest.mark.parametrize("profile", ["v1-release", "default"])
def test_pack_dry_run_plans_one_lethe_call_per_feature(tmp_path: Path, profile: str) -> None:
    inputs = Inputs(tmp_path)
    app = tmp_path / "App.exe"
    app.write_bytes(b"MZ app")
    out = tmp_path / "packed-features"
    plan = _plan(_run(inputs, ["-Pack", "-PackInput", str(app), "-StubPath", str(inputs.stub),
                               "-FeatureDir", str(out), "-Python", "py-for-test",
                               "-PackProfile", profile, *inputs.pack_inputs(),
                               "-VirtualizationGap", "0x1000:0x10:leaf", "-DryRun"]))
    assert not out.exists()
    assert plan["mode"] == "pack" and plan["profile"] == profile
    assert plan["stub_sha256"] == _sha256(inputs.stub)
    assert [p["suffix"] for p in plan["packs"]] == list(SUFFIXES)
    for item in plan["packs"]:
        command = item["command"]
        assert command[0] == "py-for-test" and command[1] == str(ROOT / "lethe.py")
        assert command[2] == "--json"
        assert ("--v1-release" in command) == (profile == "v1-release")
        assert command[command.index("--stub-path") + 1] == str(inputs.stub)
        source = inputs.obfuscated if item["suffix"] == "obfuscation" else app
        assert command[-2:] == [str(source), str(out / f"{item['suffix']}.exe")]
        flags = [arg for arg in command[3:-2] if arg not in ("--v1-release", "--stub-path",
                                                            str(inputs.stub))]
        assert flags == pack_flags(item["suffix"], inputs.selection, profile,
                                   ("0x1000:0x10:leaf",))
        assert item["feature"] == ROWS[item["suffix"]]


def test_pack_needs_a_selection_for_virtualization(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    app = tmp_path / "App.exe"
    app.write_bytes(b"MZ app")
    base = ["-Pack", "-PackInput", str(app), "-StubPath", str(inputs.stub),
            "-FeatureDir", str(tmp_path / "o"), "-DryRun"]
    result = _run(inputs, base)
    assert result.returncode != 0
    assert "-VirtualizeArgs" in result.stdout + result.stderr
    result = _run(inputs, [*base, "-Only", "anti_debug", "-VirtualizeArgs",
                           str(inputs.selection)])
    assert result.returncode != 0
    assert "-VirtualizeArgs applies only when" in result.stdout + result.stderr
    result = _run(inputs, [*base, "-Only", "anti_debug", "-VirtualizationGap", "0x1:0x1:x"])
    assert result.returncode != 0
    assert "-VirtualizationGap applies only when" in result.stdout + result.stderr
    # Whole-program virtualization needs no selection file.
    plan = _plan(_run(inputs, [*base, "-Only", "virtualization_all"]))
    assert [p["suffix"] for p in plan["packs"]] == ["virtualization_all"]


def test_pack_needs_a_checked_obfuscated_build(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    app = tmp_path / "App.exe"
    app.write_bytes(b"MZ app")
    base = ["-Pack", "-PackInput", str(app), "-StubPath", str(inputs.stub),
            "-FeatureDir", str(tmp_path / "o"), "-DryRun", "-Only", "obfuscation"]
    result = _run(inputs, base)
    assert result.returncode != 0 and "-ObfuscatedInput" in result.stdout + result.stderr
    good = ["-ObfuscatedInput", str(inputs.obfuscated), "-ObfuscationRecord", str(inputs.record)]
    plan = _plan(_run(inputs, [*base, *good]))
    assert plan["packs"][0]["input"] == str(inputs.obfuscated)
    # A record of another build, or of a build that failed its checks, is refused.
    other = tmp_path / "other.exe"
    other.write_bytes(b"MZ another build")
    result = _run(inputs, [*base, "-ObfuscatedInput", str(other),
                           "-ObfuscationRecord", str(inputs.record)])
    assert result.returncode != 0 and "is not the obfuscated build" in result.stdout + result.stderr
    inputs.record.write_text(json.dumps({"ok": False, "obfuscated": {
        "sha256": _sha256(inputs.obfuscated)}}), encoding="utf-8")
    result = _run(inputs, [*base, *good])
    assert result.returncode != 0 and "failed its checks" in result.stdout + result.stderr
    result = _run(inputs, [*base[:-2], "-Only", "anti_debug", *good])
    assert result.returncode != 0 and "apply only when the obfuscation" in result.stdout + result.stderr


def test_pack_refuses_release_captures_and_needs_its_inputs(tmp_path: Path) -> None:
    inputs = Inputs(tmp_path)
    app = tmp_path / "App.exe"
    app.write_bytes(b"MZ app")
    base = ["-Pack", "-StubPath", str(inputs.stub), "-DryRun"]
    result = _run(inputs, [*base, "-PackInput", str(app), "-FeatureDir", str(tmp_path / "o"),
                           "-Only", "exe"])
    assert result.returncode != 0
    assert "-Pack builds the feature EXEs only" in result.stdout + result.stderr
    result = _run(inputs, [*base, "-PackInput", str(app)])
    assert result.returncode != 0 and "-Pack needs -FeatureDir" in result.stdout + result.stderr
    result = _run(inputs, [*base, "-FeatureDir", str(tmp_path / "o")])
    assert result.returncode != 0 and "-PackInput is required" in result.stdout + result.stderr
    result = _run(inputs, [*base, "-FeatureDir", str(tmp_path / "o"), "-PackInput",
                           str(inputs.dll)])
    assert result.returncode != 0 and "must be an unpacked .exe" in result.stdout + result.stderr


# Stands in for "python lethe.py --json ...": writes the output EXE from the
# input bytes and the flags, and reports success the way lethe.py --json does.
_FAKE_LETHE = r'''
import json, sys
args = sys.argv[2:]
source, output = args[-2], args[-1]
with open(source, "rb") as handle:
    data = handle.read()
with open(output, "wb") as handle:
    handle.write(b"MZ packed " + data + " ".join(args[:-2]).encode())
print(json.dumps({"ok": True}))
'''


def _fake_python(tmp_path: Path) -> Path:
    script = tmp_path / "fake_lethe.py"
    script.write_text(_FAKE_LETHE, encoding="utf-8")
    wrapper = tmp_path / "fake_python.cmd"
    wrapper.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="ascii")
    return wrapper


@pytest.mark.parametrize("change", ["same", "input", "profile", "stub"])
def test_a_partial_pack_keeps_only_entries_from_the_same_build(tmp_path: Path, change: str
                                                              ) -> None:
    """features.json records one input, profile and stub for every entry, so
    a partial -Pack keeps the other features' entries only when all three
    match; otherwise capture mode must refuse the EXEs left from the old run."""
    inputs = Inputs(tmp_path)
    python = _fake_python(tmp_path)
    first, second = tmp_path / "App.exe", tmp_path / "Other.exe"
    first.write_bytes(b"MZ first input")
    second.write_bytes(b"MZ second input")
    other_stub = tmp_path / "other_stub.dll"
    other_stub.write_bytes(b"MZ another stub")
    out = tmp_path / "packed-features"

    def pack(source: Path, profile: str, stub: Path, *only: str) -> dict:
        extra = ["-Only", ",".join(only)] if only else []
        if not only:
            extra += inputs.pack_inputs()
        result = _run(inputs, ["-Pack", "-PackInput", str(source), "-StubPath", str(stub),
                               "-FeatureDir", str(out), "-Python", str(python),
                               "-PackProfile", profile, *extra])
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads((out / "features.json").read_text(encoding="utf-8-sig"))

    pack(first, "default", inputs.stub)
    source, profile, stub = {
        "same": (first, "default", inputs.stub),
        "input": (second, "default", inputs.stub),
        "profile": (first, "v1-release", inputs.stub),
        "stub": (first, "default", other_stub),
    }[change]
    manifest = pack(source, profile, stub, "anti_debug")
    assert manifest["input_sha256"] == _sha256(source)
    assert manifest["profile"] == profile
    assert manifest["stub_sha256"] == _sha256(stub)
    expected = list(SUFFIXES) if change == "same" else ["anti_debug"]
    assert sorted(manifest["features"]) == sorted(expected)
    for suffix in expected:
        assert manifest["features"][suffix]["output_sha256"] == _sha256(out / f"{suffix}.exe")

    capture = ["-StubPath", str(stub), "-SourceCommit", COMMIT, "-FeatureDir", str(out),
               "-Python", sys.executable, "-DryRun"]
    plan = _plan(_run(inputs, [*capture, "-Only", "anti_debug"]))
    assert plan["feature_pack_profile"] == profile
    result = _run(inputs, [*capture, "-Only", "memory_guard"])
    if change == "same":
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode != 0
        assert "has no entry for memory_guard" in result.stdout + result.stderr


@pytest.mark.skipif(not os.environ.get("LETHE_NATIVE_STUB_PATH")
                    or not os.environ.get("LETHE_NATIVE_SAMPLE_EXE"),
                    reason="set LETHE_NATIVE_STUB_PATH and LETHE_NATIVE_SAMPLE_EXE")
def test_pack_builds_each_feature_and_capture_accepts_them(tmp_path: Path) -> None:
    """Native: pack the sample once per feature with the fresh stub (outside
    the v1 profile, which this tree does not yet open to the features), then
    check that capture mode accepts the result."""
    inputs = Inputs(tmp_path)
    stub = Path(os.environ["LETHE_NATIVE_STUB_PATH"])
    sample = Path(os.environ["LETHE_NATIVE_SAMPLE_EXE"])
    out = tmp_path / "packed-features"
    selection = tmp_path / "sample.args"
    chosen = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "virtualization_select.py"), "--json",
         "--emit-args", str(selection), str(sample)],
        capture_output=True, text=True, check=True, timeout=600)
    # The sample is this repository's own fixture: acknowledge every gap.
    gaps = [f"0x{gap['rva']:X}:0x{gap['size']:X}:first-party-sample-gap"
            for gap in json.loads(chosen.stdout)["coverage_gaps_requiring_acknowledgement"]]
    # Every feature but obfuscation, which needs LLVM (its own lane builds it).
    packed_suffixes = [s for s in SUFFIXES if s != "obfuscation"]
    result = _run(inputs, ["-Pack", "-PackInput", str(sample), "-StubPath", str(stub),
                           "-FeatureDir", str(out), "-Python", sys.executable,
                           "-PackProfile", "default", "-VirtualizeArgs", str(selection),
                           "-Only", ",".join(packed_suffixes),
                           *(["-VirtualizationGap", ";".join(gaps)] if gaps else [])],
                  timeout=2400)
    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads((out / "features.json").read_text(encoding="utf-8-sig"))
    assert manifest["schema"] == "lethe.vm_matrix_features/1"
    assert manifest["profile"] == "default"
    assert manifest["stub_sha256"] == _sha256(stub)
    assert manifest["input_sha256"] == _sha256(sample)
    hashes = set()
    for suffix in packed_suffixes:
        entry = manifest["features"][suffix]
        assert entry["feature"] == ROWS[suffix]
        assert entry["flags"] == pack_flags(suffix, selection, "default", tuple(gaps))
        assert entry["output_sha256"] == _sha256(out / f"{suffix}.exe")
        hashes.add(entry["output_sha256"])
    assert len(hashes) == len(packed_suffixes)
    plan = _plan(_run(inputs, ["-StubPath", str(stub), "-SourceCommit", COMMIT,
                               "-FeatureDir", str(out), "-Only", ",".join(packed_suffixes),
                               "-Python", sys.executable, "-DryRun"]))
    assert plan["feature_pack_profile"] == "default"
    assert [c["id"] for c in plan["captures"]] == packed_suffixes


def test_feature_pack_flags_carry_every_bit_the_gate_requires():
    """The capture side and the gate side were written apart: the bind EXE was
    once packed without --anti-debug, which the gate's bind row requires
    (bind folds anti-debug state into the page keys). Every feature EXE's pack
    flags must set every PackInfo bit the gate checks for its row."""
    import lethe
    from packer import container
    from tools import production_gate

    option_bits = (
        (lambda a: a.anti_debug == "on", container.FLAG_ANTIDEBUG),
        (lambda a: a.memory_guard, container.FLAG_MEMGUARD),
        (lambda a: a.memory_guard_evict, container.FLAG_MEMGUARD_EVICT),
        (lambda a: a.memory_guard_bind, container.FLAG_MEMGUARD_BIND),
        (lambda a: a.tamper_monitor, container.FLAG_TAMPER_MONITOR),
        (lambda a: a.process_hardening, container.FLAG_PROCESS_HARDENING),
        (lambda a: a.strict_dll_search, container.FLAG_STRICT_DLL_SEARCH),
        (lambda a: bool(a.selection_args or a.virtualize_function or a.virtualize_all),
         container.FLAG_PAGED_DVM),
        (lambda a: a.virtualize_format == "paged", container.FLAG_DVM_PAGED_FORMAT),
        (lambda a: a.virtualize_all, container.FLAG_DVM_WHOLE_PROGRAM),
    )
    for suffix in SUFFIXES:
        if suffix == "obfuscation":
            # Compile-time obfuscation leaves no PackInfo bit: its proof is the
            # fixture record and the native lane (production_corpus.ps1).
            assert production_gate.hardening_capture_flags(ROWS[suffix]) == 0
            continue
        flags = pack_flags(suffix, "sel.args")
        args = lethe.build_parser().parse_args(["in.exe", "out.exe", *flags])
        packed = 0
        for enabled, bit in option_bits:
            if enabled(args):
                packed |= bit
        required = production_gate.hardening_capture_flags(ROWS[suffix])
        assert required and packed & required == required, (
            suffix, hex(packed), hex(required))
