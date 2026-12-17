"""Fail-closed contracts for native-stub release-candidate staging."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from daedalus import shuffle_opcodes
from packer import orchestrator
from tools import promote_stub


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    return completed.stdout.strip()


def _clean_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "candidate"\nversion = "0.0.0"\n'
        'requires-python = ">=3.12,<3.13"\n',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text(
        'version = 1\nrevision = 3\nrequires-python = "==3.12.*"\n',
        encoding="utf-8",
    )
    (repo / "stub").mkdir()
    (repo / "stub" / "CMakeLists.txt").write_text("project(stub C)\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Lethe Test")
    _git(repo, "config", "user.email", "lethe-test@example.invalid")
    _git(repo, "add", "pyproject.toml", "uv.lock", "stub/CMakeLists.txt")
    _git(repo, "commit", "-q", "-m", "fixture")
    return repo, _git(repo, "rev-parse", "HEAD")


def test_repository_gate_requires_exact_clean_committed_source(tmp_path: Path) -> None:
    repo, commit = _clean_repo(tmp_path)

    inspected = promote_stub.inspect_repository(repo, commit)

    assert inspected["source_commit"] == commit
    assert set(inspected["locked_files"]) == {"pyproject.toml", "uv.lock"}
    assert len(inspected["native_sources_sha256"]) == 64

    (repo / "untracked.txt").write_text("dirty", encoding="utf-8")
    with pytest.raises(promote_stub.PromotionError, match="not clean"):
        promote_stub.inspect_repository(repo, commit)


def test_repository_gate_rejects_non_exact_source_commit(tmp_path: Path) -> None:
    repo, commit = _clean_repo(tmp_path)

    with pytest.raises(promote_stub.PromotionError, match="full lowercase"):
        promote_stub.inspect_repository(repo, commit[:12])
    with pytest.raises(promote_stub.PromotionError, match="source commit mismatch"):
        promote_stub.inspect_repository(repo, "0" * 40)


def test_atomic_manifest_write_never_replaces_target_on_swap_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = tmp_path / "manifest.json"
    target.write_text('{"old": true}\n', encoding="utf-8")

    def fail_replace(_source: Path, _destination: Path) -> None:
        raise OSError("swap denied")

    monkeypatch.setattr(promote_stub.os, "replace", fail_replace)
    with pytest.raises(OSError, match="swap denied"):
        promote_stub.atomic_write_json(target, {"new": True})

    assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}
    assert not list(tmp_path.glob(".*.tmp"))


def test_roundtrip_evidence_requires_same_hash_and_full_summary() -> None:
    digest = "a" * 64
    passing = promote_stub.CommandRecord(
        name="roundtrip",
        argv=["roundtrip.ps1"],
        exit_code=0,
        stdout="  11/11 passed -- PASS\n",
        stderr="",
        source_commit="b" * 40,
        artifact_sha256=digest,
    )

    assert promote_stub.validate_roundtrip_record(passing, digest) == (11, 11)

    with pytest.raises(promote_stub.PromotionError, match="different artifact"):
        promote_stub.validate_roundtrip_record(passing, "c" * 64)
    red = promote_stub.CommandRecord(
        **{**passing.__dict__, "exit_code": 1, "stdout": "10/11 passed (1 failed) -- FAIL\n"}
    )
    with pytest.raises(promote_stub.PromotionError, match="gate failed"):
        promote_stub.validate_roundtrip_record(red, digest)


def test_corpus_evidence_is_bound_to_commit_and_artifact(tmp_path: Path) -> None:
    stub = tmp_path / "candidate.dll"
    stub.write_bytes(b"candidate")
    commit = "d" * 40
    digest = hashlib.sha256(stub.read_bytes()).hexdigest()
    evidence_path = tmp_path / "evidence.json"
    evidence = {
        "schema": 1,
        "source_commit": commit,
        "tracked_source_dirty": False,
        "stub_path": str(stub),
        "stub_sha256": digest,
        "passed": 1,
        "total": 1,
        "ready": True,
        "tests": [{"id": "exe.runtime", "status": "passed"}],
    }
    evidence_path.write_text(json.dumps(evidence), encoding="utf-8")

    assert promote_stub.validate_corpus_evidence(
        evidence_path,
        expected_commit=commit,
        expected_hash=digest,
    )["ready"] is True

    with pytest.raises(promote_stub.PromotionError, match="different source commit"):
        promote_stub.validate_corpus_evidence(
            evidence_path,
            expected_commit="e" * 40,
            expected_hash=digest,
        )
    evidence["tracked_source_dirty"] = True
    evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
    with pytest.raises(promote_stub.PromotionError, match="tracked-dirty"):
        promote_stub.validate_corpus_evidence(
            evidence_path,
            expected_commit=commit,
            expected_hash=digest,
        )


def test_all_scope_gate_must_be_green() -> None:
    promote_stub.validate_gate_payload({
        "schema": 1,
        "scope": "all",
        "ready": True,
        "blocker_count": 0,
        "blockers": [],
    })
    with pytest.raises(promote_stub.PromotionError, match="gate is red"):
        promote_stub.validate_gate_payload({
            "schema": 1,
            "scope": "all",
            "ready": False,
            "blocker_count": 1,
            "blockers": [{"id": "dll.dynamic_exports"}],
        })


def _fake_release_cache(build: Path, extra: str = "") -> None:
    (build / "CMakeFiles" / "4.4.0").mkdir(parents=True)
    (build / "CMakeFiles" / "4.4.0" / "CMakeCCompiler.cmake").write_text(
        'set(CMAKE_C_COMPILER_ID "MSVC")\n'
        'set(CMAKE_C_COMPILER_VERSION "19.44.35219.0")\n', encoding="utf-8")
    (build / "CMakeCache.txt").write_text(
        "CMAKE_GENERATOR:INTERNAL=Visual Studio 17 2022\n"
        "CMAKE_GENERATOR_PLATFORM:INTERNAL=x64\n"
        "CMAKE_C_FLAGS:STRING=/W4 /WX /Brepro\n"
        "CMAKE_C_FLAGS_RELEASE:STRING=/O2 /DNDEBUG /Brepro\n"
        "CMAKE_SHARED_LINKER_FLAGS_RELEASE:STRING=/INCREMENTAL:NO /Brepro\n"
        "CMAKE_EXE_LINKER_FLAGS_RELEASE:STRING=/INCREMENTAL:NO /Brepro\n"
        + extra, encoding="utf-8")


def test_benchmark_timing_build_is_never_staged(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    _fake_release_cache(clean, "LETHE_BENCH_TIMING:BOOL=OFF\n")
    assert promote_stub.inspect_cmake_toolchain(clean)["compiler_id"] == "MSVC"
    legacy = tmp_path / "legacy"          # source revisions predating the option
    _fake_release_cache(legacy)
    assert promote_stub.inspect_cmake_toolchain(legacy)["compiler_id"] == "MSVC"
    timing = tmp_path / "timing"
    _fake_release_cache(timing, "LETHE_BENCH_TIMING:BOOL=ON\n")
    with pytest.raises(promote_stub.PromotionError, match="LETHE_BENCH_TIMING"):
        promote_stub.inspect_cmake_toolchain(timing)


def test_manifest_keeps_legacy_field_but_records_actual_hashed_evidence(
    tmp_path: Path,
) -> None:
    staged_stub = tmp_path / "lethe_stub_x64.dll"
    staged_stub.write_bytes(b"candidate")
    evidence = tmp_path / "evidence" / "roundtrip.json"
    promote_stub.atomic_write_json(evidence, {"ready": True})
    manifest = promote_stub.build_manifest(
        staged_stub=staged_stub,
        source={
            "source_commit": "f" * 40,
            "locked_files": {"uv.lock": "1" * 64},
            "native_sources_sha256": "2" * 64,
        },
        host={
            "python_version": "3.12.10",
            "uv_version": "0.11.29",
            "cmake_version": "4.4.0",
            "ctest_version": "4.4.0",
        },
        toolchain={
            "cmake_generator": "Visual Studio 17 2022",
            "cmake_platform": "x64",
            "compiler_id": "MSVC",
            "compiler_version": "19.44.35219.0",
            "compile_policy": "/W4 /WX /Brepro",
            "link_policy": "/Brepro",
        },
        dvm_provenance={
            "dvm_shuffle_seed": "00112233",
            "dvm_opcode_mapping_sha256": "2" * 64,
            "dvm_handler_variant_sha256": "3" * 64,
            "dvm_python_map_sha256": "4" * 64,
            "dvm_native_map_sha256": "5" * 64,
            "dvm_rolling": False,
            "dvm_paged_runtime": True,
            "dvm_block_runtime": True,
        },
        roundtrip_counts=(11, 11),
        ctest_count=4,
        evidence_paths=[evidence],
        stage_dir=tmp_path,
    )

    assert manifest["native_roundtrip"] == "passed-9-of-9"
    assert manifest["native_roundtrip_actual"] == {"passed": 11, "total": 11}
    assert manifest["dvm_handler_variant_sha256"] == "3" * 64
    assert manifest["dvm_rolling"] is False
    assert manifest["dvm_paged_runtime"] is True
    assert manifest["dvm_block_runtime"] is True
    assert manifest["evidence"] == [{
        "path": "evidence/roundtrip.json",
        "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
    }]


def test_generated_dvm_provenance_binds_seed_and_native_map(tmp_path: Path) -> None:
    seed = "00112233"
    mapping = "a" * 64
    handlers = "b" * 64
    (tmp_path / "daedalus_opcodes_shuffled.py").write_text(
        f"BUILD_SEED = {seed!r}\n"
        f"OPCODE_MAPPING_SHA256 = {mapping!r}\n"
        f"HANDLER_VARIANT_SHA256 = {handlers!r}\n",
        encoding="utf-8",
    )
    (tmp_path / "daedalus_opcodes_shuffled.h").write_text(
        f'#define DVM_OPCODE_MAPPING_SHA256 "{mapping}"\n'
        f'#define DVM_HANDLER_VARIANT_SHA256 "{handlers}"\n',
        encoding="utf-8",
    )

    result = promote_stub.inspect_generated_dvm_provenance(tmp_path, seed)

    assert result["dvm_shuffle_seed"] == seed
    assert result["dvm_opcode_mapping_sha256"] == mapping
    assert result["dvm_handler_variant_sha256"] == handlers

    with pytest.raises(promote_stub.PromotionError, match="requested seed"):
        promote_stub.inspect_generated_dvm_provenance(tmp_path, "deadbeef")

    (tmp_path / "daedalus_opcodes_shuffled.h").write_text(
        f'#define DVM_OPCODE_MAPPING_SHA256 "{"c" * 64}"\n'
        f'#define DVM_HANDLER_VARIANT_SHA256 "{handlers}"\n',
        encoding="utf-8",
    )
    with pytest.raises(promote_stub.PromotionError, match="maps disagree"):
        promote_stub.inspect_generated_dvm_provenance(tmp_path, seed)


def test_dvm_runtime_capabilities_come_from_the_release_compile_line(
    tmp_path: Path,
) -> None:
    (tmp_path / "CMakeCache.txt").write_text(
        "DVM_ROLLING:BOOL=OFF\n", encoding="utf-8"
    )
    (tmp_path / "lethe_stub_x64.vcxproj").write_text(
        "<Project>"
        "<ItemDefinitionGroup Condition=\"'$(Configuration)|$(Platform)'=='Release|x64'\">"
        "<ClCompile><PreprocessorDefinitions>"
        "%(PreprocessorDefinitions);WIN32;NDEBUG;DVM_PAGED_RUNTIME;"
        "DVM_BLOCK_RUNTIME;LETHE_KR2_MARKERS"
        "</PreprocessorDefinitions></ClCompile>"
        "</ItemDefinitionGroup>"
        "</Project>",
        encoding="utf-8",
    )

    assert promote_stub.inspect_dvm_runtime_capabilities(tmp_path) == {
        "dvm_rolling": False,
        "dvm_paged_runtime": True,
        "dvm_block_runtime": True,
    }

    (tmp_path / "CMakeCache.txt").write_text(
        "DVM_ROLLING:BOOL=ON\n", encoding="utf-8"
    )
    with pytest.raises(promote_stub.PromotionError, match="disagree about DVM_ROLLING"):
        promote_stub.inspect_dvm_runtime_capabilities(tmp_path)


def test_staged_manifests_preserve_release_stem_and_add_loader_adjacent_form(
    tmp_path: Path,
) -> None:
    staged_stub = tmp_path / "lethe_stub_x64.dll"
    blob = b"fully gated candidate bytes"
    staged_stub.write_bytes(blob)
    seed = "11" * 32
    generated = shuffle_opcodes.generate_shuffle(bytes.fromhex(seed))
    manifest = {
        "schema": 1,
        "artifact": staged_stub.name,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size_bytes": len(blob),
        "source_dirty": False,
        "provenance_status": "clean",
        "dvm_shuffle_seed": seed,
        "dvm_handler_variant_sha256": generated["handler_variant_sha256"],
        "dvm_operand_masks_sha256": generated["operand_masks_sha256"],
        "dvm_value_mask_sha256": generated["value_mask_sha256"],
        "dvm_rolling": False,
        "dvm_paged_runtime": True,
        "dvm_block_runtime": True,
    }

    release_path, candidate_path = promote_stub.write_staged_manifests(
        staged_stub,
        tmp_path / "lethe_stub_x64.manifest.json",
        manifest,
    )

    assert release_path.name == "lethe_stub_x64.manifest.json"
    assert candidate_path.name == "lethe_stub_x64.dll.manifest.json"
    assert candidate_path.read_bytes() == release_path.read_bytes()
    loaded = orchestrator._load_virtualization_build(
        str(staged_stub), require_block_runtime=True
    )
    assert loaded[0] == blob
    assert loaded[3] == generated["handler_variant_sha256"]
    assert loaded[4] is False


def test_build_script_manifest_records_runtime_capabilities_and_generated_masks() -> None:
    source = (promote_stub.ROOT / "stub" / "build_stub.ps1").read_text(encoding="utf-8")

    assert "dvm_operand_masks_sha256 = $OperandMasksHash" in source
    assert "dvm_value_mask_sha256 = $ValueMaskHash" in source
    assert "dvm_paged_runtime  = $true" in source
    assert "dvm_block_runtime  = $true" in source


def test_legacy_build_script_cannot_update_tracked_prebuilt() -> None:
    source = (promote_stub.ROOT / "stub" / "build_stub.ps1").read_text(encoding="utf-8")

    assert "Direct prebuilt promotion is disabled" in source
    assert "Move-Item -LiteralPath $DllStage" not in source
    assert "Tracked prebuilt files were not modified" in source


def test_release_candidate_workflow_retains_complete_evidence() -> None:
    workflow = (promote_stub.ROOT / ".github" / "workflows" / "release-candidate.yml").read_text(
        encoding="utf-8")
    assert "fetch-depth: 0" in workflow
    assert "include-hidden-files: true" in workflow
    assert "if-no-files-found: error" in workflow
    assert ".test-release-candidate/evidence/" in workflow
    assert ".test-release-candidate/promotion-result.json" in workflow
    assert ".test-release-candidate/lethe_stub_x64.dll.manifest.json" in workflow


def test_generated_release_directory_is_ignored() -> None:
    ignore = (promote_stub.ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "/release/" in ignore.splitlines()


# --- red-team R3-PROV-1 / -8: builds that differ from what Git records -----

@pytest.mark.parametrize("extra, match", [
    ("LETHE_ENABLE_DIAG:BOOL=ON\n", "LETHE_ENABLE_DIAG"),
    ("DVM_SHUFFLE_OPCODES:BOOL=OFF\n", "DVM_SHUFFLE_OPCODES"),
    ("MEMGUARD_KALYPSO:BOOL=OFF\n", "MEMGUARD_KALYPSO"),
    ("CMAKE_TOOLCHAIN_FILE:FILEPATH=C:/x/inject.cmake\n", "CMAKE_TOOLCHAIN_FILE"),
    ("CMAKE_PROJECT_TOP_LEVEL_INCLUDES:STRING=C:/x/i.cmake\n", "CMAKE_PROJECT_TOP_LEVEL_INCLUDES"),
])
def test_non_release_build_options_are_refused(tmp_path: Path, extra: str, match: str) -> None:
    _fake_release_cache(tmp_path, extra)
    with pytest.raises(promote_stub.PromotionError, match=match):
        promote_stub.inspect_cmake_toolchain(tmp_path)


@pytest.mark.parametrize("key, value", [
    ("CMAKE_C_FLAGS", "/W4 /WX- /Brepro"),
    ("CMAKE_C_FLAGS", "/W4 /WX /Brepro /DLETHE_DIAG"),
    ("CMAKE_C_FLAGS_RELEASE", "/Od /DNDEBUG /Brepro"),
    ("CMAKE_SHARED_LINKER_FLAGS_RELEASE", "/INCREMENTAL:NO /Brepro-"),
])
def test_flags_must_be_exactly_promotions(tmp_path: Path, key: str, value: str) -> None:
    _fake_release_cache(tmp_path)
    cache = tmp_path / "CMakeCache.txt"
    text = cache.read_text(encoding="utf-8")
    original = promote_stub.EXPECTED_CACHE_FLAGS[key]
    cache.write_text(text.replace(f"{key}:STRING={original}\n", f"{key}:STRING={value}\n"),
                     encoding="utf-8")
    with pytest.raises(promote_stub.PromotionError, match=key):
        promote_stub.inspect_cmake_toolchain(tmp_path)


@pytest.mark.parametrize("name", ["_CL_", "CL", "LINK", "_LINK_", "CMAKE_TOOLCHAIN_FILE",
                                  "CFLAGS", "ForceImportAfterCppTargets",
                                  "CustomAfterMicrosoftCommonTargets"])
def test_build_environment_overrides_are_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(promote_stub.PromotionError, match=name):
        promote_stub.inspect_build_environment({name: "/DLETHE_DIAG"}, tmp_path / "build")


def test_harmless_environment_passes(tmp_path: Path) -> None:
    promote_stub.inspect_build_environment(
        {"PATH": "C:/x", "CMAKE_BUILD_PARALLEL_LEVEL": "4", "CL": ""}, tmp_path / "a" / "build")


@pytest.mark.parametrize("name", ["Directory.Build.targets", "Directory.Build.props",
                                  "Directory.Build.rsp"])
def test_msbuild_directory_files_above_the_build_are_refused(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("<Project/>", encoding="utf-8")
    with pytest.raises(promote_stub.PromotionError, match="MSBuild would import"):
        promote_stub.inspect_build_environment({}, tmp_path / "stage" / "build")


def test_per_user_msbuild_extensions_are_refused(tmp_path: Path) -> None:
    ext = tmp_path / "local" / "Microsoft" / "MSBuild" / "Current" / "Imports" / "ImportAfter"
    ext.mkdir(parents=True)
    (ext / "inject.targets").write_text("<Project/>", encoding="utf-8")
    with pytest.raises(promote_stub.PromotionError, match="inject.targets"):
        promote_stub.inspect_build_environment(
            {"LOCALAPPDATA": str(tmp_path / "local")}, tmp_path / "stage" / "build")
