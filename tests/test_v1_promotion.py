"""Promoting a runtime-hardening feature into v1 is one reviewed change in two
places, and this file keeps the two in step.

Promotion is "approved opt-in": a promoted flag is allowed in --v1-release
builds but stays off unless the publisher asks for it. The packer admits a
flag when ``packer/container.V1_PROMOTED_ROWS`` lists its row; the gate judges
the row for v1 when ``tools/production_gate.V1_EXCLUDED_FEATURES`` no longer
excludes it. One without the other either ships a flag nobody judged or
judges a flag v1 refuses.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from packer import container, orchestrator
from tools import production_gate


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "production_compatibility.json"
CORPUS = ROOT / "tests" / "production_corpus.ps1"

# PackInfo flags that describe the input or how it is loaded, not an option.
STRUCTURAL_FLAGS = (container.FLAG_HAS_TLS | container.FLAG_HAS_EXCEPTIONS
                    | container.FLAG_LOAD_CONFIG | container.FLAG_DLL_PRELOAD_IAT)


def _all_flags() -> dict[str, int]:
    return {name: value for name, value in vars(container).items()
            if name.startswith("FLAG_") and isinstance(value, int)}


def test_repository_promotion_state_is_consistent() -> None:
    assert production_gate.v1_promotion_problem() == ""


@pytest.mark.parametrize("flag, row", sorted(container.HARDENING_FLAG_ROWS.items()))
def test_a_flag_admitted_into_v1_has_its_row_promoted_in_both_places(flag: int, row: str) -> None:
    admitted = not (flag & container.V1_EXCLUDED_FLAGS)
    assert admitted == (row in container.V1_PROMOTED_ROWS), row
    assert admitted == (row not in production_gate.V1_EXCLUDED_FEATURES), row
    if admitted:
        for prerequisite in production_gate.HARDENING_ROW_PREREQUISITES.get(row, ()):
            assert prerequisite in container.V1_PROMOTED_ROWS, (row, prerequisite)


def test_every_option_flag_is_either_a_hardening_row_or_always_excluded() -> None:
    """A new PackInfo option cannot slip into v1 by being in neither list."""
    for name, flag in _all_flags().items():
        if flag & STRUCTURAL_FLAGS:
            continue
        declared = flag in container.HARDENING_FLAG_ROWS
        always = bool(flag & container.V1_ALWAYS_EXCLUDED_FLAGS)
        assert declared != always, name


def test_the_server_shard_stays_excluded_whatever_is_promoted() -> None:
    everything = frozenset(container.HARDENING_FLAG_ROWS.values())
    excluded = container.v1_excluded_flags(everything)
    assert excluded == container.V1_ALWAYS_EXCLUDED_FLAGS == (
        container.FLAG_SERVER_SHARD_PIPE | container.FLAG_SERVER_SHARD_KR2)
    # Virtualization rows are promotable: FLAG_PAGED_DVM marks every
    # virtualized pack, and the variants carry their own build-record bits.
    for flag, row in ((container.FLAG_PAGED_DVM, "virtualization.selected_functions"),
                      (container.FLAG_DVM_PAGED_FORMAT, "virtualization.paged_format"),
                      (container.FLAG_DVM_WHOLE_PROGRAM, "virtualization.whole_program"),
                      (container.FLAG_STRICT_DLL_SEARCH, "hardening.strict_dll_search")):
        assert not excluded & flag
        assert container.HARDENING_FLAG_ROWS[flag] == row


def test_promoting_one_row_admits_exactly_its_flags() -> None:
    excluded = container.v1_excluded_flags(frozenset({"hardening.memory_guard"}))
    assert not excluded & (container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_EVICT)
    assert excluded & container.FLAG_MEMGUARD_BIND
    assert excluded & container.FLAG_ANTIDEBUG
    assert container.v1_excluded_flags() == container.V1_EXCLUDED_FLAGS


def test_gate_and_packer_name_the_same_hardening_rows() -> None:
    assert set(container.HARDENING_FLAG_ROWS.values()) | container.FLAGLESS_FEATURE_ROWS == \
        set(production_gate.HARDENING_FEATURE_IDS)
    assert not container.FLAGLESS_FEATURE_ROWS & set(container.HARDENING_FLAG_ROWS.values())
    assert set(production_gate.HARDENING_FEATURE_IDS) <= production_gate.V1_EXCLUDED_FEATURES \
        | container.V1_PROMOTED_ROWS
    # Prerequisites are judged before the rows that need them.
    order = list(production_gate.HARDENING_FEATURE_IDS)
    for row, prerequisites in production_gate.HARDENING_ROW_PREREQUISITES.items():
        for prerequisite in prerequisites:
            assert order.index(prerequisite) < order.index(row)


# Every hardening row excluded and none promoted: the state before any
# promotion, so these rules are checked whatever the repository promotes.
UNPROMOTED = (production_gate.V1_EXCLUDED_FEATURES
              | frozenset(production_gate.HARDENING_FEATURE_IDS))


def test_half_done_promotion_is_reported() -> None:
    row = "hardening.anti_debug"
    gate_only = production_gate.v1_promotion_problem(
        excluded=UNPROMOTED - {row}, promoted=frozenset())
    assert row in gate_only and "half done" in gate_only
    packer_only = production_gate.v1_promotion_problem(
        excluded=UNPROMOTED, promoted=frozenset({row}))
    assert row in packer_only and "half done" in packer_only
    both = production_gate.v1_promotion_problem(
        excluded=UNPROMOTED - {row}, promoted=frozenset({row}))
    assert both == ""


def test_memory_guard_bind_is_promoted_only_with_or_after_anti_debug() -> None:
    bind = "hardening.memory_guard_bind"
    guard = "hardening.memory_guard"
    anti_debug = "hardening.anti_debug"
    early = frozenset({bind, guard})
    problem = production_gate.v1_promotion_problem(
        excluded=UNPROMOTED - early, promoted=early)
    assert anti_debug in problem and "with or after" in problem
    together = frozenset({bind, guard, anti_debug})
    assert production_gate.v1_promotion_problem(
        excluded=UNPROMOTED - together, promoted=together) == ""


def test_gate_refuses_to_run_with_a_half_done_promotion(monkeypatch, capsys) -> None:
    # The packer promotes the tamper monitor; a gate that still excluded it
    # would ship a flag nobody judged.
    assert "hardening.tamper_monitor" in container.V1_PROMOTED_ROWS
    monkeypatch.setattr(production_gate, "V1_EXCLUDED_FEATURES",
                        production_gate.V1_EXCLUDED_FEATURES | {"hardening.tamper_monitor"})
    assert production_gate.main(["--scope", "v1", "--format", "json"]) == 2
    assert "half done" in json.loads(capsys.readouterr().out)["error"]


def test_packer_v1_check_follows_the_promoted_rows(monkeypatch) -> None:
    options = orchestrator.PackOptions(anti_debug=True, memory_guard=True,
                                       memory_guard_evict=True)
    # All three rows are promoted for 1.0.0.
    assert orchestrator._v1_excluded_runtime_flags(options) == 0
    monkeypatch.setattr(container, "V1_EXCLUDED_FLAGS",
                        container.v1_excluded_flags(frozenset()))
    assert orchestrator._v1_excluded_runtime_flags(options) == (
        container.FLAG_ANTIDEBUG | container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_EVICT)
    monkeypatch.setattr(container, "V1_EXCLUDED_FLAGS", container.v1_excluded_flags(
        frozenset({"hardening.memory_guard"})))
    assert orchestrator._v1_excluded_runtime_flags(options) == container.FLAG_ANTIDEBUG
    assert orchestrator._v1_excluded_runtime_flags(orchestrator.PackOptions()) == 0


def test_hardening_rows_are_declared_experimental_with_native_checks() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    rows = {item["id"]: item for item in matrix["features"]}
    assert "hardening.runtime_layers" not in rows
    corpus = CORPUS.read_text(encoding="utf-8")
    for row in production_gate.HARDENING_FEATURE_IDS:
        feature = rows[row]
        assert feature["required"] is True
        # Only clean-Windows capture evidence may make a row proven, and the
        # gate derives that; the declaration never claims it.
        assert feature["status"] != "proven"
        assert feature["native_checks"], row
        for check in feature["native_checks"]:
            assert f"'{check}'" in corpus, (row, check)
        assert production_gate.feature_vm_matrix_path(row).name in feature["blocker"]


def test_hardening_rows_apply_where_the_packer_accepts_the_option() -> None:
    """The memory guard (and its refinements), the tamper monitor and process
    hardening are refused for DLLs by packer/payload.py; anti-debug is not."""
    rows = {item["id"]: item for item in production_gate.load_matrix(MATRIX)["features"]}
    assert rows["hardening.anti_debug"]["applies_to"] == ["exe", "dll"]
    for row in ("hardening.memory_guard", "hardening.memory_guard_bind",
                "hardening.tamper_monitor", "hardening.process_hardening",
                "hardening.strict_dll_search", "obfuscation.compile_time"):
        assert rows[row]["applies_to"] == ["exe"], row
    for row in ("virtualization.selected_functions", "virtualization.paged_format",
                "virtualization.whole_program"):
        assert rows[row]["applies_to"] == ["exe", "dll"], row


def test_virtualization_row_applies_to_exes_and_dlls_and_is_captured_by_its_flag() -> None:
    rows = {item["id"]: item for item in production_gate.load_matrix(MATRIX)["features"]}
    row = production_gate.VIRTUALIZATION_FEATURE_ID
    assert rows[row]["applies_to"] == ["exe", "dll"]
    assert production_gate.hardening_capture_flags(row) == container.FLAG_PAGED_DVM
    assert production_gate.feature_vm_matrix_path(row).name == \
        "vm_matrix_feature_virtualization.json"
    assert row in container.V1_PROMOTED_ROWS
    assert row not in production_gate.V1_EXCLUDED_FEATURES


@pytest.mark.parametrize("row, flags, suffix", [
    ("virtualization.paged_format",
     container.FLAG_DVM_PAGED_FORMAT | container.FLAG_PAGED_DVM, "virtualization_paged"),
    ("virtualization.whole_program",
     container.FLAG_DVM_WHOLE_PROGRAM | container.FLAG_PAGED_DVM, "virtualization_all"),
    ("hardening.strict_dll_search",
     container.FLAG_STRICT_DLL_SEARCH | container.FLAG_PROCESS_HARDENING, "strict_dll_search"),
    ("obfuscation.compile_time", 0, "obfuscation"),
])
def test_promoted_variant_rows_are_captured_by_their_own_bits(row, flags, suffix) -> None:
    assert production_gate.hardening_capture_flags(row) == flags
    assert production_gate.feature_vm_matrix_path(row).name == f"vm_matrix_feature_{suffix}.json"
    assert row in container.V1_PROMOTED_ROWS
    assert row not in production_gate.V1_EXCLUDED_FEATURES


def test_variant_rows_need_their_base_row() -> None:
    prerequisites = production_gate.HARDENING_ROW_PREREQUISITES
    for row in ("virtualization.paged_format", "virtualization.whole_program"):
        assert prerequisites[row] == (production_gate.VIRTUALIZATION_FEATURE_ID,)
    assert prerequisites["hardening.strict_dll_search"] == ("hardening.process_hardening",)


def test_v1_admits_the_paged_format(tmp_path) -> None:
    from packer import orchestrator as orch
    from packer.orchestrator import VirtualizationSpec
    # A placeholder input: the pack gets past the v1 checks and stops at parsing.
    source = tmp_path / "input.exe"
    source.write_bytes(b"MZ" + bytes(510))
    options = orch.PackOptions(
        v1_release=True, use_block_vm=False,
        virtualization_specs=(VirtualizationSpec("f", 0x1000, 0x10),),
        output_path=str(tmp_path / "out.exe"))
    result = orch.pack_file(str(source), options)
    assert not result.ok
    assert "block format" not in str(result.error)
    assert "experimental" not in str(result.error)


def test_capture_flags_cover_the_row_and_bind_prerequisites() -> None:
    assert production_gate.hardening_capture_flags("hardening.anti_debug") == \
        container.FLAG_ANTIDEBUG
    assert production_gate.hardening_capture_flags("hardening.memory_guard") == \
        container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_EVICT
    assert production_gate.hardening_capture_flags("hardening.memory_guard_bind") == (
        container.FLAG_MEMGUARD_BIND | container.FLAG_MEMGUARD | container.FLAG_ANTIDEBUG)
    assert production_gate.feature_vm_matrix_path("hardening.anti_debug").name == \
        "vm_matrix_feature_anti_debug.json"
