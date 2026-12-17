"""Behavioral release-safety tests for output publication and validation."""
from __future__ import annotations

import os
import struct
from types import SimpleNamespace

import pytest

from packer import (
    assemble, container, keyed_validation, orchestrator, payload, pe_analyze,
    report,
)


def _patch_pipeline(monkeypatch, *, fail: bool,
                    server_shard: bytes | None = None) -> list[str]:
    stages: list[str] = []
    monkeypatch.setattr(pe_analyze, "analyze_pe", lambda _path: SimpleNamespace(is_dll=False))
    monkeypatch.setattr(payload, "build_payload", lambda *_args: object())

    def fake_assemble(_parsed, _artifacts, output_path, **_kwargs):
        stages.append(output_path)
        with open(output_path, "wb") as output:
            output.write(b"candidate")
        if fail:
            raise RuntimeError("assembly failed after staging")
        return SimpleNamespace(server_shard=server_shard, output_path=output_path)

    monkeypatch.setattr(assemble, "build_output_pe", fake_assemble)
    monkeypatch.setattr(
        report, "validate_packed",
        lambda _path, **_kw: report.ValidationResult(
            True, section_count=1, format_version=container.FORMAT_VERSION))
    monkeypatch.setattr(
        keyed_validation, "validate_staged_output",
        lambda *_args, **_kwargs: keyed_validation.KeyedValidationResult(
            True, section_count=1))
    monkeypatch.setattr(orchestrator, "_pe_content_id", lambda _path: "a" * 64)
    return stages


def test_pack_rejects_same_input_output_without_modifying_source(tmp_path):
    source = tmp_path / "app.exe"
    source.write_bytes(b"source bytes")

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(output_path=str(source)))

    assert not result.ok
    assert "same file" in result.error
    assert source.read_bytes() == b"source bytes"


def test_pack_rejects_hardlink_alias_without_modifying_source(tmp_path):
    source = tmp_path / "app.exe"
    alias = tmp_path / "alias.exe"
    source.write_bytes(b"source bytes")
    try:
        os.link(source, alias)
    except OSError as exc:
        pytest.skip(f"hard links unavailable: {exc}")

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(output_path=str(alias)))

    assert not result.ok
    assert "same file" in result.error
    assert source.read_bytes() == b"source bytes"


@pytest.mark.parametrize("option", ["memory_guard", "process_hardening"])
def test_dll_rejects_process_global_runtime_options_before_analysis(
        monkeypatch, tmp_path, option):
    source = tmp_path / "plugin.dll"
    output = tmp_path / "plugin.packed.dll"
    source.write_bytes(b"source bytes")
    output.write_bytes(b"previous release")
    analyzed: list[str] = []
    monkeypatch.setattr(
        pe_analyze, "analyze_pe",
        lambda path: analyzed.append(path) or SimpleNamespace(is_dll=True))
    options = orchestrator.PackOptions(
        output_path=str(output), is_dll=True,
        **{option: True},
    )

    result = orchestrator.pack_file(str(source), options)

    assert not result.ok
    assert analyzed == []
    assert output.read_bytes() == b"previous release"
    assert list(tmp_path.glob("*.source")) == []


def test_failed_pack_preserves_existing_output_and_removes_unique_stage(
        monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source")
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(monkeypatch, fail=True)

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False))

    assert not result.ok
    assert output.read_bytes() == b"previous release"
    assert len(stages) == 1
    assert not os.path.exists(stages[0])
    assert stages[0] != str(output)


def test_invalid_stage_is_not_uploaded_or_published_and_is_removed(
        monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source")
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(
        monkeypatch, fail=False, server_shard=b"s" * 32)
    monkeypatch.setattr(
        report, "validate_packed",
        lambda _path, **_kw: report.ValidationResult(False, "corrupt PackInfo"))
    content_ids: list[str] = []
    monkeypatch.setattr(
        orchestrator, "_pe_content_id",
        lambda path: content_ids.append(path) or "a" * 64)
    uploads: list[dict] = []
    monkeypatch.setattr(
        orchestrator, "_upload_shard",
        lambda *_args, **kwargs: uploads.append(kwargs))

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False,
            server_shard=True,
            shard_url=f"https://{orchestrator._SHARD_API_HOST}",
            shard_publish_signing_key_pem="publisher.pem",
            shard_reason="structural validation test"))

    assert not result.ok
    assert "staged output failed structural validation" in result.error
    assert "corrupt PackInfo" in result.error
    assert output.read_bytes() == b"previous release"
    assert content_ids == []
    assert uploads == []
    assert len(stages) == 1
    assert not os.path.exists(stages[0])


def test_successful_pack_atomically_replaces_existing_output(monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source")
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(monkeypatch, fail=False)

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False))

    assert result.ok
    assert output.read_bytes() == b"candidate"
    assert result.packed_size == len(b"candidate")
    assert len(stages) == 1 and not os.path.exists(stages[0])


@pytest.mark.parametrize("limit", [8, 9])
def test_output_byte_limit_checks_staged_bytes_before_publication(monkeypatch, tmp_path, limit):
    source = tmp_path / "app.exe"
    source.write_bytes(b"source")
    output = tmp_path / "app.packed.exe"
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(monkeypatch, fail=False)

    result = orchestrator.pack_file(str(source), orchestrator.PackOptions(
        output_path=str(output), is_dll=False, max_output_bytes=limit,
    ))

    assert result.packed_size == 9
    assert not os.path.exists(stages[0])
    if limit == 9:
        assert result.ok
        assert output.read_bytes() == b"candidate"
    else:
        assert not result.ok
        assert "exceeds the 8-byte output limit" in result.error
        assert output.read_bytes() == b"previous release"


def test_pack_uses_one_source_snapshot_and_removes_it(monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source A")
    stages = _patch_pipeline(monkeypatch, fail=False)
    analyzed: list[str] = []
    assembled: list[str] = []

    def fake_analyze(path):
        analyzed.append(path)
        assert path != str(source)
        with open(path, "rb") as fh:
            assert fh.read() == b"source A"
        return SimpleNamespace(is_dll=False)

    monkeypatch.setattr(pe_analyze, "analyze_pe", fake_analyze)
    original_assemble = assemble.build_output_pe

    def capture_assemble(parsed, artifacts, output_path, **kwargs):
        assembled.append(kwargs["input_path"])
        with open(kwargs["input_path"], "rb") as fh:
            assert fh.read() == b"source A"
        return original_assemble(parsed, artifacts, output_path, **kwargs)

    monkeypatch.setattr(assemble, "build_output_pe", capture_assemble)

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False))

    assert result.ok
    assert analyzed == assembled
    assert len(stages) == 1
    assert list(tmp_path.glob("*.source")) == []


def test_stale_virtualization_selection_fails_before_analysis(monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"rebuilt source")
    output.write_bytes(b"previous release")
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION", "1")

    def reject_analysis(_path):
        pytest.fail("a stale selection reached PE analysis")

    monkeypatch.setattr(pe_analyze, "analyze_pe", reject_analysis)
    result = orchestrator.pack_file(str(source), orchestrator.PackOptions(
        output_path=str(output), stub_path="fresh.dll", is_dll=False,
        virtualization_specs=(orchestrator.VirtualizationSpec("Init", 0x1000, 16),),
        virtualization_source_sha256="0" * 64,
        acknowledge_unproven_indirect_targets=True,
    ))

    assert not result.ok
    assert "selection source EXE SHA-256 mismatch" in result.error
    assert output.read_bytes() == b"previous release"
    assert list(tmp_path.glob("*.source")) == []


def test_source_replacement_during_pack_refuses_publication(monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source A")
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(monkeypatch, fail=False)
    assembled_inputs: list[str] = []

    def mutate_after_snapshot(path):
        with open(path, "rb") as fh:
            assert fh.read() == b"source A"
        source.write_bytes(b"source B")
        return SimpleNamespace(is_dll=False)

    monkeypatch.setattr(pe_analyze, "analyze_pe", mutate_after_snapshot)
    original_assemble = assemble.build_output_pe

    def capture_assemble(parsed, artifacts, output_path, **kwargs):
        assembled_inputs.append(kwargs["input_path"])
        with open(kwargs["input_path"], "rb") as fh:
            assert fh.read() == b"source A"
        return original_assemble(parsed, artifacts, output_path, **kwargs)

    monkeypatch.setattr(assemble, "build_output_pe", capture_assemble)

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False))

    assert not result.ok
    assert "source binary changed during packing" in result.error
    assert output.read_bytes() == b"previous release"
    assert len(assembled_inputs) == 1
    assert len(stages) == 1 and not os.path.exists(stages[0])
    assert list(tmp_path.glob("*.source")) == []


def test_keyed_invalid_stage_is_not_uploaded_or_published_and_is_removed(
        monkeypatch, tmp_path):
    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source")
    output.write_bytes(b"previous release")
    stages = _patch_pipeline(
        monkeypatch, fail=False, server_shard=b"s" * 32)
    monkeypatch.setattr(
        keyed_validation, "validate_staged_output",
        lambda *_args, **_kwargs: keyed_validation.KeyedValidationResult(
            False, "metadata envelope AES-GCM authentication failed"))
    content_ids: list[str] = []
    monkeypatch.setattr(
        orchestrator, "_pe_content_id",
        lambda path: content_ids.append(path) or "a" * 64)
    uploads: list[dict] = []
    monkeypatch.setattr(
        orchestrator, "_upload_shard",
        lambda *_args, **kwargs: uploads.append(kwargs))

    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(
            output_path=str(output), is_dll=False,
            server_shard=True,
            shard_url=f"https://{orchestrator._SHARD_API_HOST}",
            shard_publish_signing_key_pem="publisher.pem",
            shard_reason="keyed validation test"))

    assert not result.ok
    assert "staged output failed keyed validation" in result.error
    assert "AES-GCM authentication failed" in result.error
    assert output.read_bytes() == b"previous release"
    assert content_ids == []
    assert uploads == []
    assert len(stages) == 1
    assert not os.path.exists(stages[0])


def _minimal_packed_pe(*, live_offsets: tuple[int, ...],
                       decoy_offsets: tuple[int, ...], flags: int = 0,
                       oep_rva: int = 0x1000) -> bytes:
    """Build enough PE geometry for report.validate_packed behavioral tests."""
    blob = bytearray(0xE00)
    blob[:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", blob, coff, 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)
    optional = coff + 20
    struct.pack_into("<H", blob, optional, 0x20B)
    struct.pack_into("<I", blob, optional + 0x20, 0x1000)   # SectionAlignment
    struct.pack_into("<I", blob, optional + 0x38, 0x8000)
    section_table = optional + 0xF0

    def section(index, name, virtual_size, rva, raw_size, raw_ptr, chars):
        off = section_table + index * 40
        blob[off:off + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", blob, off + 8,
                         virtual_size, rva, raw_size, raw_ptr)
        struct.pack_into("<I", blob, off + 36, chars)

    section(0, b".ldata", 0x400, 0x2000, 0x400, 0x200, 0xC0000040)
    section(1, b".ltext", 0x400, 0x3000, 0x400, 0x600, 0x60000020)
    section(2, b".rdata2", 0x400, 0x4000, 0x400, 0xA00, 0x40000040)

    info = container.PackInfo(
        original_image_base=0x140000000,
        original_size_of_image=0x2000,
        oep_rva=oep_rva,
        is_dll=0,
        flags=flags,
        section_count=1,
        meta_rva=0x4000,
        meta_stored_size=0x80,
        meta_uncompressed_size=0x100,
        meta_nonce=b"n" * 12,
        meta_tag=b"t" * 16,
        sections_off=0,
        imports_off=container.SECTIONDESC_SIZE,
        imports_size=4,
        relocs_off=container.SECTIONDESC_SIZE + 4,
        relocs_size=0,
        aes_key_enc=b"k" * 32,
        kdf_salt=b"s" * 16,
        stub_text_rva=0x3000,
        stub_text_size=0x100,
    ).pack()
    for offset in live_offsets + decoy_offsets:
        blob[offset:offset + len(info)] = info
    return bytes(blob)


@pytest.mark.parametrize("oep_rva", (0, 0x2000))
def test_packed_exe_with_invalid_entrypoint_is_rejected(oep_rva):
    blob = _minimal_packed_pe(
        live_offsets=(0x200,), decoy_offsets=(), oep_rva=oep_rva)

    assert not report.validate_packed_bytes(blob).ok


@pytest.mark.parametrize("flag", [
    container.FLAG_SERVER_SHARD_PIPE, container.FLAG_SERVER_SHARD_KR2,
])
def test_v1_artifact_excludes_experimental_flags(flag):
    blob = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(), flags=flag)

    assert report.validate_packed_bytes(blob).ok
    assert not report.validate_packed_bytes(blob, v1=True).ok


@pytest.mark.parametrize("flags", [
    container.FLAG_ANTIDEBUG, container.FLAG_MEMGUARD,
    container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_EVICT,
    container.FLAG_ANTIDEBUG | container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_BIND,
    container.FLAG_TAMPER_MONITOR, container.FLAG_PROCESS_HARDENING,
    container.FLAG_PAGED_DVM,
])
def test_v1_artifact_accepts_promoted_hardening_flags(flags):
    """Approved opt-in (promoted for 1.0.0): allowed in a v1 artifact."""
    blob = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(), flags=flags)

    assert report.validate_packed_bytes(blob, v1=True).ok, hex(flags)


def test_strict_dll_search_flag_needs_process_hardening_and_is_approved_for_v1():
    strict = container.FLAG_STRICT_DLL_SEARCH | container.FLAG_PROCESS_HARDENING
    blob = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(), flags=strict)
    assert report.validate_packed_bytes(blob).ok
    assert report.validate_packed_bytes(blob, v1=True).ok

    alone = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(),
                               flags=container.FLAG_STRICT_DLL_SEARCH)
    assert not report.validate_packed_bytes(alone).ok


@pytest.mark.parametrize("bit", [container.FLAG_DVM_PAGED_FORMAT,
                                 container.FLAG_DVM_WHOLE_PROGRAM])
def test_virtualization_build_records_need_a_virtualized_pack(bit):
    with_vm = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(),
                                 flags=bit | container.FLAG_PAGED_DVM)
    assert report.validate_packed_bytes(with_vm).ok
    assert report.validate_packed_bytes(with_vm, v1=True).ok
    alone = _minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(), flags=bit)
    assert not report.validate_packed_bytes(alone).ok


def test_validator_ignores_read_only_decoy_and_accepts_one_live_container(tmp_path):
    packed = tmp_path / "packed.exe"
    packed.write_bytes(_minimal_packed_pe(live_offsets=(0x200,), decoy_offsets=(0xA80,)))

    result = report.validate_packed(str(packed))

    assert result.ok
    assert result.magic_offset == 0x200
    assert result.warnings == ["ignored 1 decoy PackInfo candidate(s)"]


def test_validator_rejects_decoy_only_container(tmp_path):
    packed = tmp_path / "packed.exe"
    packed.write_bytes(_minimal_packed_pe(live_offsets=(), decoy_offsets=(0xA80,)))

    result = report.validate_packed(str(packed))

    assert not result.ok
    assert "none is a structurally valid live container" in result.reason


def test_validator_rejects_ambiguous_live_containers(tmp_path):
    packed = tmp_path / "packed.exe"
    packed.write_bytes(_minimal_packed_pe(live_offsets=(0x200, 0x300), decoy_offsets=()))

    result = report.validate_packed(str(packed))

    assert not result.ok
    assert "ambiguous output" in result.reason
