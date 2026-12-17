"""Guard CF preservation planning and immutable outer metadata emission."""

from __future__ import annotations

import struct
from dataclasses import replace
from types import SimpleNamespace

import pytest

from lifter import virtualization_plan, win64_thunk
from packer import assemble, cfg_preservation, container, pe_analyze


def _load_config(*, interior: bool = True, unsupported=()):
    targets = [
        pe_analyze.ParsedGuardTarget(0x1000, b"\0"),
        pe_analyze.ParsedGuardTarget(0x2000, b"\0"),
    ]
    if interior:
        targets.insert(1, pe_analyze.ParsedGuardTarget(0x1010, b"\0"))
    return pe_analyze.ParsedLoadConfig(
        directory_rva=0x3000,
        directory_size=320,
        declared_size=320,
        major_version=0,
        minor_version=0,
        guard_flags=0x10000500,
        security_cookie_rva=0x3400,
        guard_cf_check_function_pointer_rva=0x3410,
        guard_cf_dispatch_function_pointer_rva=0x3418,
        guard_cf_function_table_rva=0x3200,
        guard_cf_targets=tuple(targets),
        guard_address_taken_iat_entry_table_rva=0,
        guard_address_taken_iat_entries=(),
        guard_long_jump_target_table_rva=0,
        guard_long_jump_targets=(),
        guard_eh_continuation_table_rva=0,
        guard_eh_continuation_targets=(),
        dynamic_value_relocations_present=(
            "dynamic_value_relocations" in unsupported),
        chpe_metadata_present=("chpe_metadata" in unsupported),
        xfg_present=("xfg" in unsupported),
        unsupported_features=tuple(unsupported),
        raw=b"\0" * 320,
    )


def _parsed(*, interior: bool = True, unsupported=()):
    return SimpleNamespace(
        image_base=0x140000000,
        size_of_image=0x6000,
        section_alignment=0x1000,
        sections=(pe_analyze.ParsedSection(
            ".text", 0x1000, 0x1000, b"\xC3", 0x60000020),),
        oep_rva=0x1000,
        is_dll=False,
        dll_characteristics=0x4160,
        load_config=_load_config(interior=interior, unsupported=unsupported),
    )


def _manifest():
    return SimpleNamespace(functions=(SimpleNamespace(
        target_rva=0x1000,
        target_size=0x20,
        cfg_target_rvas=(0x5000,),
        generated_executable_ranges=(SimpleNamespace(rva=0x5000, size=0x40),),
    ),))


def test_cfg_plan_merges_generated_thunk_and_removes_tombstoned_interior() -> None:
    plan = cfg_preservation.build_cfg_preservation_plan(_parsed(), _manifest())

    assert [target.rva for target in plan.source_targets] == [
        0x1000, 0x1010, 0x2000]
    assert [target.rva for target in plan.retained_source_targets] == [
        0x1000, 0x2000]
    assert [target.rva for target in plan.removed_tombstoned_interior_targets] == [
        0x1010]
    assert [target.rva for target in plan.generated_thunk_targets] == [0x5000]
    assert [target.rva for target in plan.merged_declared_targets] == [
        0x1000, 0x2000, 0x5000]
    assert plan.generated_thunk_targets[0].metadata == b"\0"
    assert plan.preservation_supported is False
    assert any("tombstoned interiors" in blocker for blocker in plan.blockers)


def test_guard_cf_plan_claims_only_the_implemented_runtime_contract() -> None:
    plan = cfg_preservation.build_cfg_preservation_plan(
        _parsed(interior=False), _manifest())

    assert plan.live_load_config_emitted is True
    assert plan.guard_pointer_initialization_proven is True
    assert plan.runtime_target_registration_proven is True
    assert plan.preservation_supported is True
    assert plan.blockers == ()


def test_unsupported_source_features_are_preserved_as_precise_blockers() -> None:
    plan = cfg_preservation.build_cfg_preservation_plan(
        _parsed(interior=False, unsupported=(
            "dynamic_value_relocations", "chpe_metadata")),
        _manifest(),
    )
    assert plan.unsupported_source_features == (
        "dynamic_value_relocations", "chpe_metadata")
    assert "dynamic_value_relocations, chpe_metadata" in plan.blockers[-1]


def test_non_guard_source_does_not_invent_cfg_activation() -> None:
    parsed = SimpleNamespace(dll_characteristics=0, load_config=None)
    plan = cfg_preservation.build_cfg_preservation_plan(parsed, _manifest())

    assert plan.source_guard_cf_enabled is False
    assert [target.rva for target in plan.generated_thunk_targets] == [0x5000]
    assert plan.preservation_supported is True
    assert plan.live_load_config_emitted is False


def test_present_non_guard_load_config_is_not_silently_dropped() -> None:
    load_config = replace(
        _load_config(interior=False),
        guard_flags=0,
        guard_cf_check_function_pointer_rva=0,
        guard_cf_dispatch_function_pointer_rva=0,
        guard_cf_function_table_rva=0,
        guard_cf_targets=(),
    )
    parsed = SimpleNamespace(dll_characteristics=0, load_config=load_config)

    plan = cfg_preservation.build_cfg_preservation_plan(parsed)

    assert plan.source_load_config_present is True
    assert plan.source_guard_cf_enabled is False
    assert plan.preservation_supported is True
    assert plan.live_load_config_emitted is True
    assert cfg_preservation.require_cfg_preservation_supported(parsed) == plan


def test_cfg_instrumented_load_config_without_header_bit_stays_cfg_off() -> None:
    # MSVC emits this whenever CFG-instrumented CRT objects are linked without
    # /guard:cf: GuardFlags has CF_INSTRUMENTED and the check pointer is set,
    # but there is no GFID table and DllCharacteristics lacks GUARD_CF. The
    # loader runs it with CFG off, and the packed output must not turn CFG on.
    load_config = replace(
        _load_config(interior=False),
        guard_flags=0x100,
        guard_cf_dispatch_function_pointer_rva=0,
        guard_cf_function_table_rva=0,
        guard_cf_targets=(),
    )
    assert load_config.has_guard_cf is True
    parsed = SimpleNamespace(dll_characteristics=0x8160, load_config=load_config)

    plan = cfg_preservation.build_cfg_preservation_plan(parsed)

    assert plan.source_guard_cf_enabled is False
    assert plan.preservation_supported is True
    assert plan.live_load_config_emitted is True


def test_global_xfg_generated_thunk_fails_closed_without_synthesized_hash() -> None:
    load_config = replace(
        _load_config(interior=False),
        xfg_present=True,
        guard_cf_targets=(
            pe_analyze.ParsedGuardTarget(0x1000, b"\0"),
            pe_analyze.ParsedGuardTarget(0x2000, b"\0"),
        ),
    )
    parsed = _parsed(interior=False)
    parsed.load_config = load_config

    plan = cfg_preservation.build_cfg_preservation_plan(parsed, _manifest())

    assert plan.preservation_supported is False
    assert any("8-byte XFG function hashes" in blocker for blocker in plan.blockers)


def test_suppressed_source_targets_are_preserved_by_outer_loader_metadata() -> None:
    load_config = replace(
        _load_config(interior=False),
        guard_cf_targets=(
            pe_analyze.ParsedGuardTarget(0x1000, b"\x01"),
            pe_analyze.ParsedGuardTarget(0x2000, b"\x02"),
        ),
    )
    parsed = _parsed(interior=False)
    parsed.load_config = load_config

    plan = cfg_preservation.build_cfg_preservation_plan(parsed)

    assert plan.preservation_supported is True
    assert [target.metadata for target in plan.merged_declared_targets] == [
        b"\x01", b"\x02"]


def test_default_assembler_rejects_unsupported_load_config_before_output(tmp_path) -> None:
    output = tmp_path / "must-not-exist.exe"
    artifacts = SimpleNamespace(is_dll=False)
    parsed = _parsed(
        interior=False, unsupported=("dynamic_value_relocations",))

    with pytest.raises(assemble.AssembleError, match="Guard CF preservation blocked") \
            as rejected:
        assemble.build_output_pe(
            parsed,
            artifacts,
            str(output),
        )

    assert rejected.value.preservation_plan.source_guard_cf_enabled is True
    assert rejected.value.preservation_plan.unsupported_source_features == (
        "dynamic_value_relocations",)
    assert output.exists() is False


def test_guard_cf_with_memory_guard_is_not_refused_by_cfg_preservation(tmp_path) -> None:
    """Guard CF + memory guard is supported (native proof in
    tests/test_memguard_soak_native.py, cfg_*): CFG preservation no longer
    refuses it, so this hand-built artifact gets past the plan and stops only
    later, at stub selection or the payload key, neither of which it supplies
    (the memory guard is a promoted v1 option, so the bundled stub accepts
    it)."""
    output = tmp_path / "must-not-exist.exe"
    artifacts = SimpleNamespace(
        is_dll=False, flags=container.FLAG_MEMGUARD)

    with pytest.raises((assemble.AssembleError, ValueError)) as stopped:
        assemble.build_output_pe(
            _parsed(interior=False), artifacts, str(output))

    assert "Guard CF" not in str(stopped.value)
    assert "memory guard" not in str(stopped.value)
    assert output.exists() is False


def test_live_load_config_merges_outer_targets_and_shadows_os_slots() -> None:
    parsed = _parsed(interior=False)
    source = bytearray(0x1000)
    for rva, value in (
        (0x3400, 0x1122334455667788),
        (0x3410, parsed.image_base + 0x2100),
        (0x3418, parsed.image_base + 0x2200),
    ):
        source[rva - 0x3000:rva - 0x3000 + 8] = value.to_bytes(8, "little")
    parsed.sections = [pe_analyze.ParsedSection(
        ".data", 0x3000, 0x1000, bytes(source), 0xC0000040)]
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _manifest())

    live = cfg_preservation.build_live_load_config(
        parsed, plan, section_rva=0x7000, image_base=parsed.image_base,
        outer_target_rvas=(0x8000,))

    assert live is not None
    table_va = int.from_bytes(live.data[128:136], "little")
    table_rva = table_va - parsed.image_base
    count = int.from_bytes(live.data[136:144], "little")
    assert count == 4
    table_offset = table_rva - live.section_rva
    entries = [
        int.from_bytes(live.data[table_offset + i * 5:table_offset + i * 5 + 4],
                       "little")
        for i in range(count)
    ]
    assert entries == [0x1000, 0x2000, 0x5000, 0x8000]
    assert [copy.source_rva for copy in live.runtime_slot_copies] == [
        0x3400, 0x3410, 0x3418]
    assert live.directory_rva == 0x7000
    assert live.directory_size == 320
    assert all(target >= 0x7000 for target in live.relocation_target_rvas)


def test_runtime_recipe_carries_slots_and_exact_target_flags() -> None:
    slots = (
        cfg_preservation.RuntimeSlotCopy(0x3400, 0x7200, "cookie"),
        cfg_preservation.RuntimeSlotCopy(0x3410, 0x7208, "check"),
    )
    targets = (
        cfg_preservation.PlannedCfgTarget(0x1000, b"\0", "source"),
        cfg_preservation.PlannedCfgTarget(0x2000, b"\x08", "source"),
    )

    live_data = bytearray(0x220)
    struct.pack_into("<Q", live_data, 0x80, 0x140000000 + 0x7100)
    live = cfg_preservation.LiveLoadConfigImage(
        image_base=0x140000000,
        section_rva=0x7000,
        directory_rva=0x7000,
        directory_size=0x140,
        data=bytes(live_data),
        relocation_target_rvas=(0x7080, 0x7200, 0x7208),
        runtime_slot_copies=slots,
    )
    blob = cfg_preservation.build_runtime_slot_blob(
        slots,
        targets,
        live_load_config=live,
        dll_characteristics=0x4160,
    )
    (
        magic,
        version,
        slot_count,
        target_count,
        relocation_count,
        dll_characteristics,
        directory_rva,
        directory_size,
        section_rva,
        section_size,
        section_characteristics,
        section_sha256,
    ) = cfg_preservation.RUNTIME_HEADER.unpack_from(blob)

    assert magic == cfg_preservation.RUNTIME_MAGIC
    assert version == cfg_preservation.RUNTIME_VERSION
    assert (slot_count, target_count) == (2, 2)
    assert relocation_count == 3
    assert dll_characteristics == 0x4160
    assert (directory_rva, directory_size) == (0x7000, 0x140)
    assert (section_rva, section_size, section_characteristics) == (
        0x7000,
        len(live_data),
        cfg_preservation.LIVE_SECTION_CHARACTERISTICS,
    )
    assert len(section_sha256) == 32 and any(section_sha256)
    target_offset = cfg_preservation.RUNTIME_HEADER.size + (
        slot_count * cfg_preservation.RUNTIME_ENTRY.size)
    assert cfg_preservation.RUNTIME_TARGET.unpack_from(blob, target_offset) == (
        0x1000, 0)
    assert cfg_preservation.RUNTIME_TARGET.unpack_from(
        blob, target_offset + cfg_preservation.RUNTIME_TARGET.size) == (
            0x2000, 0x08)
    relocation_offset = target_offset + (
        target_count * cfg_preservation.RUNTIME_TARGET.size
    )
    assert [
        cfg_preservation.RUNTIME_RELOCATION.unpack_from(
            blob,
            relocation_offset + index * cfg_preservation.RUNTIME_RELOCATION.size,
        )[0]
        for index in range(relocation_count)
    ] == [0x7080, 0x7200, 0x7208]


# ---- XFG hash lift (plumbing) -----------------------------------------------
#
# These tests cover the ``_lift_xfg_hash`` / ``_read_source_bytes`` plumbing
# that reads the /GUARD:XFG function hash from ``source_rva - 8`` in the
# source PE's .text, and the ``PlannedCfgTarget.xfg_hash`` carry on the
# generated-thunk plan. Thunk-layout emission (writing the hash at
# ``thunk_rva - 8`` in the generated section) is a separate workstream in
# ``virtualize._build_generated_sections`` and ``plan.compile_virtualization_manifest``;
# until that lands, the plan still correctly fails closed for XFG + selected
# virt, but the message now reports the lifted/total ratio for diagnostics.

def _parsed_with_xfg_source(*, hash_bytes: bytes = b""):
    """A parsed PE with a /GUARD:XFG-shaped .text and an 8-byte hash slot.

    ``hash_bytes`` is written at RVA 0x1000 (which places it immediately
    before a function at 0x1008). ``_lift_xfg_hash`` on source_rva=0x1008
    should return that byte sequence.
    """
    text = bytearray(0x1000)
    if hash_bytes:
        assert len(hash_bytes) == 8
        text[0:8] = hash_bytes
    text[8:9] = b"\xC3"  # fake RET at the function entry
    # XFG present but *supported* (not an unsupported-feature blocker): this
    # mirrors production ``analyze_pe``, which sets ``xfg_present`` from the
    # guard flags/pointers and never lists "xfg" in ``unsupported_features``.
    load_config = replace(_load_config(interior=False), xfg_present=True)
    return SimpleNamespace(
        image_base=0x140000000,
        size_of_image=0x6000,
        section_alignment=0x1000,
        sections=(pe_analyze.ParsedSection(
            ".text", 0x1000, 0x1000, bytes(text), 0x60000020),),
        oep_rva=0x1008,
        is_dll=False,
        dll_characteristics=0x4160,
        load_config=load_config,
    )


def _manifest_at(source_rva: int, thunk_rva: int = 0x5000):
    return SimpleNamespace(functions=(SimpleNamespace(
        target_rva=source_rva,
        target_size=0x20,
        cfg_target_rvas=(thunk_rva,),
        generated_executable_ranges=(SimpleNamespace(rva=thunk_rva, size=0x40),),
    ),))


def test_lift_xfg_hash_reads_eight_bytes_before_source_rva() -> None:
    hash_bytes = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    parsed = _parsed_with_xfg_source(hash_bytes=hash_bytes)
    lifted = cfg_preservation._lift_xfg_hash(parsed, 0x1008)
    assert lifted == hash_bytes


def test_lift_xfg_hash_returns_empty_when_slot_is_unmapped() -> None:
    parsed = _parsed_with_xfg_source()
    # RVA 0x4 would require reading from RVA -4; must return empty.
    assert cfg_preservation._lift_xfg_hash(parsed, 0x4) == b""
    # RVA inside the gap between the .text end and the next section is
    # unmapped and must return empty.
    assert cfg_preservation._lift_xfg_hash(parsed, 0x3000) == b""


def test_generated_thunk_plan_carries_lifted_xfg_hash() -> None:
    hash_bytes = b"\xAA\xBB\xCC\xDD\xEE\xFF\x01\x02"
    parsed = _parsed_with_xfg_source(hash_bytes=hash_bytes)
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _manifest_at(0x1008, 0x5000))
    # The thunk target now records the lifted hash on PlannedCfgTarget.
    (thunk_target,) = plan.generated_thunk_targets
    assert thunk_target.rva == 0x5000
    assert thunk_target.origin == "generated_thunk"
    assert thunk_target.xfg_hash == hash_bytes
    # The parsed PE now caches the hash for the manifestless assemble replan.
    assert parsed.generated_cfg_xfg_hashes.get(0x5000) == hash_bytes


def test_generated_thunk_plan_supported_when_hash_lifted() -> None:
    hash_bytes = b"\x99\x88\x77\x66\x55\x44\x33\x22"
    parsed = _parsed_with_xfg_source(hash_bytes=hash_bytes)
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _manifest_at(0x1008, 0x5000))
    # Every generated thunk carries a source-lifted XFG hash, so the
    # thunk-layout emission at thunk_rva-8 is in place and preservation is
    # supported -- the "emission pending" blocker is gone for good.
    (thunk_target,) = plan.generated_thunk_targets
    assert thunk_target.xfg_hash == hash_bytes
    assert plan.preservation_supported is True
    assert plan.blockers == ()


def test_generated_thunk_plan_blocker_when_source_hash_unreadable() -> None:
    parsed = _parsed_with_xfg_source(hash_bytes=b"")
    # 0x1000 is a declared indirect-call target at the start of .text: its
    # hash slot (0xFF8) lies outside every section, so there is nothing to
    # lift for a function whose callers do check the hash.
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _manifest_at(0x1000, 0x5000))
    assert plan.preservation_supported is False
    assert any(
        "0/1 lifted" in blocker and "no readable source hash slot" in blocker
        for blocker in plan.blockers
    )
    # R3-C-9: the blocker names what to leave native and the alternative.
    (blocker,) = plan.blockers
    assert "--virtualize-exclude 0x1000" in blocker
    assert "relink without /guard:xfg" in blocker
    error = cfg_preservation.CfgPreservationBlocked(plan)
    assert error.lethe_error_code == "virtualization_cfg_preservation_blocked"


def test_generated_thunk_plan_fills_the_slot_for_a_non_target() -> None:
    """MSVC emits an XFG hash only before address-taken functions, so the first
    function of .text, when nothing calls it indirectly, has no slot to lift.
    Its thunk gets the zero hash, which no XFG call site expects: an indirect
    call to it still fails, as it would have in the source."""
    parsed = _parsed_with_xfg_source(hash_bytes=b"")
    parsed.load_config = replace(parsed.load_config, guard_cf_targets=(
        pe_analyze.ParsedGuardTarget(0x2000, b"\0"),))
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _manifest_at(0x1000, 0x5000))
    (thunk_target,) = plan.generated_thunk_targets
    assert thunk_target.xfg_hash == b"\0" * 8
    assert plan.preservation_supported is True
    assert plan.blockers == ()
    assert parsed.generated_cfg_xfg_hashes.get(0x5000) == b"\0" * 8


# ---- XFG thunk-layout emission (reserved pre-prologue hash slot) -------------


def _xfg_leaf_reader(count: int):
    """A strict reader over ``count`` back-to-back ``mov eax, 42; ret`` leaves."""
    leaf = bytes.fromhex("b82a000000c3")  # mov eax, 42 ; ret  (6 bytes)
    base = 0x1000
    raw = leaf * count
    reader = virtualization_plan.SectionImage(
        [virtualization_plan.SectionBytes(".text", base, len(raw), raw, 0x60000020)]
    )
    specs = [
        virtualization_plan.FunctionSpec(f"leaf{index}", base + index * len(leaf), len(leaf))
        for index in range(count)
    ]
    return reader, specs


def test_xfg_thunk_rva_minus_eight_lies_inside_generated_text() -> None:
    reader, specs = _xfg_leaf_reader(3)
    manifest = virtualization_plan.compile_virtualization_manifest(
        specs,
        reader,
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        reserve_xfg_hash_slots=True,
    )
    text_rva = manifest.generated_text_rva
    thunks = [fn.generated_executable_ranges[0].rva for fn in manifest.functions]
    assert len(thunks) == 3

    # The first function's 8-byte pre-prologue hash slot is inside the section.
    assert thunks[0] - 8 >= text_rva
    # Each subsequent slot starts at or after the previous thunk's code end, so
    # the hash never overlaps emitted thunk bytes.
    for previous, current in zip(thunks, thunks[1:]):
        assert current - 8 >= previous + win64_thunk.THUNK_CODE_SIZE

    # Every thunk entry stays 16-byte aligned (a valid CFG/XFG call target) and
    # the whole reserved region (hash slots + thunks) fits inside .lvtx.
    assert all(thunk % 16 == 0 for thunk in thunks)
    last_end = thunks[-1] + win64_thunk.THUNK_CODE_SIZE
    assert last_end <= text_rva + manifest.generated_text_size
    assert thunks[0] - 8 >= text_rva  # redundant guard for the first slot


def test_non_xfg_thunk_layout_is_byte_identical_without_reservation() -> None:
    # Non-XFG inputs (default ``reserve_xfg_hash_slots=False``) must keep the
    # original packed 16-aligned thunk layout so their output stays byte-for-
    # byte identical to pre-change packs.
    reader, specs = _xfg_leaf_reader(2)
    manifest = virtualization_plan.compile_virtualization_manifest(
        specs, reader, generated_text_rva=0x5000, generated_data_rva=0x7000
    )
    thunks = [fn.generated_executable_ranges[0].rva for fn in manifest.functions]
    assert thunks == [0x5000, 0x5000 + win64_thunk.THUNK_CODE_SIZE + 8]
    assert manifest.generated_text_size == 2 * (win64_thunk.THUNK_CODE_SIZE + 8)
