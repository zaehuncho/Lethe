"""Strict builder-side selected-function virtualization planning contracts."""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import unwind_epilogue  # noqa: E402
import virtualization_plan as plan  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter  # noqa: E402
import daedalus_asm  # noqa: E402
import daedalus_ref  # noqa: E402
import daedalus_rolling  # noqa: E402
import shuffle_opcodes  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402


_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_EXEC = 0x60000020


def _asm(source: str, *, rva: int = 0x1000) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _image(
    raw: bytes,
    *,
    rva: int = 0x1000,
    virtual_size: int | None = None,
    characteristics: int = _EXEC,
) -> plan.SectionImage:
    return plan.SectionImage(
        [
            plan.SectionBytes(
                ".text",
                rva,
                len(raw) if virtual_size is None else virtual_size,
                raw,
                characteristics,
            )
        ]
    )


def _leaf(*, rva: int = 0x1000) -> bytes:
    return _asm("mov eax, 1; ret", rva=rva)


def _opcode_table(seed: bytes, identity: str) -> tuple[plan.OpcodeTable, str]:
    generated = shuffle_opcodes.generate_shuffle(seed)
    shuffled = generated["real_map"]
    mapping = {
        mnemonic: (
            wire,
            daedalus_asm.OPCODES[mnemonic][1],
            daedalus_asm.OPCODES[mnemonic][2],
        )
        for mnemonic, wire in shuffled.items()
    }
    return (
        plan.OpcodeTable.from_mapping(
            mapping, identity=identity,
            operand_masks=generated["operand_masks"]),
        generated["mapping_sha256"],
    )


def _compile(
    raw: bytes,
    *,
    name: str = "choose_value",
    rva: int = 0x1000,
    size: int | None = None,
    reader=None,
    rolling: bool = False,
    seed: bytes | None = None,
) -> plan.VirtualizationManifest:
    return plan.compile_virtualization_manifest(
        [plan.FunctionSpec(name, rva, len(raw) if size is None else size)],
        reader or _image(raw, rva=rva),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        rolling=rolling,
        rolling_seed=seed,
    )


def test_valid_local_branch_leaf_emits_complete_manifest() -> None:
    raw = _asm(
        "cmp rcx, rdx; je equal; mov rax, rcx; ret; "
        "equal: mov rax, rdx; ret"
    )
    manifest = _compile(raw)
    function = manifest.functions[0]

    assert manifest.version == 1
    assert function.target_rva == 0x1000
    assert function.target_size == len(raw)
    assert function.original_sha256 == hashlib.sha256(raw).hexdigest()
    assert function.target_entry_patch.patch[:5] == (
        b"\xE9" + struct.pack("<i", 0x5000 - 0x1005)
    )
    assert len(function.target_entry_patch.patch) == len(raw)
    assert function.target_entry_patch.patch[5:] == b"\xCC" * (len(raw) - 5)
    assert function.target_entry_patch.tombstone_policy == (
        plan.TARGET_TOMBSTONE_POLICY
    )
    assert function.target_entry_patch.destination_rva == 0x5000
    assert function.target_entry_patch.external_entry_assumption == (
        plan.EXTERNAL_ENTRY_ASSUMPTION
    )
    assert manifest.opcode_mapping_identity == "canonical"
    assert manifest.opcode_mapping_sha256 == plan.OpcodeTable.canonical().sha256
    assert function.program_format == "plain"
    assert function.program_sha256 == hashlib.sha256(function.program).hexdigest()
    assert struct.unpack("<IIQQ", function.descriptor_data) == (
        plan.DESCRIPTOR_VERSION_PLAIN,
        len(function.program),
        0,
        0,
    )
    assert function.thunk_symbol in function.thunk_asm
    assert function.descriptor_symbol in function.thunk_asm
    assert function.thunk_template == win64_thunk.THUNK_TEMPLATE
    assert len(function.thunk_template) == win64_thunk.THUNK_CODE_SIZE
    assert function.thunk_sha256 == hashlib.sha256(
        function.thunk_template
    ).hexdigest()
    assert function.thunk_template[
        win64_thunk.THUNK_COMMON_REL32_OFFSET :
        win64_thunk.THUNK_COMMON_REL32_OFFSET + 4
    ] == b"\0" * 4
    assert function.thunk_template[
        win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET :
        win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET + 8
    ] == b"\0" * 8

    generated = function.generated_executable_ranges[0]
    assert generated.rva == 0x5000
    assert generated.size == win64_thunk.THUNK_CODE_SIZE
    assert function.cfg_target_rvas == (generated.rva,)
    assert function.unwind.unwind_info == win64_thunk.THUNK_UNWIND_INFO
    # The record stops before the shim's final tail `jmp [rsp+8]`, which
    # unwinds as a leaf (the frame is gone there).
    assert struct.unpack("<III", function.unwind.runtime_function) == (
        generated.rva,
        generated.rva + win64_thunk.THUNK_UNWIND_END_OFFSET,
        function.unwind.unwind_info_rva,
    )
    assert win64_thunk.THUNK_UNWIND_END_OFFSET < generated.size
    assert function.unwind.runtime_function_rva == (
        manifest.exception_table.generated[0].record_rva
    )
    assert manifest.exception_table.table == function.unwind.runtime_function
    assert manifest.exception_table.output_table_rva >= manifest.generated_data_rva
    assert (
        manifest.exception_table.output_table_rva
        + manifest.exception_table.output_table_size
        <= manifest.generated_data_rva + manifest.generated_data_size
    )

    relocations = function.required_relocations
    assert [(entry.kind, entry.patch_rva) for entry in relocations] == [
        ("REL32", generated.rva + win64_thunk.THUNK_COMMON_REL32_OFFSET),
        ("DIR64", generated.rva + win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET),
        ("DIR64", function.descriptor_rva + 8),
        ("DIR64", function.descriptor_rva + 16),
    ]
    assert relocations[0].target_symbol == "daedalus_x64_enter_common"
    assert relocations[1].target_rva == function.descriptor_rva
    assert relocations[2].target_rva == function.program_rva
    assert relocations[3].target_rva == 0
    assert relocations[3].add_image_base is True
    assert function.capabilities == {
        "cet_shadow_stack_balanced": True,
        "cfg_target_declared": True,
        "exception_handlers_supported": False,
        "external_calls_supported": False,
        "external_interior_entries_supported": False,
        "direct_internal_calls_supported": True,
        "leaf_only": True,
        "nonvolatile_registers_preserved": True,
        "stack_arguments_supported": True,
        "target_entry_rel32_patch_emitted": True,
        "unwind_info_emitted": True,
        "unwind_materialized_and_registered": False,
        "whole_function_only": True,
        "xfg_function_hash_emitted": False,
        "xmm_state_supported": True,
        "return_address_shadow_validated": False,
    }
    assert function.internal_call_rvas == ()
    assert function.max_internal_call_depth == 0
    assert manifest.to_json() == manifest.to_json()


def test_direct_internal_calls_are_reported_with_proven_depth() -> None:
    raw = _asm(
        "jmp entry; inner: add rax, rdx; ret; "
        "outer: call inner; xor rax, r8; ret; "
        "entry: call outer; add rax, r9; ret"
    )
    manifest = _compile(raw)
    function = manifest.functions[0]

    assert len(function.internal_call_rvas) == 2
    assert function.max_internal_call_depth == 2
    assert function.capabilities["direct_internal_calls_supported"] is True
    assert function.capabilities["return_address_shadow_validated"] is True
    assert function.capabilities["leaf_only"] is False
    serialized = manifest.to_dict()["functions"][0]
    assert serialized["internal_call_rvas"] == list(function.internal_call_rvas)
    assert serialized["max_internal_call_depth"] == 2


def test_manifest_is_input_order_independent_and_rolling_deterministic() -> None:
    first = _asm("mov rax, rcx; nop; ret", rva=0x1000)
    second_rva = 0x1100
    second = _asm("add rcx, rdx; mov rax, rcx; ret", rva=second_rva)
    raw = first + b"\x90" * (second_rva - 0x1000 - len(first)) + second
    reader = _image(raw, virtual_size=len(raw))
    specs = [
        plan.FunctionSpec("first", 0x1000, len(first)),
        plan.FunctionSpec("second", second_rva, len(second)),
    ]
    kwargs = dict(
        reader=reader,
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        rolling=True,
        rolling_seed=bytes.fromhex("00112233445566778899aabbccddeeff"),
    )
    forward = plan.compile_virtualization_manifest(specs, **kwargs)
    reverse = plan.compile_virtualization_manifest(list(reversed(specs)), **kwargs)

    assert forward.to_json() == reverse.to_json()
    assert [entry.target_rva for entry in forward.functions] == [0x1000, 0x1100]
    assert all(entry.program_format == "rolling" for entry in forward.functions)
    assert forward.functions[0].program != forward.functions[1].program
    assert forward.functions[1].generated_executable_ranges[0].rva % 16 == 0
    assert forward.functions[1].program_rva % 16 == 0


def test_parsed_section_adapter_reads_only_explicit_records() -> None:
    raw = _leaf()
    parsed = SimpleNamespace(
        name=".text",
        rva=0x1000,
        virtual_size=len(raw),
        raw=raw,
        characteristics=_EXEC,
    )
    reader = plan.SectionImage.from_parsed_sections([parsed])
    assert _compile(raw, reader=reader).functions[0].target_size == len(raw)


@pytest.mark.parametrize(
    ("specs", "message"),
    [
        ([], "at least one explicit function"),
        ([plan.FunctionSpec("", 0x1000, 1)], "function name"),
        ([plan.FunctionSpec("bad", 0, 1)], "invalid RVA range"),
        ([plan.FunctionSpec("bad", 0x1000, 0)], "invalid RVA range"),
        ([plan.FunctionSpec("bad", 0xFFFFFFF0, 0x20)], "invalid RVA range"),
        ([plan.FunctionSpec("tiny", 0x1000, 4)], "too small for a five-byte"),
        (
            [
                plan.FunctionSpec("one", 0x1000, 8),
                plan.FunctionSpec("two", 0x1004, 8),
            ],
            "overlap",
        ),
        (
            [
                plan.FunctionSpec(
                    "chain", 0x1000, 8,
                    ranges=((0x1000, 8), (0x1004, 8)),
                ),
            ],
            "selected ranges overlap",
        ),
        (
            [plan.FunctionSpec("chain", 0x1000, 8, ranges=((0x2000, 8),))],
            "primary RVA/size is not one of its ranges",
        ),
        (
            [
                plan.FunctionSpec(
                    "one", 0x1000, 8,
                    ranges=((0x1000, 8), (0x2000, 8)),
                ),
                plan.FunctionSpec(
                    "two", 0x3000, 8,
                    ranges=((0x2004, 8), (0x3000, 8)),
                ),
            ],
            "overlap",
        ),
    ],
)
def test_spec_boundaries_reject(specs, message: str) -> None:
    with pytest.raises(plan.VirtualizationPlanError, match=message):
        plan.compile_virtualization_manifest(
            specs,
            _image(b"\xC3" * 32),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
        )


def test_function_spec_normalizes_single_and_multi_range_plumbing() -> None:
    single = plan.FunctionSpec("leaf", 0x1000, 0x20)
    assert single.ranges == ((0x1000, 0x20),)
    assert single.range_bounds == ((0x1000, 0x1020),)
    assert single.code_size == 0x20
    assert single.owns_rva(0x101F) and not single.owns_rva(0x1020)

    multi = plan.FunctionSpec(
        "chain", 0x1200, 0x30,
        ranges=((0x2000, 0x18), (0x1200, 0x30)),
    )
    assert multi.ranges == ((0x1200, 0x30), (0x2000, 0x18))
    assert multi.range_bounds == ((0x1200, 0x1230), (0x2000, 0x2018))
    assert multi.code_size == 0x48
    assert multi.owns_rva(0x2008) and not multi.owns_rva(0x1230)
    assert plan._validate_specs([multi]) == (multi,)


def test_multi_range_chain_compiles_with_gap_preserving_fragment_tombstone() -> None:
    primary = _asm("mov eax, 1; jmp 0x2000", rva=0x1000)
    cold = _asm("add eax, 2; ret", rva=0x2000)
    raw = bytearray(b"\xCC" * 0x2000)
    raw[:len(primary)] = primary
    raw[0x1000:0x1000 + len(cold)] = cold
    reader = plan.SectionImage([
        plan.SectionBytes(".text", 0x1000, len(raw), bytes(raw), _EXEC)
    ])
    parent = (0x1000, 0x1000 + len(primary), 0x6000)
    child = (0x2000, 0x2000 + len(cold), 0x6010)
    metadata = plan.SourceExceptionMetadata(
        0x4000,
        (
            plan.SourceRuntimeFunction(*parent, 0),
            plan.SourceRuntimeFunction(*child, 4, chain_parent=parent),
        ),
    )
    spec = plan.FunctionSpec(
        "chain", 0x1000, len(primary),
        ranges=((0x1000, len(primary)), (0x2000, len(cold))),
    )

    manifest = plan.compile_virtualization_manifest(
        [spec], reader,
        generated_text_rva=0x8000, generated_data_rva=0x10000,
        source_exception_metadata=metadata,
        require_source_exception_metadata=True,
        source_policy=lambda *args: None,
    )

    function = manifest.functions[0]
    assert function.target_ranges == spec.ranges
    assert len(function.target_entry_patch.patch) == len(primary)
    assert function.target_entry_patch.fragment_patches == (
        plan.TargetFragmentPatch(0x2000, b"\xCC" * len(cold), len(cold)),
    )
    assert len(manifest.exception_table.retained) == 0
    assert len(manifest.exception_table.removed) == 2


def test_section_reader_rejects_nonexec_virtual_tail_crossing_and_overlap() -> None:
    raw = _leaf()
    with pytest.raises(plan.FunctionRejected, match="not executable"):
        _compile(raw, reader=_image(raw, characteristics=0x40000040))
    with pytest.raises(plan.FunctionRejected, match="non-file-backed"):
        _compile(
            raw + b"\x90",
            size=len(raw) + 1,
            reader=_image(raw, virtual_size=len(raw) + 0x100),
        )
    with pytest.raises(plan.FunctionRejected, match="not wholly in one section"):
        _compile(raw, rva=0x0FFF, reader=_image(raw, rva=0x1000))
    with pytest.raises(plan.VirtualizationPlanError, match="sections .* overlap"):
        plan.SectionImage(
            [
                plan.SectionBytes("a", 0x1000, 0x20, b"\x90" * 0x20, _EXEC),
                plan.SectionBytes("b", 0x1010, 0x20, b"\x90" * 0x20, _EXEC),
            ]
        )


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"\x48\xB8\x01\x02\x03", "invalid instruction"),
        (b"\x90" * 5, "must end in a plain RET"),
        (b"\x90\x90\xC2\x08\x00", "must end in a plain RET"),
        (b"\xEB\x01\x48\x89\xC8\xC3", "not an instruction boundary"),
        (_asm("jne 0x2000; ret"), "not an instruction boundary"),
        (_asm("nop; nop; call rax; ret"), "whole-function lift rejected"),
    ],
)
def test_decode_and_whole_function_boundaries_reject(raw: bytes, message: str) -> None:
    with pytest.raises(plan.FunctionRejected, match=message):
        _compile(raw)


def test_strict_reader_cannot_return_partial_or_extra_bytes() -> None:
    raw = _leaf()

    class Truncated:
        def read_file_backed_executable(self, rva: int, size: int) -> bytes:
            return raw[:-1]

    class Extra:
        def read_file_backed_executable(self, rva: int, size: int) -> bytes:
            return raw + b"\x90"

    for reader in (Truncated(), Extra()):
        with pytest.raises(plan.FunctionRejected, match="strict reader returned"):
            _compile(raw, reader=reader)


def test_any_rejected_function_aborts_the_entire_plan() -> None:
    valid = _asm("mov rax, rcx; nop; ret", rva=0x1000)
    bad_rva = 0x1100
    bad = _asm("nop; nop; call rax; ret", rva=bad_rva)
    raw = valid + b"\x90" * (bad_rva - 0x1000 - len(valid)) + bad
    specs = [
        plan.FunctionSpec("valid", 0x1000, len(valid)),
        plan.FunctionSpec("unsupported", bad_rva, len(bad)),
    ]
    with pytest.raises(plan.FunctionRejected, match="unsupported"):
        plan.compile_virtualization_manifest(
            specs,
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
        )


@pytest.mark.parametrize(
    ("rolling", "seed", "message"),
    [
        (True, None, "requires a deterministic 16-byte seed"),
        (True, b"short", "requires a deterministic 16-byte seed"),
        (False, b"0" * 16, "only valid when rolling=True"),
    ],
)
def test_rolling_configuration_is_never_random(
    rolling: bool, seed: bytes | None, message: str
) -> None:
    raw = _leaf()
    with pytest.raises(plan.VirtualizationPlanError, match=message):
        _compile(raw, rolling=rolling, seed=seed)


def test_generated_layout_rejects_misalignment_overlap_and_rva_overflow() -> None:
    raw = _leaf()
    spec = [plan.FunctionSpec("leaf", 0x1000, len(raw))]
    reader = _image(raw)
    for text_rva, data_rva, message in [
        (0x5001, 0x7000, "16-byte aligned"),
        (0x5000, 0x5000, "reservations overlap"),
    ]:
        with pytest.raises(plan.VirtualizationPlanError, match=message):
            plan.compile_virtualization_manifest(
                spec,
                reader,
                generated_text_rva=text_rva,
                generated_data_rva=data_rva,
            )
    high_rva = 0xFFFFF000
    with pytest.raises(plan.VirtualizationPlanError, match="generated text output"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("high_leaf", high_rva, len(raw))],
            _image(raw, rva=high_rva),
            generated_text_rva=0xFFFFFFF0,
            generated_data_rva=0x7000,
        )


def test_generated_layout_cannot_overwrite_selected_source_range() -> None:
    raw = _leaf()
    with pytest.raises(plan.VirtualizationPlanError, match="overlaps generated text"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x1000,
            generated_data_rva=0x7000,
        )


def test_entry_patch_rejects_target_outside_signed_rel32_reach() -> None:
    raw = _leaf()
    with pytest.raises(plan.VirtualizationPlanError, match="signed rel32 range"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x90000000,
            generated_data_rva=0x7000,
        )


def test_source_dir64_relocations_are_explicit_recorded_and_rejected_in_body() -> None:
    raw = _leaf()
    checked = (
        plan.SourceDir64Relocation(0x3000),
        plan.SourceDir64Relocation(0x2000),
    )
    manifest = plan.compile_virtualization_manifest(
        [plan.FunctionSpec("leaf", 0x1000, len(raw))],
        _image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        source_dir64_relocations=checked,
        require_source_relocation_metadata=True,
    )
    assert manifest.source_relocation_metadata_complete
    assert [
        relocation.target_rva
        for relocation in manifest.checked_source_dir64_relocations
    ] == [0x2000, 0x3000]

    with pytest.raises(plan.FunctionRejected, match="DIR64.*overlaps"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_dir64_relocations=(plan.SourceDir64Relocation(0x0FFC),),
            require_source_relocation_metadata=True,
        )

    with pytest.raises(plan.VirtualizationPlanError, match="requires explicit source DIR64"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            require_source_relocation_metadata=True,
        )


def test_exception_table_plan_removes_selected_and_merges_retained_generated() -> None:
    raw = _asm(
        "cmp rcx, rdx; je equal; mov rax, rcx; ret; "
        "equal: mov rax, rdx; ret"
    )
    source = plan.SourceExceptionMetadata(
        0xA000,
        (
            plan.SourceRuntimeFunction(0x0800, 0x0900, 0x6000),
            plan.SourceRuntimeFunction(0x1000, 0x1000 + len(raw), 0x6010),
            plan.SourceRuntimeFunction(
                0x2000,
                0x2010,
                0x6020,
                plan.UNW_FLAG_EHANDLER,
            ),
        ),
    )
    manifest = plan.compile_virtualization_manifest(
        [plan.FunctionSpec("selected", 0x1000, len(raw))],
        _image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        source_exception_metadata=source,
        require_source_exception_metadata=True,
    )
    exception = manifest.exception_table

    assert manifest.source_exception_metadata_complete
    assert exception.source_table_rva == 0xA000
    assert exception.source_table_size == 3 * 12
    assert [record.begin_rva for record in exception.retained] == [0x0800, 0x2000]
    assert len(exception.removed) == 1
    assert exception.removed[0].begin_rva == 0x1000
    assert exception.removed[0].source_record_rva == 0xA000 + 12
    assert exception.removed[0].record_rva is None
    assert len(exception.generated) == 1
    assert exception.generated[0].begin_rva == 0x5000
    assert [record.begin_rva for record in exception.merged] == [
        0x0800,
        0x2000,
        0x5000,
    ]
    assert [record.record_rva for record in exception.merged] == [
        exception.output_table_rva + index * 12 for index in range(3)
    ]
    assert exception.table == b"".join(
        record.packed for record in exception.merged
    )
    assert manifest.functions[0].unwind.runtime_function_rva == (
        exception.generated[0].record_rva
    )


@pytest.mark.parametrize(
    "flags",
    [
        plan.UNW_FLAG_EHANDLER,
        plan.UNW_FLAG_UHANDLER,
        plan.UNW_FLAG_CHAININFO,
        plan.UNW_FLAG_EHANDLER | plan.UNW_FLAG_UHANDLER,
    ],
)
def test_selected_function_rejects_unsupported_source_unwind_flags(
    flags: int,
) -> None:
    raw = _leaf()
    source = plan.SourceExceptionMetadata(
        0xA000,
        (
            plan.SourceRuntimeFunction(
                0x1000, 0x1000 + len(raw), 0x6000, flags
            ),
        ),
    )
    with pytest.raises(plan.FunctionRejected, match="unsupported unwind flags"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_exception_metadata=source,
        )


def _handler_source(raw: bytes, flags: int) -> plan.SourceExceptionMetadata:
    return plan.SourceExceptionMetadata(
        0xA000,
        (plan.SourceRuntimeFunction(0x1000, 0x1000 + len(raw), 0x6000, flags),),
    )


@pytest.mark.parametrize(
    "flags",
    [plan.UNW_FLAG_UHANDLER, plan.UNW_FLAG_EHANDLER | plan.UNW_FLAG_UHANDLER],
)
def test_source_policy_admits_handlers_and_retains_the_source_record(flags) -> None:
    raw = _leaf()
    seen = []

    def accept(spec, unwind_info_rva, unwind_flags, analysis, instructions):
        seen.append((spec.name, unwind_info_rva, unwind_flags, len(instructions)))
        return None

    manifest = plan.compile_virtualization_manifest(
        [plan.FunctionSpec("leaf", 0x1000, len(raw))],
        _image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        source_exception_metadata=_handler_source(raw, flags),
        source_policy=accept,
    )
    assert seen == [("leaf", 0x6000, flags, 2)]
    exception = manifest.exception_table
    # The handler stays reachable: the original record (unwind info and
    # language handler) is kept for the tombstoned range.
    assert [record.begin_rva for record in exception.retained] == [0x1000]
    assert exception.retained[0].unwind_info_rva == 0x6000
    assert exception.removed == ()
    assert manifest.functions[0].capabilities["exception_handlers_supported"] is True


def test_source_policy_rejection_rejects_the_whole_function() -> None:
    raw = _leaf()
    with pytest.raises(plan.FunctionRejected, match="handler is not proven"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_exception_metadata=_handler_source(raw, plan.UNW_FLAG_UHANDLER),
            source_policy=lambda *args: "handler is not proven resume-free",
        )


def test_chained_records_require_their_parent_inventory() -> None:
    raw = _leaf()
    with pytest.raises(plan.VirtualizationPlanError, match="CHAININFO parent"):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_exception_metadata=_handler_source(raw, plan.UNW_FLAG_CHAININFO),
            source_policy=lambda *args: None,
        )


def test_faultable_function_keeps_its_record_for_fault_presentation() -> None:
    # A memory access through a pointer argument can fault inside the VM; the
    # bridge then presents this frame at that instruction, which needs the
    # function's own unwind data.
    raw = _asm("sub rsp, 0x28; mov eax, dword ptr [rcx]; add rsp, 0x28; ret")
    source = plan.SourceExceptionMetadata(
        0xA000, (plan.SourceRuntimeFunction(0x1000, 0x1000 + len(raw), 0x6000),),
    )
    manifest = plan.compile_virtualization_manifest(
        [plan.FunctionSpec("load", 0x1000, len(raw))],
        _image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        source_exception_metadata=source,
        require_source_exception_metadata=True,
    )
    assert [record.begin_rva for record in manifest.exception_table.retained] == [0x1000]
    assert manifest.exception_table.removed == ()
    assert manifest.functions[0].capabilities["exception_handlers_supported"] is False


def _compile_at(raw: bytes, text_rva: int, *, record: bool = True, policy=None):
    """One function at 0x1000 with its thunk at `text_rva`, so the entry
    jump's rel32 is `text_rva - 0x1005`."""
    source = plan.SourceExceptionMetadata(
        0xA000, (plan.SourceRuntimeFunction(0x1000, 0x1000 + len(raw), 0x6000),)
    ) if record else plan.SourceExceptionMetadata(0, ())
    return plan.compile_virtualization_manifest(
        [plan.FunctionSpec("load", 0x1000, len(raw))],
        _image(raw),
        generated_text_rva=text_rva,
        generated_data_rva=text_rva + 0x100000,
        source_exception_metadata=source,
        require_source_exception_metadata=True,
        source_policy=policy,
    )


_IN_JUMP = "inside the entry jump, whose displacement bytes for this thunk placement read as an epilogue"


@pytest.mark.parametrize(
    ("source", "fault_offset", "text_rva", "displacement_bytes", "refused"),
    [
        # A fault at entry+2 is presented where the tombstone holds the second
        # displacement byte.
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0x5000, "FB3F0000", False),
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0xD400, "FBC30000", True),   # ret
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0xD300, "FBC20000", True),   # ret imm16
        # jmp rel8: out of the range, to the first byte, to another byte.
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0x10FC00, "FBEB1000", True),
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0xFCFC00, "FBEBFC00", True),
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0xFDFC00, "FBEBFD00", False),
        # Pops up to the end of the range: the unwinder would read on.
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0x58586900, "FB585858", True),
        # lea rsp, [rbp+disp8] counts only with rbp as the frame register,
        # which the planner does not know.
        ("xor eax, eax; mov eax, [rcx]; ret", 2, 0x658D5900, "FB488D65", True),
        # Each byte of the jump after the first.
        ("nop; mov eax, [rcx]; nop; ret", 1, 0x50D0, "CB400000", False),
        ("nop; mov eax, [rcx]; nop; ret", 1, 0xD360, "5BC30000", True),
        ("mov rax, rcx; mov eax, [rax]; ret", 3, 0xC31000, "FBFFC200", True),
        ("mov rax, rcx; mov eax, [rax]; ret", 3, 0xC41000, "FBFFC300", True),
        ("mov rax, rcx; mov eax, [rax]; ret", 3, 0xC51000, "FBFFC400", False),
        ("sub rsp, 0x28; mov eax, [rcx]; add rsp, 0x28; ret", 4, 0x5000,
         "FB3F0000", False),
        # Scalar-double arithmetic publishes too: it raises #XM when the guest
        # has that exception unmasked.
        ("xor eax, eax; addsd xmm0, xmm1; ret", 2, 0x5000, "FB3F0000", False),
        ("xor eax, eax; addsd xmm0, xmm1; ret", 2, 0xD400, "FBC30000", True),
        ("xor eax, eax; cvtsi2sd xmm0, rcx; ret", 2, 0xD300, "FBC20000", True),
        # The first byte is the policy's (the jump itself always reads as a
        # tail call); the byte after the jump is INT3.
        ("mov eax, [rcx]; nop; nop; ret", 0, 0xD400, "FBC30000", False),
        ("nop; nop; nop; nop; nop; mov eax, [rcx]; ret", 5, 0xD400, "FBC30000", False),
    ],
)
def test_a_fault_inside_the_entry_jump_is_judged_on_the_placed_bytes(
        source, fault_offset, text_rva, displacement_bytes, refused) -> None:
    raw = _asm(source)
    analysis = x64_lifter.analyze_internal_calls(raw, base=0x1000)
    assert analysis.published_fault_rvas == (0x1000 + fault_offset,)
    assert struct.pack("<i", text_rva - 0x1005) == bytes.fromhex(displacement_bytes)
    if refused:
        with pytest.raises(plan.FunctionRejected) as rejected:
            _compile_at(raw, text_rva)
        assert rejected.value.reason == (
            f"RVA 0x{0x1000 + fault_offset:X} can be presented to the unwinder "
            + _IN_JUMP)
        # Without a RUNTIME_FUNCTION the unwinder treats the PC as a leaf's
        # and reads no code at all.
        _compile_at(raw, text_rva, record=False)
    else:
        patch = _compile_at(raw, text_rva).functions[0].target_entry_patch
        assert patch.patch == (
            b"\xE9" + bytes.fromhex(displacement_bytes) + b"\xCC" * (len(raw) - 5))


def test_the_entry_jump_audit_covers_native_return_addresses_and_stops_after_the_jump() -> None:
    # No lifted call is short enough to return inside the jump; the audit
    # does not rely on that.
    def audit(patch: bytes, offset: int) -> None:
        plan._audit_entry_patch(
            plan.FunctionSpec("f", 0x1000, len(patch)), patch, SimpleNamespace(
                external_calls=(SimpleNamespace(return_rva=0x1000 + offset),),
                published_fault_rvas=()))

    patch = bytes.fromhex("E9 FB C3 00 00 CC CC CC")
    with pytest.raises(plan.FunctionRejected, match="RVA 0x1002 can be presented"):
        audit(patch, 2)
    for offset in (0, 1, 3, 4, 5, 6):
        audit(patch, offset)
    # The last displacement byte (C3 there is a thunk about 1 GiB below).
    patch = bytes.fromhex("E9 FB 00 00 C3 CC CC CC")
    with pytest.raises(plan.FunctionRejected, match="RVA 0x1004 can be presented"):
        audit(patch, 4)
    for offset in (0, 1, 2, 3, 5):
        audit(patch, offset)

    # A kept epilogue may start right after the jump: that PC is not audited.
    patch = bytes.fromhex("E9 FB 3F 00 00 48 83 C4 28 C3")
    assert unwind_epilogue.scan(patch, 5).in_epilogue
    audit(patch, 5)


_KEPT_SOURCE = (
    "push rbx; sub rsp, 0x20; mov ebx, ecx; call 0x3000; nop; mov ecx, ebx; "
    "call 0x3000; add rsp, 0x20; pop rbx; ret"
)


def _kept_function():
    """Bytes whose last native call returns straight into `add rsp; pop; ret`,
    with (call RVA, return RVA) of both calls."""
    raw = _asm(_KEPT_SOURCE)
    calls = [index for index in range(len(raw)) if raw[index] == 0xE8]
    assert len(calls) == 2
    return raw, [(0x1000 + index, 0x1000 + index + 5) for index in calls]


def _keep(*ranges):
    """A source policy proposing `(rva, size, call_rva)` kept ranges."""
    proposed = tuple(
        SimpleNamespace(rva=rva, size=size, call_rva=call_rva)
        for rva, size, call_rva in ranges)
    return lambda *args: SimpleNamespace(reason=None, preserved=proposed)


def _compile_kept(raw: bytes, policy, *, spec=None, reader=None, metadata=None):
    return plan.compile_virtualization_manifest(
        [spec or plan.FunctionSpec("kept", 0x1000, len(raw))],
        reader or _image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        source_exception_metadata=metadata or _handler_source(
            raw, plan.UNW_FLAG_UHANDLER),
        require_source_exception_metadata=True,
        source_policy=policy,
    )


def test_preserved_return_site_epilogue_stays_native_in_the_tombstone() -> None:
    raw, calls = _kept_function()
    call_rva, return_rva = calls[1]
    kept = raw[return_rva - 0x1000:]
    assert kept == bytes.fromhex("4883C420 5B C3")
    manifest = _compile_kept(raw, _keep((return_rva, len(kept), call_rva)))
    patch = manifest.functions[0].target_entry_patch

    assert patch.patch == (
        b"\xE9" + struct.pack("<i", 0x5000 - 0x1005)
        + b"\xCC" * (len(raw) - 5 - len(kept)) + kept
    )
    assert patch.preserved_native_ranges == (plan.PreservedNativeRange(
        return_rva, len(kept), hashlib.sha256(kept).hexdigest(), call_rva),)
    assert patch.tombstone_policy == plan.TARGET_TOMBSTONE_POLICY_PRESERVED
    encoded = patch.to_dict()
    assert encoded["preserved_native_ranges"] == [{
        "rva": return_rva, "size": len(kept),
        "sha256": hashlib.sha256(kept).hexdigest(), "call_rva": call_rva,
    }]
    assert encoded["preserved_native_policy"] == plan.TARGET_PRESERVED_EPILOGUE_POLICY
    plan.verify_target_patch(manifest.functions[0], raw)


def test_manifests_without_preserved_ranges_are_unchanged() -> None:
    raw, _calls = _kept_function()
    for policy in (lambda *args: None, _keep()):
        patch = _compile_kept(raw, policy).functions[0].target_entry_patch
        assert patch.patch[5:] == b"\xCC" * (len(raw) - 5)
        assert patch.tombstone_policy == plan.TARGET_TOMBSTONE_POLICY
        assert "preserved_native_ranges" not in patch.to_dict()
        assert "preserved_native_policy" not in patch.to_dict()


def _kept_chain():
    primary = _asm("sub rsp, 0x28; test ecx, ecx; jne 0x2000; add rsp, 0x28; ret")
    cold = _asm("call 0x3000; add rsp, 0x28; ret", rva=0x2000)
    raw = bytearray(b"\xCC" * 0x2000)
    raw[:len(primary)] = primary
    raw[0x1000:0x1000 + len(cold)] = cold
    reader = plan.SectionImage([
        plan.SectionBytes(".text", 0x1000, len(raw), bytes(raw), _EXEC)
    ])
    parent = (0x1000, 0x1000 + len(primary), 0x6000)
    child = (0x2000, 0x2000 + len(cold), 0x6010)
    metadata = plan.SourceExceptionMetadata(0x4000, (
        plan.SourceRuntimeFunction(*parent, plan.UNW_FLAG_UHANDLER),
        plan.SourceRuntimeFunction(*child, 4, chain_parent=parent),
    ))
    spec = plan.FunctionSpec(
        "chain", 0x1000, len(primary),
        ranges=((0x1000, len(primary)), (0x2000, len(cold))),
    )
    return primary, cold, reader, metadata, spec


def test_preserved_epilogue_in_a_chained_fragment() -> None:
    primary, cold, reader, metadata, spec = _kept_chain()
    manifest = _compile_kept(
        primary + cold, _keep((0x2005, 5, 0x2000)),
        spec=spec, reader=reader, metadata=metadata)
    patch = manifest.functions[0].target_entry_patch
    assert patch.patch[5:] == b"\xCC" * (len(primary) - 5)
    assert patch.fragment_patches == (plan.TargetFragmentPatch(
        0x2000, b"\xCC" * 5 + cold[5:], len(cold)),)
    plan.verify_target_patch(manifest.functions[0], primary + cold)
    # A range may not straddle the gap between two ranges of the function.
    with pytest.raises(plan.FunctionRejected, match="not inside one range"):
        _compile_kept(
            primary + cold, _keep((0x1000 + len(primary) - 2, 5, 0x2000)),
            spec=spec, reader=reader, metadata=metadata)


@pytest.mark.parametrize(
    ("forge", "message"),
    [
        # `nop; mov ecx, ebx; ...` after the first call: not an epilogue.
        (lambda calls, size: ((calls[0][1], 5, calls[0][0]),),
         "not exactly an add rsp / pop / ret epilogue"),
        # The right place but one byte short / one byte long.
        (lambda calls, size: ((calls[1][1], 5, calls[1][0]),),
         "not exactly an add rsp / pop / ret epilogue"),
        (lambda calls, size: ((calls[1][1], 7, calls[1][0]),),
         "not inside one range"),
        (lambda calls, size: ((0x1002, 5, calls[1][0]),),
         "overlaps the five-byte entry patch"),
        (lambda calls, size: ((calls[1][1], 6, calls[1][0]),) * 2,
         "out of order or overlaps"),
        (lambda calls, size: ((calls[1][1], 41, calls[1][0]),),
         "invalid size"),
        (lambda calls, size: ((calls[1][1], 0, calls[1][0]),),
         "invalid size"),
        (lambda calls, size: ((calls[1][1], 6, calls[0][0]),),
         "does not start at the return address of the native call"),
        (lambda calls, size: ((calls[1][1], 6, "call"),),
         "invalid shape"),
    ],
)
def test_forged_preserved_ranges_are_rejected(forge, message) -> None:
    raw, calls = _kept_function()
    with pytest.raises(plan.FunctionRejected, match=message):
        _compile_kept(raw, _keep(*forge(calls, len(raw))))


def test_an_epilogue_that_no_native_call_returns_to_cannot_be_kept() -> None:
    # Two epilogues; only the second follows a native call directly.
    raw = _asm(
        "sub rsp, 0x28; test ecx, ecx; jne second; add rsp, 0x28; ret; "
        "second: call 0x3000; add rsp, 0x28; ret")
    first = raw.index(bytes.fromhex("4883C428C3"))
    second = raw.index(bytes.fromhex("4883C428C3"), first + 1)
    call_rva = 0x1000 + second - 5
    _compile_kept(raw, _keep((0x1000 + second, 5, call_rva)))
    with pytest.raises(plan.FunctionRejected, match="does not start at the return"):
        _compile_kept(raw, _keep((0x1000 + first, 5, call_rva)))


def test_a_kept_epilogue_must_end_in_a_top_level_return() -> None:
    # The native call is inside an internal subroutine: its epilogue's RET
    # returns into the function, where the unwinder would go on to decode a
    # tombstone. Whatever the policy proposes, the planner does not keep it.
    raw = _asm(
        "sub rsp, 0x28; call inner; nop; call 0x3000; add rsp, 0x28; ret; "
        "inner: sub rsp, 0x28; call 0x3000; add rsp, 0x28; ret")
    epilogue = bytes.fromhex("4883C428C3")
    top = raw.index(epilogue)
    inner = raw.index(epilogue, top + 1)
    analysis = x64_lifter.analyze_internal_calls(raw, base=0x1000)
    assert analysis.top_level_return_rvas == (0x1000 + top + 4,)
    assert analysis.internal_return_rvas == (0x1000 + inner + 4,)
    top_range = (0x1000 + top, 5, 0x1000 + top - 5)
    inner_range = (0x1000 + inner, 5, 0x1000 + inner - 5)

    function = _compile_kept(raw, _keep(top_range)).functions[0]
    plan.verify_target_patch(function, raw)
    for proposed in ((inner_range,), (top_range, inner_range)):
        with pytest.raises(plan.FunctionRejected,
                           match="does not end in a top-level return"):
            _compile_kept(raw, _keep(*proposed))
    # A manifest that declares it anyway fails against the source bytes.
    patch = function.target_entry_patch
    kept = patch.preserved_native_ranges + (plan.PreservedNativeRange(
        inner_range[0], 5, hashlib.sha256(epilogue).hexdigest(), inner_range[2]),)
    forged = plan.replace(function, target_entry_patch=plan.replace(
        patch, preserved_native_ranges=kept,
        patch=patch.patch[:inner] + epilogue + patch.patch[inner + 5:]))
    with pytest.raises(plan.FunctionRejected,
                       match="does not end in a top-level return"):
        plan.verify_target_patch(forged, raw)


def test_source_policy_must_return_a_reason_or_a_decision() -> None:
    raw, _calls = _kept_function()
    with pytest.raises(plan.VirtualizationPlanError, match="reason or a decision"):
        _compile_kept(raw, lambda *args: 0)


def test_verify_target_patch_recomputes_the_tombstone_from_the_source() -> None:
    raw, calls = _kept_function()
    call_rva, return_rva = calls[1]
    function = _compile_kept(
        raw, _keep((return_rva, 6, call_rva))).functions[0]
    patch = function.target_entry_patch
    plan.verify_target_patch(function, raw)

    def forged(**changes):
        return plan.replace(
            function, target_entry_patch=plan.replace(patch, **changes))

    # Kept bytes that are not the bytes being replaced (still epilogue-shaped).
    other = bytearray(raw)
    assert raw[1:5] == bytes.fromhex("4883EC20")
    other[4] = other[return_rva - 0x1000 + 3] = 0x30
    with pytest.raises(plan.FunctionRejected, match="differ from the source"):
        plan.verify_target_patch(function, bytes(other))
    # A native byte outside every declared range.
    leaked = bytearray(patch.patch)
    leaked[6] = raw[6]
    with pytest.raises(plan.FunctionRejected, match="not the tombstone"):
        plan.verify_target_patch(forged(patch=bytes(leaked)), raw)
    # Kept bytes dropped although declared, and declared although dropped.
    with pytest.raises(plan.FunctionRejected, match="not the tombstone"):
        plan.verify_target_patch(
            forged(patch=patch.patch[:5] + b"\xCC" * (len(raw) - 5)), raw)
    with pytest.raises(plan.FunctionRejected, match="not the tombstone"):
        plan.verify_target_patch(forged(preserved_native_ranges=()), raw)
    # A declared range over arbitrary code, with a matching hash.
    middle = raw[7:12]
    arbitrary = plan.PreservedNativeRange(
        0x1007, 5, hashlib.sha256(middle).hexdigest(), call_rva)
    with pytest.raises(plan.FunctionRejected, match="add rsp / pop / ret"):
        plan.verify_target_patch(forged(
            preserved_native_ranges=(arbitrary,),
            patch=patch.patch[:7] + middle + patch.patch[12:]), raw)
    # The policy text must say when bytes are kept.
    with pytest.raises(plan.FunctionRejected, match="not the tombstone"):
        plan.verify_target_patch(
            forged(tombstone_policy=plan.TARGET_TOMBSTONE_POLICY), raw)


def test_source_exception_ranges_reject_partial_unsorted_and_overlap() -> None:
    raw = _leaf()
    spec = [plan.FunctionSpec("leaf", 0x1000, len(raw))]
    kwargs = dict(
        specs=spec,
        reader=_image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
    )
    with pytest.raises(plan.FunctionRejected, match="partially matches"):
        plan.compile_virtualization_manifest(
            **kwargs,
            source_exception_metadata=plan.SourceExceptionMetadata(
                0xA000,
                (
                    plan.SourceRuntimeFunction(
                        0x1000, 0x1000 + len(raw) + 1, 0x6000
                    ),
                ),
            ),
        )
    with pytest.raises(plan.VirtualizationPlanError, match="not sorted"):
        plan.compile_virtualization_manifest(
            **kwargs,
            source_exception_metadata=plan.SourceExceptionMetadata(
                0xA000,
                (
                    plan.SourceRuntimeFunction(0x2000, 0x2010, 0x6000),
                    plan.SourceRuntimeFunction(0x0800, 0x0900, 0x6010),
                ),
            ),
        )
    with pytest.raises(plan.VirtualizationPlanError, match="ranges overlap"):
        plan.compile_virtualization_manifest(
            **kwargs,
            source_exception_metadata=plan.SourceExceptionMetadata(
                0xA000,
                (
                    plan.SourceRuntimeFunction(0x0800, 0x0900, 0x6000),
                    plan.SourceRuntimeFunction(0x0880, 0x0980, 0x6010),
                ),
            ),
        )
    with pytest.raises(plan.VirtualizationPlanError, match="immutable tuple"):
        plan.SourceExceptionMetadata(0xA000, [])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("metadata", "message"),
    [
        (
            plan.SourceExceptionMetadata(
                0xA002,
                (plan.SourceRuntimeFunction(0x2000, 0x2010, 0x6000),),
            ),
            "table RVA must be four-byte aligned",
        ),
        (
            plan.SourceExceptionMetadata(
                0xA000,
                (plan.SourceRuntimeFunction(0x2000, 0x2010, 0x6001),),
            ),
            "unwind-info RVA must be four-byte aligned",
        ),
        (
            plan.SourceExceptionMetadata(
                0xA000,
                (plan.SourceRuntimeFunction(0x2000, 0x2010, 0x6000, 8),),
            ),
            "invalid unwind flags",
        ),
        (
            plan.SourceExceptionMetadata(0xA000, ()),
            "empty source exception table must use RVA zero",
        ),
    ],
)
def test_source_exception_metadata_rejects_malformed_amd64_records(
    metadata: plan.SourceExceptionMetadata, message: str
) -> None:
    raw = _leaf()
    with pytest.raises(plan.VirtualizationPlanError, match=message):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_exception_metadata=metadata,
        )


def test_generated_runtime_function_cannot_overlap_retained_source_range() -> None:
    raw = _leaf()
    with pytest.raises(
        plan.VirtualizationPlanError,
        match="retained and generated runtime-function ranges overlap",
    ):
        plan.compile_virtualization_manifest(
            [plan.FunctionSpec("leaf", 0x1000, len(raw))],
            _image(raw),
            generated_text_rva=0x5000,
            generated_data_rva=0x7000,
            source_exception_metadata=plan.SourceExceptionMetadata(
                0xA000,
                (plan.SourceRuntimeFunction(0x4FF0, 0x5100, 0x6000),),
            ),
        )


def test_per_build_opcode_maps_change_wire_bytes_but_execute_equivalently() -> None:
    raw = _asm("mov eax, 42; ret")
    builds = (
        _opcode_table(b"A" * 32, "build-a"),
        _opcode_table(b"B" * 32, "build-b"),
    )
    before = dict(daedalus_asm.OPCODES)
    manifests = []
    for table, stub_hash in builds:
        manifests.append(
            plan.compile_virtualization_manifest(
                [plan.FunctionSpec("answer", 0x1000, len(raw))],
                _image(raw),
                generated_text_rva=0x5000,
                generated_data_rva=0x7000,
                rolling=True,
                rolling_seed=bytes.fromhex(
                    "00112233445566778899aabbccddeeff"
                ),
                opcode_table=table,
                require_shuffled_opcodes=True,
                expected_opcode_mapping_sha256=stub_hash,
                source_dir64_relocations=(),
                runtime_common_rva=0x9000,
                source_exception_metadata=plan.SourceExceptionMetadata(0, ()),
            )
        )

    assert daedalus_asm.OPCODES == before
    assert manifests[0].functions[0].program != manifests[1].functions[0].program
    assert [manifest.opcode_mapping_identity for manifest in manifests] == [
        "build-a",
        "build-b",
    ]
    assert all(
        manifest.functions[0].required_relocations[0].target_rva == 0x9000
        for manifest in manifests
    )

    results = []
    for manifest, (table, _stub_hash) in zip(manifests, builds):
        seed, data, code, leaders = daedalus_rolling.unpack_rolling_blob(
            manifest.functions[0].program
        )
        decoder = daedalus_rolling.RollingDecoder(
            code, seed, leaders, optable=table.decoder_mapping()
        )
        vm = daedalus_ref.RefVM(code, data, decoder=decoder,
                                masks=table.operand_masks_dict())
        halt_status = vm.run()
        results.append(
            (halt_status, int.from_bytes(vm.locals[0:8], "little"))
        )
    assert results == [(0, 42), (0, 42)]


def test_shuffled_production_mapping_is_mandatory_and_hash_checked() -> None:
    raw = _leaf()
    table, stub_hash = _opcode_table(b"C" * 32, "build-c")
    common = dict(
        specs=[plan.FunctionSpec("leaf", 0x1000, len(raw))],
        reader=_image(raw),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        require_shuffled_opcodes=True,
        source_dir64_relocations=(),
        runtime_common_rva=0x9000,
        source_exception_metadata=plan.SourceExceptionMetadata(0, ()),
    )
    with pytest.raises(plan.VirtualizationPlanError, match="explicit non-canonical"):
        plan.compile_virtualization_manifest(**common)
    with pytest.raises(plan.VirtualizationPlanError, match="explicit non-canonical"):
        plan.compile_virtualization_manifest(
            **common, opcode_table=plan.OpcodeTable.canonical()
        )
    with pytest.raises(plan.VirtualizationPlanError, match="does not match"):
        plan.compile_virtualization_manifest(
            **common,
            opcode_table=table,
            expected_opcode_mapping_sha256="00" * 32,
        )
    with pytest.raises(plan.VirtualizationPlanError, match="SHA-256 extracted"):
        plan.compile_virtualization_manifest(
            **common,
            opcode_table=table,
        )
    with pytest.raises(plan.VirtualizationPlanError, match="requires explicit source DIR64"):
        plan.compile_virtualization_manifest(
            **{key: value for key, value in common.items()
               if key != "source_dir64_relocations"},
            opcode_table=table,
            expected_opcode_mapping_sha256=stub_hash,
        )
    with pytest.raises(plan.VirtualizationPlanError, match="numeric runtime common RVA"):
        plan.compile_virtualization_manifest(
            **{key: value for key, value in common.items()
               if key != "runtime_common_rva"},
            opcode_table=table,
            expected_opcode_mapping_sha256=stub_hash,
        )
    with pytest.raises(plan.VirtualizationPlanError, match="source exception metadata"):
        plan.compile_virtualization_manifest(
            **{key: value for key, value in common.items()
               if key != "source_exception_metadata"},
            opcode_table=table,
            expected_opcode_mapping_sha256=stub_hash,
        )
