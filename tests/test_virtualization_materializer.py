"""Transactional selected-function virtualization materializer tests."""
from __future__ import annotations

import copy
import dataclasses
import os
import runpy
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("lief")

from daedalus import daedalus_ref, daedalus_rolling, shuffle_opcodes  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402
from lifter import virtualization_plan as plan  # noqa: E402
from lifter import win64_thunk  # noqa: E402
from packer import (  # noqa: E402
    assemble,
    bytecode_pages,
    container,
    keyed_validation,
    payload,
    pe_analyze,
    report,
)
from packer import virtualize  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_IMAGE_BASE = 0x140000000
_ROLLING_SEED = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
_PAGE_MASTER_KEY = bytes(range(32))


def _asm(source: str, *, rva: int = 0x1000) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _reloc_blob(*targets: int) -> bytes:
    by_page: dict[int, list[int]] = {}
    for target in sorted(targets):
        by_page.setdefault(target & ~0xFFF, []).append(target & 0xFFF)
    result = bytearray()
    for page, offsets in sorted(by_page.items()):
        entries = [(10 << 12) | offset for offset in offsets]
        if len(entries) & 1:
            entries.append(0)
        result += struct.pack("<II", page, 8 + len(entries) * 2)
        result += struct.pack(f"<{len(entries)}H", *entries)
    return bytes(result)


def _parsed(*, selected_unwind_flags: int = 0) -> tuple[pe_analyze.ParsedPE, bytes]:
    selected = _asm("mov eax, 42; ret")
    retained_rva = 0x1020
    text = bytearray(b"\xCC" * (retained_rva - 0x1000 + 1))
    text[: len(selected)] = selected
    text[-1] = 0xC3
    pdata = b"".join(
        (
            struct.pack("<III", 0x1000, 0x1000 + len(selected), 0x3000),
            struct.pack("<III", retained_rva, retained_rva + 1, 0x3010),
        )
    )
    if selected_unwind_flags:
        selected_unwind = bytes(((selected_unwind_flags << 3) | 1, 0, 0, 0))
        selected_unwind += struct.pack("<I", retained_rva)
    else:
        selected_unwind = b"\x01\x00\x00\x00"
    xdata = selected_unwind.ljust(0x10, b"\x00") + b"\x01\x00\x00\x00"
    reloc = _reloc_blob(0x4000)
    sections = [
        pe_analyze.ParsedSection(
            ".text", 0x1000, len(text), bytes(text), 0x60000020
        ),
        pe_analyze.ParsedSection(
            ".pdata", 0x2000, len(pdata), pdata, 0x40000040
        ),
        pe_analyze.ParsedSection(
            ".xdata", 0x3000, len(xdata), xdata, 0x40000040
        ),
        pe_analyze.ParsedSection(
            ".rdata", 0x4000, 8, struct.pack("<Q", _IMAGE_BASE + 0x1020), 0x40000040
        ),
    ]
    runtime = (
        pe_analyze.ParsedRuntimeFunction(
            0x1000, 0x1000 + len(selected), 0x3000, selected_unwind_flags
        ),
        pe_analyze.ParsedRuntimeFunction(retained_rva, retained_rva + 1, 0x3010, 0),
    )
    return (
        pe_analyze.ParsedPE(
            path="synthetic-no-file.exe",
            is_dll=False,
            image_base=_IMAGE_BASE,
            size_of_image=0x5000,
            oep_rva=0x1000,
            sections=sections,
            imports=[],
            reloc_blob=reloc,
            tls=None,
            pdata_rva=0x2000,
            pdata_count=2,
            rsrc_rva=0,
            file_characteristics=0x22,
            dll_characteristics=0x140,
            dir64_relocations=(pe_analyze.ParsedDir64Relocation(0x4000),),
            runtime_functions=runtime,
        ),
        selected,
    )


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        return False
    probe = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0 and bool(probe.stdout.strip())


@pytest.fixture(scope="module", params=[False, True], ids=["plain-stub", "rolling-stub"])
def fresh_stub(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory):
    if os.name != "nt" or not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    rolling = bool(request.param)
    build = tmp_path_factory.mktemp(f"virtualize-stub-{'rolling' if rolling else 'plain'}")
    configured = subprocess.run(
        [
            "cmake",
            "-S",
            str(ROOT / "stub"),
            "-B",
            str(build),
            "-G",
            "Visual Studio 17 2022",
            "-A",
            "x64",
            f"-DDVM_ROLLING={'ON' if rolling else 'OFF'}",
            "-DDVM_ROLL_POISON=OFF",
            f"-DDVM_SHUFFLE_SEED={'11' * 32}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    generated = runpy.run_path(str(build / "daedalus_opcodes_shuffled.py"))
    table = plan.OpcodeTable.from_mapping(
        generated["SHUFFLED_OPCODES"], identity=f"fresh-{'rolling' if rolling else 'plain'}",
        operand_masks=generated["OPERAND_MASKS"],
    )
    stub_path = build / "Release/lethe_stub_x64.dll"
    return (
        rolling,
        stub_path,
        stub_path.read_bytes(),
        table,
        generated["HANDLER_VARIANT_SHA256"],
    )


def _slice(parsed: pe_analyze.ParsedPE, rva: int, size: int) -> bytes:
    return pe_analyze._slice_at_rva(parsed.sections, rva, size, what="test artifact")


class _PlainDecoder:
    def __init__(self, code: bytes, optable):
        self.code = code
        self.optable = optable

    def fetch(self, pc: int):
        for _offset, mnemonic, width, kind, operand in daedalus_ref.iter_instructions(
            self.code[pc:], self.optable
        ):
            plain = self.code[pc : pc + 1 + width]
            return mnemonic, width, kind, operand, plain
        raise AssertionError("plain shuffled decoder ran past code")


def _run_program(function: plan.VirtualizedFunction, table: plan.OpcodeTable) -> tuple[int, int]:
    if function.program_format == "paged-v1":
        program = bytecode_pages.open_program(function.program, _PAGE_MASTER_KEY)
        data_size, = struct.unpack_from("<H", program)
        data = program[2 : 2 + data_size]
        code = program[2 + data_size :]
        decoder = _PlainDecoder(code, table.decoder_mapping())
    elif function.program_format == "rolling":
        seed, data, code, leaders = daedalus_rolling.unpack_rolling_blob(function.program)
        decoder = daedalus_rolling.RollingDecoder(
            code, seed, leaders, optable=table.decoder_mapping()
        )
    else:
        data_size, = struct.unpack_from("<H", function.program)
        data = function.program[2 : 2 + data_size]
        code = function.program[2 + data_size :]
        decoder = _PlainDecoder(code, table.decoder_mapping())
    vm = daedalus_ref.RefVM(code, data, decoder=decoder,
                            masks=table.operand_masks_dict())
    halt = vm.run()
    return halt, int.from_bytes(vm.locals[:8], "little")


def test_fresh_stub_materialization_round_trips_through_keyed_output(
    fresh_stub, tmp_path: Path
) -> None:
    rolling, stub_path, stub_bytes, table, handler_hash = fresh_stub
    parsed, selected = _parsed()
    before = copy.deepcopy(parsed)
    specs = (plan.FunctionSpec("answer", 0x1000, len(selected)),)
    result = virtualize.materialize_selected_functions(
        parsed,
        specs,
        stub_bytes=stub_bytes,
        opcode_table=table,
        expected_handler_variant_sha256=handler_hash,
        page_master_key=_PAGE_MASTER_KEY,
        acknowledge_no_interior_entries=True,
        rolling=False,
        rolling_seed=None,
    )

    assert parsed == before
    assert result.stub.stub_sha256 == __import__("hashlib").sha256(stub_bytes).hexdigest()
    assert result.stub.opcode_mapping_sha256 == table.sha256
    assert result.stub.handler_variant_sha256 == handler_hash
    assert result.manifest.opcode_mapping_sha256 == table.sha256
    assert result.manifest.runtime_common_rva == result.stub.runtime_common_rva
    assert [section.name for section in result.parsed.sections[-2:]] == [".lvtx", ".lvtd"]
    assert result.parsed.size_of_image == 0x7000

    function = result.manifest.functions[0]
    thunk_rva = function.generated_executable_ranges[0].rva
    assert _slice(result.parsed, 0x1000, len(selected)) == function.target_entry_patch.patch
    assert function.target_entry_patch.patch[5:] == b"\xCC" * (len(selected) - 5)
    call_displacement, = struct.unpack(
        "<i",
        _slice(
            result.parsed,
            thunk_rva + win64_thunk.THUNK_COMMON_REL32_OFFSET,
            4,
        ),
    )
    assert thunk_rva + win64_thunk.THUNK_COMMON_REL32_OFFSET + 4 + call_displacement == result.stub.runtime_common_rva
    descriptor_va, = struct.unpack(
        "<Q",
        _slice(
            result.parsed,
            thunk_rva + win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET,
            8,
        ),
    )
    assert descriptor_va == _IMAGE_BASE + function.descriptor_rva
    descriptor = _slice(result.parsed, function.descriptor_rva, 40)
    version, envelope_size, program_va, program_id, image_base = struct.unpack(
        "<IIQ16sQ", descriptor
    )
    assert version == plan.DESCRIPTOR_VERSION_PAGED
    assert envelope_size == len(function.program)
    assert program_va == _IMAGE_BASE + function.program_rva
    assert program_id == function.program_id
    assert image_base == _IMAGE_BASE
    envelope = bytecode_pages.parse_envelope(function.program)
    assert envelope.program_id == program_id
    assert function.capabilities["authenticated_bytecode_paging"] is True
    assert _slice(
        result.parsed,
        result.parsed.pdata_rva,
        result.parsed.pdata_count * 12,
    ) == result.manifest.exception_table.table
    assert result.parsed.runtime_functions[0].begin_rva == 0x1020
    assert result.parsed.runtime_functions[1].begin_rva == thunk_rva
    assert [item.target_rva for item in result.parsed.dir64_relocations] == [
        0x4000,
        thunk_rva + win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET,
        function.descriptor_rva + 8,
        function.descriptor_rva + 32,
    ]
    assert _run_program(function, table) == (0, 42)

    replay = virtualize.materialize_selected_functions(
        before,
        specs,
        stub_bytes=stub_bytes,
        opcode_table=table,
        expected_handler_variant_sha256=handler_hash,
        page_master_key=_PAGE_MASTER_KEY,
        acknowledge_no_interior_entries=True,
    )
    assert replay.manifest.to_json() == result.manifest.to_json()

    options = SimpleNamespace(
        anti_debug=False,
        memory_guard=False,
        compression_level=1,
        server_shard=False,
    )
    artifacts = payload.build_payload(
        result.parsed,
        options,
        master_key=_PAGE_MASTER_KEY,
        paged_vm=True,
    )
    assert artifacts.aes_key == _PAGE_MASTER_KEY
    assert artifacts.flags & container.FLAG_PAGED_DVM
    with pytest.raises(ValueError, match="paged_vm must match"):
        payload.build_payload(result.parsed, options)
    with pytest.raises(ValueError, match="explicit master key"):
        payload.build_payload(result.parsed, options, paged_vm=True)
    assert artifacts.original_size_of_image == result.parsed.size_of_image
    assert (artifacts.pdata_rva, artifacts.pdata_count) == (
        result.parsed.pdata_rva,
        result.parsed.pdata_count,
    )
    output = tmp_path / f"materialized-{'rolling' if rolling else 'plain'}.exe"
    assembly = assemble.build_output_pe(
        result.parsed,
        artifacts,
        str(output),
        input_path=None,
        options=options,
        stub_path=str(stub_path),
    )
    assert assembly.graft_delta == result.stub.graft_delta
    structural = report.validate_packed(str(output))
    assert structural.ok, structural.summary()
    keyed = keyed_validation.validate_staged_output(
        str(output),
        artifacts,
        expected_stub_text_rva=assembly.stub_text_rva,
        expected_stub_text_size=assembly.stub_text_size,
        structural=structural,
    )
    assert keyed.ok, keyed.summary()


def test_materializer_rejects_missing_or_mismatched_provenance(fresh_stub) -> None:
    _rolling, _stub_path, stub_bytes, table, handler_hash = fresh_stub
    parsed, selected = _parsed()
    specs = (plan.FunctionSpec("answer", 0x1000, len(selected)),)
    common = dict(
        parsed=parsed,
        specs=specs,
        stub_bytes=stub_bytes,
        expected_handler_variant_sha256=handler_hash,
        page_master_key=_PAGE_MASTER_KEY,
        acknowledge_no_interior_entries=True,
    )
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="explicit immutable"):
        virtualize.materialize_selected_functions(**common, opcode_table=None)
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="shuffled"):
        virtualize.materialize_selected_functions(
            **common, opcode_table=plan.OpcodeTable.canonical()
        )
    different = shuffle_opcodes.generate_shuffle(b"different-stub-map".ljust(32, b"!"))
    wrong_mapping = {
        mnemonic: (
            wire,
            plan.daedalus_asm.OPCODES[mnemonic][1],
            plan.daedalus_asm.OPCODES[mnemonic][2],
        )
        for mnemonic, wire in different["real_map"].items()
    }
    wrong_table = plan.OpcodeTable.from_mapping(wrong_mapping, identity="wrong")
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="does not match"):
        virtualize.materialize_selected_functions(**common, opcode_table=wrong_table)
    with pytest.raises(
        virtualize.VirtualizationMaterializationError,
        match="handler variants do not match",
    ):
        virtualize.materialize_selected_functions(
            **{**common, "expected_handler_variant_sha256": "00" * 32},
            opcode_table=table,
        )
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="provenance"):
        virtualize.materialize_selected_functions(
            **{**common, "stub_bytes": b"MZ"}, opcode_table=table
        )


def test_apply_is_atomic_and_rejects_stale_source_or_missing_acknowledgement(
    fresh_stub,
) -> None:
    rolling, _stub_path, stub_bytes, table, handler_hash = fresh_stub
    parsed, selected = _parsed()
    result = virtualize.materialize_selected_functions(
        parsed,
        (plan.FunctionSpec("answer", 0x1000, len(selected)),),
        stub_bytes=stub_bytes,
        opcode_table=table,
        expected_handler_variant_sha256=handler_hash,
        page_master_key=_PAGE_MASTER_KEY,
        acknowledge_no_interior_entries=True,
    )
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="acknowledgement"):
        virtualize.apply_virtualization_manifest(parsed, result.manifest)

    stale = copy.deepcopy(parsed)
    changed = bytearray(stale.sections[0].raw)
    changed[0] ^= 1
    stale.sections[0].raw = bytes(changed)
    stale_before = copy.deepcopy(stale)
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="changed after"):
        virtualize.apply_virtualization_manifest(
            stale,
            result.manifest,
            acknowledge_no_interior_entries=True,
        )
    assert stale == stale_before

    bad_inventory = copy.deepcopy(parsed)
    bad_inventory.dir64_relocations = ()
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="inventory"):
        virtualize.apply_virtualization_manifest(
            bad_inventory,
            result.manifest,
            acknowledge_no_interior_entries=True,
        )


def test_materializer_rejects_unsupported_selected_exception_record(fresh_stub) -> None:
    _rolling, _stub_path, stub_bytes, table, handler_hash = fresh_stub
    parsed, selected = _parsed(selected_unwind_flags=plan.UNW_FLAG_EHANDLER)
    with pytest.raises(virtualize.VirtualizationMaterializationError, match="unsupported unwind flags"):
        virtualize.materialize_selected_functions(
            parsed,
            (plan.FunctionSpec("answer", 0x1000, len(selected)),),
            stub_bytes=stub_bytes,
            opcode_table=table,
            expected_handler_variant_sha256=handler_hash,
            page_master_key=_PAGE_MASTER_KEY,
            acknowledge_no_interior_entries=True,
        )


def test_descriptor_program_identity_mismatch_is_rejected(fresh_stub) -> None:
    _rolling, _stub_path, stub_bytes, table, handler_hash = fresh_stub
    parsed, selected = _parsed()
    result = virtualize.materialize_selected_functions(
        parsed,
        (plan.FunctionSpec("answer", 0x1000, len(selected)),),
        stub_bytes=stub_bytes,
        opcode_table=table,
        expected_handler_variant_sha256=handler_hash,
        page_master_key=_PAGE_MASTER_KEY,
        acknowledge_no_interior_entries=True,
    )
    function = result.manifest.functions[0]
    forged_id = bytes([function.program_id[0] ^ 1]) + function.program_id[1:]
    version, size, pointer, _program_id, image_base = struct.unpack(
        "<IIQ16sQ", function.descriptor_data
    )
    forged = dataclasses.replace(
        function,
        program_id=forged_id,
        descriptor_data=struct.pack(
            "<IIQ16sQ", version, size, pointer, forged_id, image_base
        ),
    )
    with pytest.raises(
        virtualize.VirtualizationMaterializationError,
        match="descriptor/envelope identity mismatch",
    ):
        virtualize._validate_function_artifacts(forged, result.manifest)

    for rejected_descriptor in (
        struct.pack("<IIQ16sQ", 2, size, pointer, _program_id, image_base),
        struct.pack("<IIQ16sQ", version, size + 1, pointer, _program_id, image_base),
        struct.pack("<IIQ16sQ", version, size, pointer, _program_id, 1),
    ):
        with pytest.raises(
            virtualize.VirtualizationMaterializationError,
            match="paged descriptor ABI is invalid",
        ):
            virtualize._validate_function_artifacts(
                dataclasses.replace(
                    function, descriptor_data=rejected_descriptor
                ),
                result.manifest,
            )


def test_plain_descriptor_legacy_size_and_image_base_fail_closed() -> None:
    selected = _asm("mov eax, 42; ret")
    manifest = plan.compile_virtualization_manifest(
        (plan.FunctionSpec("answer", 0x1000, len(selected)),),
        plan.SectionImage(
            (
                plan.SectionBytes(
                    ".text", 0x1000, len(selected), selected, 0x60000020
                ),
            )
        ),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
    )
    function = manifest.functions[0]
    version, size, pointer, image_base = struct.unpack(
        "<IIQQ", function.descriptor_data
    )
    assert (version, pointer, image_base) == (
        plan.DESCRIPTOR_VERSION_PLAIN,
        0,
        0,
    )

    for rejected_descriptor in (
        struct.pack("<IIQQ", 1, size, pointer, image_base),
        struct.pack("<IIQQ", version, size + 1, pointer, image_base),
        struct.pack("<IIQQ", version, size, pointer, 1),
    ):
        with pytest.raises(
            virtualize.VirtualizationMaterializationError,
            match="descriptor ABI is invalid",
        ):
            virtualize._validate_function_artifacts(
                dataclasses.replace(
                    function, descriptor_data=rejected_descriptor
                ),
                manifest,
            )


def _kept_manifest():
    """A handler-bearing function whose last native call returns straight into
    its epilogue, planned with that epilogue kept native."""
    raw = _asm(
        "push rbx; sub rsp, 0x20; mov ebx, ecx; call 0x3000; nop; mov ecx, ebx; "
        "call 0x3000; add rsp, 0x20; pop rbx; ret")
    return_offset = raw.index(bytes.fromhex("4883C4205BC3"))
    kept = SimpleNamespace(
        rva=0x1000 + return_offset, size=6, call_rva=0x1000 + return_offset - 5)
    manifest = plan.compile_virtualization_manifest(
        (plan.FunctionSpec("kept", 0x1000, len(raw)),),
        plan.SectionImage(
            (plan.SectionBytes(".text", 0x1000, len(raw), raw, 0x60000020),)),
        generated_text_rva=0x5000,
        generated_data_rva=0x7000,
        runtime_common_rva=0x9000,
        source_exception_metadata=plan.SourceExceptionMetadata(0xA000, (
            plan.SourceRuntimeFunction(
                0x1000, 0x1000 + len(raw), 0x6000, plan.UNW_FLAG_UHANDLER),)),
        require_source_exception_metadata=True,
        source_policy=lambda *args: SimpleNamespace(reason=None, preserved=(kept,)),
    )
    return raw, return_offset, manifest


def _text_image(raw: bytes) -> SimpleNamespace:
    return SimpleNamespace(sections=[pe_analyze.ParsedSection(
        name=".text", rva=0x1000, virtual_size=len(raw), raw=raw,
        characteristics=0x60000020)])


def test_preserved_epilogue_bytes_survive_patching_and_nothing_else_does() -> None:
    raw, return_offset, manifest = _kept_manifest()
    function = manifest.functions[0]
    virtualize._validate_function_artifacts(function, manifest)
    image = _text_image(raw)
    virtualize._patch_selected_functions(image, manifest)
    patched = image.sections[0].raw
    assert patched[:1] == b"\xE9"
    assert patched[5:return_offset] == b"\xCC" * (return_offset - 5)
    assert patched[return_offset:] == raw[return_offset:]


def test_forged_preserved_ranges_fail_the_manifest_contract() -> None:
    raw, return_offset, manifest = _kept_manifest()
    function = manifest.functions[0]
    patch = function.target_entry_patch
    kept = patch.preserved_native_ranges[0]

    def rejected(match: str, **changes) -> None:
        forged = dataclasses.replace(
            function, target_entry_patch=dataclasses.replace(patch, **changes))
        with pytest.raises(virtualize.VirtualizationMaterializationError, match=match):
            virtualize._validate_function_artifacts(forged, manifest)

    leaked = bytearray(patch.patch)
    leaked[7] = raw[7]
    # A native byte outside the declared ranges.
    rejected("target patch contract is invalid", patch=bytes(leaked))
    # The policy text must match what the patch does.
    rejected("target patch contract is invalid",
             tombstone_policy=plan.TARGET_TOMBSTONE_POLICY)
    rejected("target patch contract is invalid", preserved_native_ranges=())
    # A declared range that is not an epilogue of the patch bytes, is too
    # long, touches the entry patch, has a stale hash or is listed twice.
    middle = bytes(patch.patch[:8]) + raw[8:13] + bytes(patch.patch[13:])
    rejected("preserved native ranges are invalid", patch=middle,
             preserved_native_ranges=(dataclasses.replace(
                 kept, rva=0x1008, size=5,
                 sha256=__import__("hashlib").sha256(raw[8:13]).hexdigest()),))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(dataclasses.replace(kept, size=5),))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(dataclasses.replace(kept, size=41),))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(dataclasses.replace(kept, rva=0x1002),))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(dataclasses.replace(kept, sha256="0" * 64),))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(kept, kept))
    rejected("preserved native ranges are invalid",
             preserved_native_ranges=(SimpleNamespace(
                 rva=kept.rva, size=kept.size, sha256=kept.sha256,
                 call_rva=kept.call_rva),))


def test_a_preserved_range_cannot_be_spelled_by_the_entry_jump() -> None:
    # rel32 displacement bytes that read `add rsp, 28h`, a `ret` right after
    # the jump, and a declared range over them with the matching hash: an
    # epilogue of the patch bytes in every respect but its place.
    _raw, _return_offset, manifest = _kept_manifest()
    function = manifest.functions[0]
    patch = function.target_entry_patch
    kept = patch.preserved_native_ranges[0]
    displacement = 0x28C48348
    body = bytearray(b"\xCC" * len(patch.patch))
    body[:5] = b"\xE9" + struct.pack("<i", displacement)
    body[5] = 0xC3
    assert virtualize.unwind_epilogue.strict_ret_epilogue(bytes(body), 1) == 5

    def forged(rva: int, size: int):
        local = rva - function.target_rva
        return dataclasses.replace(function, target_entry_patch=dataclasses.replace(
            patch, patch=bytes(body), displacement=displacement,
            preserved_native_ranges=(dataclasses.replace(
                kept, rva=rva, size=size,
                sha256=__import__("hashlib").sha256(
                    bytes(body[local:local + size])).hexdigest()),)))

    with pytest.raises(virtualize.VirtualizationMaterializationError,
                       match="preserved native ranges are invalid"):
        virtualize._expected_tombstone(
            forged(function.target_rva + 1, 5), displacement)
    # The same bytes one function later are a well-placed range: only the
    # overlap with the jump refused them.
    body[5:11] = b"\xCC" + bytes(body[1:6])
    primary, fragments = virtualize._expected_tombstone(
        forged(function.target_rva + 6, 5), displacement)
    assert (primary, fragments) == (bytes(body), ())


def test_a_manifest_cannot_keep_bytes_the_source_image_does_not_justify() -> None:
    raw, return_offset, manifest = _kept_manifest()
    function = manifest.functions[0]
    patch = function.target_entry_patch
    kept = patch.preserved_native_ranges[0]

    # An epilogue-shaped range that is self-consistent in the manifest but is
    # not the epilogue a native call of the source function returns to.
    decoy = bytes.fromhex("4883C4205BC3")
    forged_patch = bytes(patch.patch[:6]) + decoy + bytes(patch.patch[12:])
    forged = dataclasses.replace(function, target_entry_patch=dataclasses.replace(
        patch, patch=forged_patch,
        preserved_native_ranges=(
            dataclasses.replace(kept, rva=0x1006, call_rva=0x1001), kept)))
    virtualize._validate_function_artifacts(forged, manifest)   # structure is fine
    image = _text_image(raw)
    with pytest.raises(virtualize.VirtualizationMaterializationError,
                       match="add rsp / pop / ret epilogue"):
        virtualize._patch_selected_functions(
            image, dataclasses.replace(manifest, functions=(forged,)))
    assert image.sections[0].raw == raw      # nothing was written

    # Skipping the image check would let that manifest through.
    stale = bytearray(raw)
    stale[4] = stale[return_offset + 3] = 0x30    # sub/add rsp, 30h
    stale_function = dataclasses.replace(
        function, original_sha256=__import__("hashlib").sha256(stale).hexdigest())
    image = _text_image(bytes(stale))
    with pytest.raises(virtualize.VirtualizationMaterializationError,
                       match="differ from the source image"):
        virtualize._patch_selected_functions(
            image, dataclasses.replace(manifest, functions=(stale_function,)))
    assert image.sections[0].raw == bytes(stale)


def test_retained_chained_unwind_records_survive_materialization() -> None:
    # Any CRT-linked image has CHAININFO records outside the selection. The
    # committed inventory must equal what parsing the materialized table
    # yields, chain linkage included.
    parsed, selected = _parsed()
    text = bytearray(parsed.sections[0].raw.ljust(0x31, b"\xCC"))
    text[0x30] = 0xC3
    primary = (0x1020, 0x1021, 0x3010)
    pdata = parsed.sections[1].raw + struct.pack("<III", 0x1030, 0x1031, 0x3020)
    xdata = parsed.sections[2].raw.ljust(0x20, b"\x00")
    xdata += bytes(((4 << 3) | 1, 0, 0, 0)) + struct.pack("<III", *primary)
    for section, raw in zip(parsed.sections, (bytes(text), pdata, xdata)):
        section.raw = raw
        section.virtual_size = len(raw)
    parsed.pdata_count = 3
    parsed.runtime_functions = pe_analyze._parse_pdata(
        pdata, parsed.pdata_rva, parsed.size_of_image, parsed.sections)
    chained = parsed.runtime_functions[2]
    assert chained.unwind_flags == 4 and chained.chain_parent is not None

    relocations, runtime_functions = virtualize._validate_source_image(parsed)
    text_rva, data_rva = virtualize._next_generated_rvas(parsed, 1)
    manifest = plan.compile_virtualization_manifest(
        (plan.FunctionSpec("answer", 0x1000, len(selected)),),
        plan.SectionImage.from_parsed_sections(parsed.sections),
        generated_text_rva=text_rva,
        generated_data_rva=data_rva,
        runtime_common_rva=text_rva,
        source_dir64_relocations=virtualize._planner_relocations(relocations),
        require_source_relocation_metadata=True,
        source_exception_metadata=virtualize._planner_exceptions(
            parsed, runtime_functions),
        require_source_exception_metadata=True,
    )
    result = virtualize.apply_virtualization_manifest(
        parsed, manifest, acknowledge_no_interior_entries=True)

    by_begin = {item.begin_rva: item for item in result.runtime_functions}
    assert by_begin[0x1030] == chained
    assert by_begin[0x1030].chain_parent == pe_analyze.ParsedRuntimeFunction(*primary, 0)
    assert result.pdata_count == len(result.runtime_functions) == 3
