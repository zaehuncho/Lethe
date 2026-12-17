"""Opt-in native corpus for multi-function selected-code virtualization.

The fixture is assembled by the MSVC x64 toolchain so the instruction corpus is
stable across optimizer revisions.  Every selected routine has explicit x64
unwind metadata; its export RVA must exactly match a ``.pdata`` extent before it
is admitted to the pack.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import pytest

from daedalus import daedalus_fp, shuffle_opcodes
from iced_x86 import Decoder, Mnemonic
from lifter import direct_control_flow, virtualization_plan, x64_lifter
from packer import assemble, bytecode_pages, orchestrator, pe_analyze, virtualize


ROOT = Path(__file__).resolve().parents[1]
_RUN_GATE = "LETHE_RUN_NATIVE_VM_CORPUS"
_VIRTUALIZATION_GATE = "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"
_SHUFFLE_SEED = "5a" * 32
_FP_MXCSR = 0x5F80          # vm_fp runs under round-toward-plus-infinity
_FP_A, _FP_B = 0x3FF0000000000000, 0x4008000000000000        # 1.0, 3.0


def _vm_fp_expected() -> tuple[int, int]:
    """What vm_fp returns and the MXCSR it leaves, from the hardware-pinned
    model (daedalus_fp). The fixture checks the ORIGINAL binary against these
    constants on the real CPU before anything is packed."""
    mxcsr = _FP_MXCSR

    def run(op, a, b):
        nonlocal mxcsr
        value, flags = daedalus_fp.compute(op, a, b, mxcsr)
        mxcsr |= flags
        return value

    x0 = run("divsd", _FP_A, _FP_B)
    spill = x0
    x0 = run("mulsd", x0, _FP_B)
    x0 = run("subsd", x0, spill)
    x2 = run("sqrtsd", 0, _FP_B)
    x0 = run("addsd", x0, x2)
    x2 = run("maxsd", x2, _FP_B)
    x2 = run("minsd", x2, x0)
    above = int(run("comisd", x0, _FP_B) == daedalus_fp.COMI_GREATER)
    ordered = int(run("ucomisd", x2, x2) != daedalus_fp.COMI_UNORDERED)
    r8 = run("cvttsd2si64", 0, x0)
    x3 = run("cvtsi2sd64", 0, r8)
    x3 = run("addsd", x3, x2)
    return (((above | (ordered << 1)) << 60) ^ x3) & ((1 << 64) - 1), mxcsr


_FP_VALUE, _FP_FINAL_MXCSR = _vm_fp_expected()
_OK_LINE = (
    "narrow=1122334455666634 select=20/29 "
    "carry=0000000000000000 bswap=04030201 "
    "wide=ce8ece0ece8ecfad "
    f"fp={_FP_VALUE:016x}/{_FP_FINAL_MXCSR:04x}"
)
_EXPECTED_STDOUT = _OK_LINE.encode("ascii") + b"\r\n"


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe") and shutil.which("ml64.exe"):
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


def _run_checked(command: list[str], *, cwd: Path) -> None:
    completed = subprocess.run(
        command,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=240,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout


def _build_fixture(work: Path) -> Path:
    source = work / "corpus_source"
    build = work / "corpus_build"
    source.mkdir()
    (source / "fixture.c").write_text(
        r"""
#include <stdint.h>
#include <windows.h>
#include <xmmintrin.h>

uint64_t vm_narrow(uint64_t x, uint64_t y);
uint32_t vm_select(int32_t x, int32_t y);
uint64_t vm_carry(uint64_t x, uint64_t y, uint64_t carry, uint64_t sub);
uint32_t vm_bswap_mem(const uint32_t *value, uint32_t mix);
uint64_t vm_wide_mul(uint64_t x, uint64_t y);
uint64_t vm_fp(uint64_t a_bits, uint64_t b_bits);

__declspec(noreturn) void corpus_entry(void)
{
    static const char ok[] = "@OK_LINE@\r\n";
    static const char mismatch[] = "corpus-mismatch\r\n";
    const uint32_t memory_value = 0x01020304UL;
    const uint64_t narrow = vm_narrow(0x80ULL, 0x1234ULL);
    const uint32_t select_low = vm_select(7, 19);
    const uint32_t select_high = vm_select(29, 11);
    const uint64_t carry = vm_carry(
        0xfffffffffffffffdULL, 5ULL, 1ULL, 2ULL);
    const uint32_t swapped = vm_bswap_mem(&memory_value, 0x10UL);
    const uint64_t wide = vm_wide_mul(
        0xfffffffffffffff0ULL, 0x123456789abcdef0ULL);
    uint64_t fp;
    unsigned int fp_mxcsr;
    int valid;
    const char *message;
    DWORD size;
    DWORD written = 0;
    /* Scalar-double code under a non-default rounding mode: the value and the
     * status flags it leaves in MXCSR are both part of the result. */
    _mm_setcsr(@FP_MXCSR@u);
    fp = vm_fp(@FP_A@ULL, @FP_B@ULL);
    fp_mxcsr = _mm_getcsr();
    _mm_setcsr(0x1F80u);
    valid = narrow == 0x1122334455666634ULL
        && select_low == 20UL
        && select_high == 29UL
        && carry == 0ULL
        && swapped == 0x04030201UL
        && wide == 0xce8ece0ece8ecfadULL
        && fp == @FP_VALUE@ULL
        && fp_mxcsr == @FP_FINAL_MXCSR@u;
    message = valid ? ok : mismatch;
    size = valid ? (DWORD)(sizeof(ok) - 1) : (DWORD)(sizeof(mismatch) - 1);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), message, size, &written, NULL);
    ExitProcess(valid ? 0U : 19U);
}
""".lstrip()
        .replace("@OK_LINE@", _OK_LINE)
        .replace("@FP_MXCSR@", f"0x{_FP_MXCSR:04X}")
        .replace("@FP_A@", f"0x{_FP_A:016X}")
        .replace("@FP_B@", f"0x{_FP_B:016X}")
        .replace("@FP_VALUE@", f"0x{_FP_VALUE:016X}")
        .replace("@FP_FINAL_MXCSR@", f"0x{_FP_FINAL_MXCSR:04X}"),
        encoding="ascii",
    )
    (source / "fixture.asm").write_text(
        r"""
OPTION CASEMAP:NONE

.code

PUBLIC vm_narrow
vm_narrow PROC FRAME
    sub rsp, 40h
    .allocstack 40h
    .endprolog
    mov r10, 1122334455667700h
    mov r10b, cl
    mov word ptr [rsp+20h], dx
    mov byte ptr [rsp+22h], r10b
    movzx eax, word ptr [rsp+20h]
    movsx r9d, byte ptr [rsp+22h]
    movsxd r8, r9d
    add rax, r8
    xor rax, r10
    add rsp, 40h
    ret
vm_narrow ENDP

PUBLIC vm_select
vm_select PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    cmp ecx, edx
    setl al
    movzx eax, al
    mov r8d, edx
    cmovg r8d, ecx
    add eax, r8d
    add rsp, 28h
    ret
vm_select ENDP

PUBLIC vm_carry
vm_carry PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rax, rcx
    and r8d, 1
    neg r8
    adc rax, rdx
    sbb rax, r9
    add rsp, 28h
    ret
vm_carry ENDP

PUBLIC vm_bswap_mem
vm_bswap_mem PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov eax, dword ptr [rcx]
    bswap eax
    add eax, edx
    xchg eax, edx
    xor eax, edx
    add rsp, 28h
    ret
vm_bswap_mem ENDP

PUBLIC vm_wide_mul
vm_wide_mul PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r8, rdx
    xor r10d, r10d
    xor r11d, r11d
    mov rax, rcx
    mul r8
    setc r10b
    seto r11b
    shl r11, 8
    or r10, r11
    mov r9, rax
    xor r9, rdx
    xor r9, r10
    xor r10d, r10d
    xor r11d, r11d
    mov rax, -17
    mov r8, 19
    imul r8
    setc r10b
    seto r11b
    shl r11, 8
    or r10, r11
    xor rax, rdx
    xor rax, r9
    xor rax, r10
    add rsp, 28h
    ret
vm_wide_mul ENDP

; Every lifted SSE2 scalar-double instruction, register and memory forms.
; Mirrored step for step by _vm_fp_expected().
PUBLIC vm_fp
vm_fp PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    movq xmm0, rcx
    movq xmm1, rdx
    divsd xmm0, xmm1
    movsd qword ptr [rsp+20h], xmm0
    mulsd xmm0, xmm1
    subsd xmm0, qword ptr [rsp+20h]
    sqrtsd xmm2, xmm1
    addsd xmm0, xmm2
    maxsd xmm2, xmm1
    minsd xmm2, xmm0
    xor eax, eax
    comisd xmm0, xmm1
    seta al
    ucomisd xmm2, xmm2
    setnp cl
    movzx ecx, cl
    shl ecx, 1
    or eax, ecx
    cvttsd2si r8, xmm0
    cvtsi2sd xmm3, r8
    addsd xmm3, xmm2
    shl rax, 60
    movq r9, xmm3
    xor rax, r9
    add rsp, 28h
    ret
vm_fp ENDP

END
""".lstrip(),
        encoding="ascii",
    )
    (source / "CMakeLists.txt").write_text(
        r"""
cmake_minimum_required(VERSION 3.20)
project(lethe_native_vm_corpus LANGUAGES C ASM_MASM)
add_executable(vm_corpus fixture.c fixture.asm)
set_source_files_properties(fixture.c PROPERTIES
    COMPILE_OPTIONS "/W4;/WX;/O2;/GS-")
target_link_options(vm_corpus PRIVATE
    /INCREMENTAL:NO /OPT:NOICF /FIXED /DYNAMICBASE:NO /NXCOMPAT
    /CETCOMPAT:NO /NODEFAULTLIB /ENTRY:corpus_entry /SUBSYSTEM:CONSOLE
    /EXPORT:vm_narrow /EXPORT:vm_select /EXPORT:vm_carry
    /EXPORT:vm_bswap_mem /EXPORT:vm_wide_mul /EXPORT:vm_fp)
target_link_libraries(vm_corpus PRIVATE kernel32.lib)
""".lstrip(),
        encoding="ascii",
    )
    _run_checked(
        [
            "cmake",
            "-S",
            str(source),
            "-B",
            str(build),
            "-G",
            "Visual Studio 17 2022",
            "-A",
            "x64",
        ],
        cwd=work,
    )
    _run_checked(
        ["cmake", "--build", str(build), "--config", "Release"],
        cwd=work,
    )
    executable = build / "Release" / "vm_corpus.exe"
    assert executable.is_file()
    return executable


def _build_stub(work: Path) -> Path:
    build = work / "stub_build"
    _run_checked(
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
            f"-DDVM_SHUFFLE_SEED={_SHUFFLE_SEED}",
            "-DDVM_ROLLING=OFF",
            "-DDVM_ROLL_POISON=OFF",
            "-DBUILD_TESTING=OFF",
        ],
        cwd=work,
    )
    _run_checked(
        ["cmake", "--build", str(build), "--config", "Release"],
        cwd=work,
    )
    stub = build / "Release" / "lethe_stub_x64.dll"
    stub_bytes = stub.read_bytes()
    shuffled = shuffle_opcodes.generate_shuffle(bytes.fromhex(_SHUFFLE_SEED))
    manifest = {
        "schema": 1,
        "artifact": stub.name,
        "size_bytes": len(stub_bytes),
        "sha256": hashlib.sha256(stub_bytes).hexdigest(),
        "dvm_shuffle_seed": _SHUFFLE_SEED,
        "dvm_handler_variant_sha256": shuffled["handler_variant_sha256"],
        "dvm_operand_masks_sha256": shuffled["operand_masks_sha256"],
        "dvm_value_mask_sha256": shuffled["value_mask_sha256"],
        "dvm_rolling": False,
        "dvm_paged_runtime": True,
        "dvm_block_runtime": True,
    }
    Path(str(stub) + ".manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="ascii",
    )
    return stub


def _function_specs(
    executable: Path,
) -> tuple[pe_analyze.ParsedPE, tuple[virtualization_plan.FunctionSpec, ...]]:
    parsed = pe_analyze.analyze_pe(str(executable))
    image = assemble._StubImage(executable.read_bytes())
    specs = []
    for name in (
        "vm_narrow", "vm_select", "vm_carry", "vm_bswap_mem", "vm_wide_mul",
        "vm_fp",
    ):
        export_rva = image.find_export_rva(name)
        assert export_rva is not None, f"missing fixture export {name}"
        records = tuple(
            item for item in parsed.runtime_functions
            if item.begin_rva == export_rva
        )
        assert len(records) == 1, (
            f"{name} export RVA 0x{export_rva:X} did not name one exact .pdata extent"
        )
        record = records[0]
        assert record.end_rva > record.begin_rva
        specs.append(
            virtualization_plan.FunctionSpec(
                name, record.begin_rva, record.end_rva - record.begin_rva
            )
        )
    return parsed, tuple(specs)


def _mnemonics(
    parsed: pe_analyze.ParsedPE,
    spec: virtualization_plan.FunctionSpec,
) -> frozenset[Mnemonic]:
    raw = pe_analyze._slice_at_rva(
        parsed.sections, spec.rva, spec.size, what=f"native corpus {spec.name}"
    )
    instructions = tuple(Decoder(64, raw, ip=spec.rva))
    assert instructions
    assert sum(instruction.len for instruction in instructions) == spec.size
    x64_lifter.lift_function(raw, spec.rva)
    return frozenset(instruction.mnemonic for instruction in instructions)


def _run(executable: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(executable)],
        cwd=str(executable.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_selected_function_corpus_matches_original(monkeypatch) -> None:
    if os.environ.get(_RUN_GATE) != "1":
        pytest.skip(f"set {_RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/ML64 x64 toolchain are required")

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_corpus_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_corpus_"):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        parsed, specs = _function_specs(source)
        by_name = {spec.name: _mnemonics(parsed, spec) for spec in specs}
        assert {Mnemonic.MOVZX, Mnemonic.MOVSX, Mnemonic.MOVSXD} <= by_name[
            "vm_narrow"
        ]
        assert {Mnemonic.SETL, Mnemonic.CMOVG} <= by_name["vm_select"]
        assert {Mnemonic.ADC, Mnemonic.SBB} <= by_name["vm_carry"]
        assert {Mnemonic.BSWAP, Mnemonic.XCHG} <= by_name["vm_bswap_mem"]
        assert {Mnemonic.MUL, Mnemonic.IMUL} <= by_name["vm_wide_mul"]
        assert {
            Mnemonic.ADDSD, Mnemonic.SUBSD, Mnemonic.MULSD, Mnemonic.DIVSD,
            Mnemonic.MAXSD, Mnemonic.MINSD, Mnemonic.SQRTSD, Mnemonic.COMISD,
            Mnemonic.UCOMISD, Mnemonic.CVTSI2SD, Mnemonic.CVTTSD2SI,
        } <= by_name["vm_fp"]
        assert _FP_FINAL_MXCSR & 0xFFC0 == _FP_MXCSR and _FP_FINAL_MXCSR & 0x20

        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, specs, production=False
        )
        for spec in specs:
            assert any(
                transfer.target_rva == spec.rva
                and transfer.target_is_selected_entry
                for transfer in proof.direct_transfers
            ), f"no decoded direct call targets {spec.name}"
        gap_acknowledgements = tuple(
            orchestrator.VirtualizationGapAcknowledgement(
                gap.rva,
                gap.size,
                "exact first-party native corpus linker/compiler executable gap",
            )
            for gap in proof.coverage_gaps
        )

        original_run = _run(source)
        assert original_run.returncode == 0
        assert original_run.stdout == _EXPECTED_STDOUT
        assert original_run.stderr == b""

        stub = _build_stub(work)
        (_stub_bytes, _stub_sha256, opcode_table,
         handler_variant_sha256, rolling) = (
            orchestrator._load_virtualization_build(
                str(stub), require_block_runtime=True
            )
        )
        shuffled = shuffle_opcodes.generate_shuffle(bytes.fromhex(_SHUFFLE_SEED))
        assert not opcode_table.is_canonical
        assert handler_variant_sha256 == shuffled["handler_variant_sha256"]
        assert rolling is False
        captured = []
        materialize = virtualize.materialize_selected_functions

        def capture_materialization(*args, **kwargs):
            result = materialize(*args, **kwargs)
            captured.append((result, dict(kwargs)))
            return result

        monkeypatch.setattr(
            virtualize, "materialize_selected_functions", capture_materialization
        )
        monkeypatch.setenv(_VIRTUALIZATION_GATE, "1")
        cases = (
            (
                "paged",
                False,
                "paged-v1",
                virtualization_plan.DESCRIPTOR_VERSION_PAGED,
            ),
            (
                "block",
                True,
                "blocks-v1",
                virtualization_plan.DESCRIPTOR_VERSION_BLOCK,
            ),
            (
                "default",
                None,
                "blocks-v1",
                virtualization_plan.DESCRIPTOR_VERSION_BLOCK,
            ),
        )
        for label, use_block, expected_format, expected_version in cases:
            packed = work / f"vm_corpus.{label}.packed.exe"
            progress: list[str] = []
            capture_count = len(captured)
            format_options = (
                {} if use_block is None else {"use_block_vm": use_block}
            )
            result = orchestrator.pack_file(
                str(source),
                orchestrator.PackOptions(
                    output_path=str(packed),
                    is_dll=False,
                    stub_path=str(stub),
                    virtualization_specs=tuple(
                        orchestrator.VirtualizationSpec(
                            spec.name, spec.rva, spec.size
                        )
                        for spec in specs
                    ),
                    virtualization_gap_acknowledgements=gap_acknowledgements,
                    acknowledge_unproven_indirect_targets=True,
                    **format_options,
                ),
                progress.append,
            )
            assert result.ok, result.error
            assert packed.is_file()
            assert len(captured) == capture_count + 1
            materialized, materialize_kwargs = captured[-1]
            functions = materialized.manifest.functions
            expected_block = use_block is not False
            assert materialize_kwargs["block_format"] is expected_block
            assert len(functions) == len(specs)
            assert all(
                function.program_format == expected_format
                for function in functions
            )
            assert all(
                struct.unpack_from("<I", function.descriptor_data)[0]
                == expected_version
                for function in functions
            )
            markers = materialize_kwargs["markers"]
            master_key = materialize_kwargs["page_master_key"]
            if expected_block:
                envelopes = tuple(
                    bytecode_pages.parse_block_envelope(function.program)
                    for function in functions
                )
                assert all(envelope.block_count > 1 for envelope in envelopes)
                for function, envelope in zip(functions, envelopes):
                    opened = bytecode_pages.open_program_blocks(
                        function.program,
                        master_key,
                        expected_program_id=function.program_id,
                        markers=markers,
                    )
                    assert len(opened) == envelope.block_count
            else:
                for function in functions:
                    envelope = bytecode_pages.parse_envelope(
                        function.program,
                        expected_magic=markers.dvpg_magic,
                    )
                    plaintext = bytecode_pages.open_program(
                        function.program,
                        master_key,
                        markers=markers,
                    )
                    assert envelope.page_count >= 1
                    assert len(plaintext) == envelope.plaintext_size
            assert any(
                "virtualized 6 selected function" in line for line in progress
            )

            packed_run = _run(packed)
            assert packed_run.returncode == original_run.returncode
            assert packed_run.stdout == original_run.stdout
            assert packed_run.stderr == original_run.stderr
    finally:
        if (
            work.parent == root
            and work.name.startswith(".native_vm_corpus_")
            and work.exists()
        ):
            shutil.rmtree(work)
