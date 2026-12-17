"""The stub's own Daedalus programs are inside the code-hash key binding (RT-21).

The derive_key program used to live in .rdata, outside the hashed stub .text,
so a packed EXE whose program was rewritten still derived the right key and
ran (red-team RT-21 / VM-2). daedalus_programs.h now places every stub program in
.text, the packer applies the per-pack derive_key info before hashing, and it
refuses a stub whose program sits anywhere else.

The native checks need LETHE_NATIVE_STUB_PATH (and LETHE_NATIVE_SAMPLE_EXE for
the run).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from packer import assemble, payload, pe_analyze
from packer import variance as _variance
from packer.orchestrator import PackOptions

ROOT = Path(__file__).resolve().parents[1]
DAEDALUS = ROOT / "daedalus"
PLACEHOLDER = _variance._DERIVE_INFO_PLACEHOLDER


def _configured_fixture(name: str) -> Path:
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the native program-binding proof")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


def _derive_key_blob_size() -> int:
    """Size of the shipped derive_key container ([u16][data][code]). The
    opcode shuffle permutes opcode bytes only, so the canonical assembly (with
    the same MBA rewrite the stub build applies) has the shipped length."""
    if str(DAEDALUS) not in sys.path:
        sys.path.insert(0, str(DAEDALUS))
    import daedalus_asm  # noqa: PLC0415
    import generate_programs  # noqa: PLC0415
    return len(generate_programs._assemble(
        DAEDALUS / "programs" / "derive_key.vasm", None, daedalus_asm, mba=True))


def _build_imm8_mask(stub_path: Path) -> int:
    """The stub build's imm8 operand wire mask. Immediates are stored as
    ``value ^ mask`` with a per-build mask, recorded in the shuffled opcode map
    the build writes next to its output (stub/build/daedalus_opcodes_shuffled.py
    for stub/build/Release/lethe_stub_x64.dll)."""
    for parent in list(stub_path.resolve().parents)[:3]:
        map_path = parent / "daedalus_opcodes_shuffled.py"
        if map_path.is_file():
            if str(DAEDALUS) not in sys.path:
                sys.path.insert(0, str(DAEDALUS))
            import generate_programs  # noqa: PLC0415
            masks = generate_programs._load_operand_masks(
                generate_programs._load_shuffled_map(map_path))
            return 0 if masks is None else masks["imm8"]
    pytest.skip("the stub build's daedalus_opcodes_shuffled.py was not found "
                "near LETHE_NATIVE_STUB_PATH")


def _text_section(stub: assemble._StubImage) -> assemble._StubSection:
    return next(s for s in stub.sections if s.name == ".text")


def test_program_sources_request_text_placement() -> None:
    header = (ROOT / "stub" / "src" / "daedalus_programs.h").read_text(encoding="utf-8")
    assert '#  pragma section(".lvprog", read)' in header
    assert '#  pragma comment(linker, "/MERGE:.lvprog=.text")' in header
    assert '__declspec(allocate(".lvprog"))' in header
    assert "DVM_PROGRAM_PLACEMENT static const uint8_t DVM_PROG_DERIVE_KEY[]" in header
    if str(DAEDALUS) not in sys.path:
        sys.path.insert(0, str(DAEDALUS))
    import generate_programs  # noqa: PLC0415
    emitted = generate_programs._format_c_array("DVM_PROG_X", b"\x01\x02")
    assert emitted.startswith("DVM_PROGRAM_PLACEMENT static const uint8_t DVM_PROG_X[]")
    # pe_loader.c must not carry a second, unused copy of the program.
    loader = (ROOT / "stub" / "src" / "pe_loader.c").read_text(encoding="utf-8")
    assert '#include "daedalus_programs.h"' not in loader


def test_native_stub_program_lies_inside_hashed_text() -> None:
    stub_path = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    stub = assemble._StubImage(stub_path.read_bytes())
    text = _text_section(stub)
    hashed_size = text.vsize or text.raw_size
    hits = stub.find_bytes_rvas(PLACEHOLDER)
    assert len(hits) == 1, [hex(hit) for hit in hits]
    assert text.rva <= hits[0] - 2 and hits[0] - 2 + _derive_key_blob_size() \
        <= text.rva + hashed_size


def _plant_placeholder_outside_text(stub_bytes: bytes) -> bytes:
    """A stub whose (second) derive_key data sits in .rdata slack, as a stub
    built before the program moved to .text has it."""
    stub = assemble._StubImage(stub_bytes)
    rdata = next(s for s in stub.sections if s.name == ".rdata")
    assert rdata.raw_size - rdata.vsize >= len(PLACEHOLDER) + 2
    offset = rdata.raw_ptr + rdata.vsize
    patched = bytearray(stub_bytes)
    patched[offset:offset + len(PLACEHOLDER)] = PLACEHOLDER
    return bytes(patched)


def test_packer_refuses_a_stub_program_outside_text(tmp_path) -> None:
    stub_path = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    stale = tmp_path / "stale_stub.dll"
    stale.write_bytes(_plant_placeholder_outside_text(stub_path.read_bytes()))
    options = PackOptions(stub_path=str(stale))
    parsed = pe_analyze.analyze_pe(str(sample))
    artifacts = payload.build_payload(parsed, options)
    with pytest.raises(assemble.AssembleError, match="outside the stub .text"):
        assemble.build_output_pe(parsed, artifacts, str(tmp_path / "out.exe"),
                                 input_path=str(sample), options=options,
                                 stub_path=str(stale))


def _run(exe: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(exe)], capture_output=True, timeout=60,
                          cwd=str(exe.parent), input=b"")


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_native_one_byte_program_edit_fails_closed(tmp_path) -> None:
    """Rewrite one byte of the derive_key program in a packed EXE: the
    immediate of the error path's ``push_imm8 1``, which the success path never
    executes. Outside the binding the pack still ran; inside it the key is
    wrong and the stub refuses."""
    stub_path = _configured_fixture("LETHE_NATIVE_STUB_PATH")
    sample = _configured_fixture("LETHE_NATIVE_SAMPLE_EXE")
    packed = tmp_path / "sample.packed.exe"
    options = PackOptions(stub_path=str(stub_path))
    parsed = pe_analyze.analyze_pe(str(sample))
    artifacts = payload.build_payload(parsed, options)
    assemble.build_output_pe(parsed, artifacts, str(packed), input_path=str(sample),
                             options=options, stub_path=str(stub_path))

    native = _run(sample)
    untouched = _run(packed)
    assert (untouched.returncode, untouched.stdout) == (native.returncode, native.stdout)

    # The program's code bytes are identical in the stub and the pack (only the
    # 12-byte data region carries per-pack info); find them in the output.
    stub_bytes = stub_path.read_bytes()
    data_at = stub_bytes.index(PLACEHOLDER)
    assert stub_bytes[data_at - 2:data_at] == b"\x0c\x00"
    code = stub_bytes[data_at + len(PLACEHOLDER):data_at - 2 + _derive_key_blob_size()]
    image = bytearray(packed.read_bytes())
    sites = []
    at = image.find(code)
    while at >= 0:
        sites.append(at)
        at = image.find(code, at + 1)
    assert sites
    imm8_mask = _build_imm8_mask(stub_path)
    for code_at in sites:                       # every copy, as an attacker would
        last_imm = code_at + len(code) - 2      # ... push_imm8 [1] halt
        assert image[last_imm] ^ imm8_mask == 0x01
        image[last_imm] ^= 0x01 ^ 0x02          # decodes to 2 under the build's mask
    edited = tmp_path / "sample.program-edited.exe"
    edited.write_bytes(bytes(image))

    result = _run(edited)
    assert result.returncode != native.returncode
    assert native.stdout not in result.stdout
