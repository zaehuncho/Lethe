"""The stub may touch floating-point state only in the daedalus_fp64 leaves.

Lifted scalar-double instructions run under the thread's live MXCSR with no
save or restore around the interpreter. tools/stub_mxcsr_audit.py proves the
precondition on a built image: nothing in the stub writes MXCSR, and its only
floating-point instructions are the twelve one-instruction MASM leaves. A C
`double` that slipped into the interpreter would set sticky status flags the
guest then observes (or trap under a guest's unmasked exceptions), and this is
the test that catches it.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import stub_mxcsr_audit as audit  # noqa: E402
from iced_x86 import Decoder  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)

# The exact body of each leaf in stub/src/daedalus_fp64.asm.
_BINARY = ["movq xmm0,rcx", "movq xmm1,rdx", "{} xmm0,xmm1", "movq rax,xmm0", "ret"]
_COMPARE = ["movq xmm0,rcx", "movq xmm1,rdx", "{} xmm0,xmm1", "setb al", "setp cl",
            "sete dl", "movzx eax,al", "movzx ecx,cl", "movzx edx,dl", "shl ecx,2",
            "shl edx,6", "or eax,ecx", "or eax,edx", "ret"]
EXPECTED_LEAVES = sorted(
    [[line.format(op) for line in _BINARY]
     for op in ("addsd", "subsd", "mulsd", "divsd", "maxsd", "minsd")]
    + [[line.format(op) for line in _COMPARE] for op in ("comisd", "ucomisd")]
    + [["movq xmm1,rcx", "sqrtsd xmm0,xmm1", "movq rax,xmm0", "ret"],
       ["cvtsi2sd xmm0,rcx", "movq rax,xmm0", "ret"],
       ["movq xmm0,rcx", "cvttsd2si eax,xmm0", "ret"],
       ["movq xmm0,rcx", "cvttsd2si rax,xmm0", "ret"],
       ["movq xmm1,rcx", "cvtss2sd xmm0,xmm1", "movq rax,xmm0", "ret"],
       ["movq xmm1,rcx", "cvtsd2ss xmm0,xmm1", "movd eax,xmm0", "ret"]])


def _classify(source: str) -> list[str | None]:
    encoded, _ = _KS.asm(source)
    return [audit.classify(ins) for ins in Decoder(64, bytes(encoded))]


def _classify_bytes(blob: bytes) -> list[str | None]:
    return [audit.classify(ins) for ins in Decoder(64, blob)]


@pytest.mark.parametrize("source", [
    "ldmxcsr dword ptr [rax]", "fxrstor [rax]", "xrstor [rax]",
])
def test_mxcsr_writers_are_classified(source: str) -> None:
    assert _classify(source) == ["writer"]


def test_vex_ldmxcsr_and_64_bit_restores_are_writers() -> None:
    assert _classify_bytes(bytes.fromhex("c5f8ae10")) == ["writer"]     # vldmxcsr [rax]
    assert _classify_bytes(bytes.fromhex("480fae08")) == ["writer"]     # fxrstor64 [rax]
    assert _classify_bytes(bytes.fromhex("480fae28")) == ["writer"]     # xrstor64 [rax]


@pytest.mark.parametrize("source", [
    "stmxcsr dword ptr [rax]", "fxsave [rax]", "xsave [rax]",
])
def test_mxcsr_readers_are_classified(source: str) -> None:
    assert _classify(source) == ["reader"]


@pytest.mark.parametrize("source", [
    "addsd xmm0, xmm1", "subss xmm0, xmm1", "mulpd xmm0, xmm1", "divps xmm0, xmm1",
    "maxsd xmm0, qword ptr [rax]", "minss xmm0, xmm1", "sqrtsd xmm0, xmm1",
    "comisd xmm0, xmm1", "ucomiss xmm0, xmm1", "cvtsi2sd xmm0, rax",
    "cvttsd2si eax, qword ptr [rax]", "cvtsd2ss xmm0, xmm1", "cvtdq2pd xmm0, xmm1",
    "cmpsd xmm0, xmm1, 1", "roundsd xmm0, xmm1, 3", "haddpd xmm0, xmm1",
    "vaddsd xmm0, xmm1, xmm2", "vdivpd ymm0, ymm1, ymm2", "vcomisd xmm0, xmm1",
    "vfmadd213sd xmm0, xmm1, xmm2", "vcvttsd2si eax, xmm0",
])
def test_floating_point_arithmetic_is_classified(source: str) -> None:
    assert _classify(source) == ["fp"]


@pytest.mark.parametrize("source", [
    "movsd xmm0, xmm1", "movaps xmm0, xmm1", "pxor xmm0, xmm1",
    "xorps xmm0, xmm1", "movq xmm0, rcx", "paddq xmm0, xmm1", "pshufd xmm0, xmm1, 0",
    "aesenc xmm0, xmm1", "add rax, rbx", "div rcx", "cmp eax, 1", "movdqu xmm0, [rax]",
    "punpcklqdq xmm0, xmm1", "andps xmm0, xmm1",
])
def test_integer_and_data_movement_code_is_not_flagged(source: str) -> None:
    assert _classify(source) == [None]


def test_string_compare_and_move_are_not_mistaken_for_sse() -> None:
    # A7 / A5 with and without REP: iced names them CMPSD and MOVSD too.
    for blob in ("a7", "f3a7", "a5", "f3a5"):
        assert _classify_bytes(bytes.fromhex(blob)) == [None], blob
    # ... while the SSE2 compare with its predicate immediate is FP.
    assert _classify_bytes(bytes.fromhex("f20fc2c101")) == ["fp"]


def test_violations_name_every_way_the_contract_can_break() -> None:
    def finding(kind, mnemonic, rva=0x1000):
        return audit.Finding(rva, kind, mnemonic, mnemonic.lower(), b"")

    leaves = tuple(finding("fp", name, 0x2000 + i)
                   for i, name in enumerate(audit.ALLOWED_LEAVES))
    assert audit.violations(audit.Report(leaves, (), 1)) == []
    extra = leaves + (finding("fp", "MULSD", 0x3000),)
    assert any("0x3000" in line
               for line in audit.violations(audit.Report(extra, (), 1)))
    assert any(f"not found: {audit.ALLOWED_LEAVES[-1]}" in line
               for line in audit.violations(audit.Report(leaves[:-1], (), 1)))
    writer = leaves + (finding("writer", "LDMXCSR", 0x4000),)
    assert any("writes MXCSR" in line
               for line in audit.violations(audit.Report(writer, (), 1)))
    # A reader (stmxcsr) alone does not disturb the guest's MXCSR.
    reader = leaves + (finding("reader", "STMXCSR", 0x5000),)
    assert audit.violations(audit.Report(reader, (), 1)) == []


_TEXT_RVA = 0x1000
_PDATA_RVA = 0x2000


def _image(text: bytes, functions: list[tuple[int, int]]) -> bytes:
    """A PE32+ image with `text` at RVA 0x1000 and one RUNTIME_FUNCTION per
    (begin, end) pair: just what the audit reads."""
    pe, optional_size = 0x80, 240
    optional = pe + 24
    table = optional + optional_size
    headers = bytearray(0x400)
    struct.pack_into("<I", headers, 0x3C, pe)
    headers[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", headers, pe + 4, 0x8664, 2)
    struct.pack_into("<H", headers, pe + 20, optional_size)
    struct.pack_into("<H", headers, optional, 0x20B)
    pdata = b"".join(struct.pack("<III", begin, end, 0) for begin, end in functions)
    struct.pack_into("<II", headers, optional + 112 + 3 * 8, _PDATA_RVA, len(pdata))
    for index, (name, rva, body, offset, flags) in enumerate((
            (b".text", _TEXT_RVA, text, len(headers), 0x60000020),
            (b".pdata", _PDATA_RVA, pdata, len(headers) + len(text), 0x40000040))):
        entry = table + 40 * index
        headers[entry:entry + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", headers, entry + 8, len(body), rva, len(body), offset)
        struct.pack_into("<I", headers, entry + 36, flags)
    return bytes(headers) + text + pdata


def _layout(source: str) -> tuple[bytes, dict[str, int]]:
    """Assemble `label: instructions` lines at RVA 0x1000; label -> RVA."""
    labels: dict[str, int] = {}
    for _ in range(8):                    # until branch sizes stop changing
        before = dict(labels)
        text = bytearray()
        for line in filter(None, map(str.strip, source.splitlines())):
            label, _, body = line.partition(":")
            labels[label] = _TEXT_RVA + len(text)
            for name, rva in labels.items():
                body = re.sub(rf"\b{name}\b", hex(rva), body)
            placeholder = re.sub(r"\b[a-z]\w*_target\b", hex(_TEXT_RVA + 0x400), body)
            encoded, _ = _KS.asm(placeholder, addr=labels[label])
            text += bytes(encoded)
        if labels == before:
            break
    else:
        raise AssertionError("layout did not settle")
    return bytes(text), labels


# None of these is a daedalus_fp64 leaf instruction, so each one the audit
# reaches is named in a violation.
_DIRTY = """
    framed: call leaf_target; ret
    framed_fp: addps xmm0, xmm1; ret
    framed_writer: ldmxcsr dword ptr [rcx]; ret
    framed_reader: stmxcsr dword ptr [rcx]; ret
    leaf_target: test ecx, ecx; jne far_target; jmp near_target
    near_target: mulss xmm0, xmm1; ret
    far_target: cvtsi2ss xmm0, rcx; ret
    dead: sqrtpd xmm0, xmm1; ret
"""


def _dirty_image() -> tuple[bytes, dict[str, int]]:
    text, at = _layout(_DIRTY)
    functions = [(at[name], at[following]) for name, following in (
        ("framed", "framed_fp"), ("framed_fp", "framed_writer"),
        ("framed_writer", "framed_reader"), ("framed_reader", "leaf_target"))]
    return _image(text, functions), at


def test_audit_finds_floating_point_and_mxcsr_code_inside_functions() -> None:
    blob, at = _dirty_image()
    report = audit.audit_bytes(blob)
    inside = {(f.rva, f.kind, f.mnemonic, f.root) for f in report.reachable
              if f.root in (at["framed"], at["framed_fp"], at["framed_writer"],
                            at["framed_reader"])}
    assert inside == {
        (at["framed_fp"], "fp", "ADDPS", at["framed_fp"]),
        (at["framed_writer"], "writer", "LDMXCSR", at["framed_writer"]),
        (at["framed_reader"], "reader", "STMXCSR", at["framed_reader"]),
    }
    problems = audit.violations(report)
    assert f"0x{at['framed_writer']:X}: ldmxcsr [rcx] writes MXCSR" in problems
    outside = next(p for p in problems if p.startswith("floating-point instructions"))
    assert f"0x{at['framed_fp']:X} addps xmm0,xmm1" in outside


def test_audit_follows_frameless_leaves_through_their_own_branches() -> None:
    # `leaf_target` has no RUNTIME_FUNCTION and is reached by a call; the two
    # routines it branches to are reached only from it.
    blob, at = _dirty_image()
    report = audit.audit_bytes(blob)
    leaves = {(f.rva, f.kind, f.mnemonic, f.root) for f in report.reachable
              if f.root in (at["leaf_target"], at["near_target"], at["far_target"])}
    assert leaves == {
        (at["near_target"], "fp", "MULSS", at["near_target"]),
        (at["far_target"], "fp", "CVTSI2SS", at["far_target"]),
    }
    outside = next(p for p in audit.violations(report)
                   if p.startswith("floating-point instructions"))
    assert f"0x{at['near_target']:X} mulss xmm0,xmm1" in outside
    assert f"0x{at['far_target']:X} cvtsi2ss xmm0,rcx" in outside


def test_audit_reports_unreferenced_bytes_as_advisory_only() -> None:
    blob, at = _dirty_image()
    report = audit.audit_bytes(blob)
    assert at["dead"] not in {f.rva for f in report.reachable}
    assert [(f.rva, f.kind, f.mnemonic, f.root) for f in report.advisory] == [
        (at["dead"], "fp", "SQRTPD", 0)]
    assert not any(f"0x{at['dead']:X}" in problem
                   for problem in audit.violations(report))
    assert len(report.reachable) == 5


def test_audit_of_integer_only_code_finds_nothing() -> None:
    text, at = _layout("""
        framed: call leaf_target; ret
        leaf_target: test ecx, ecx; jne far_target; jmp near_target
        near_target: add rax, rcx; ret
        far_target: movq xmm0, rcx; movq rax, xmm0; ret
    """)
    report = audit.audit_bytes(_image(text, [(at["framed"], at["leaf_target"])]))
    assert report.reachable == () and report.advisory == ()
    # framed (2) + leaf (3) + near (2) + far (3)
    assert report.instructions == 10
    assert audit.violations(report) == [
        "daedalus_fp64 leaves not found: " + ", ".join(audit.ALLOWED_LEAVES)]


def test_audit_rejects_a_file_that_is_not_an_x64_image() -> None:
    blob, _at = _dirty_image()
    with pytest.raises(ValueError, match="not a PE image"):
        audit.audit_bytes(blob[:0x80] + b"XX" + blob[0x82:])
    machine = bytearray(blob)
    struct.pack_into("<H", machine, 0x84, 0x14C)
    with pytest.raises(ValueError, match=r"not an x64 PE32\+ image"):
        audit.audit_bytes(bytes(machine))


def test_stub_build_lists_the_fp64_leaves() -> None:
    cmake = (ROOT / "stub/CMakeLists.txt").read_text(encoding="utf-8")
    assert "src/daedalus_fp64.asm" in cmake
    assert "daedalus_fp.py" in cmake, "generate_programs imports it through daedalus_ref"


def test_canonical_mapping_literal_matches_the_planner() -> None:
    sys.path.insert(0, str(ROOT / "lifter"))
    import virtualization_plan as plan

    source = (ROOT / "stub/src/daedalus_vm.c").read_text(encoding="utf-8")
    assert f'"{plan.OpcodeTable.canonical().sha256}"' in source, (
        "the non-shuffled DVM_OPCODE_MAPPING_SHA256 literal is stale")


@pytest.mark.skipif(os.name != "nt", reason="the stub is a Windows DLL")
def test_fresh_stub_touches_floating_point_state_only_in_the_fp64_leaves(
        tmp_path: Path) -> None:
    import test_lifter_native_callout_runtime as base

    if not shutil.which("cmake") or not base._visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    build = tmp_path / "stub-build"
    configured = subprocess.run(
        ["cmake", "-S", str(ROOT / "stub"), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64",
         f"-DDVM_SHUFFLE_SEED={'11' * 32}"],
        capture_output=True, text=True, check=False)
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release",
         "--target", "lethe_stub_x64"],
        capture_output=True, text=True, check=False)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr

    blob = (build / "Release/lethe_stub_x64.dll").read_bytes()
    report = audit.audit_bytes(blob)
    assert report.instructions > 10_000, "the reachable decode covered the stub"
    assert audit.violations(report) == []
    assert report.writers == ()
    assert [f for f in report.reachable if f.kind == "reader"] == []
    assert len(report.fp) == 14
    # Each floating-point instruction is one whole leaf, byte for byte what
    # daedalus_fp64.asm says: nothing else shares a routine with it.
    assert sorted(audit.routine_text(blob, f.root) for f in report.fp) == EXPECTED_LEAVES
    # The linear sweep also decodes data that is never executed; it must at
    # least not contradict the reachable result with an MXCSR write.
    assert [f for f in report.advisory if f.kind == "writer"] == []
