"""Daedalus interpreter robustness and C/Python agreement.

Regression tests for the red-team findings on the interpreter
(redteam/vm-internals, REDTEAM_FINDINGS.md):

* RT-42  dispatch watchdog: the stub's own programs (daedalus_vm_exec) stop
         after DVM_MAX_STEPS in every build; lifted functions have no budget.
* RT-43  the reserved tier-2/cleanup opcodes fault in every build, and the
         scaffolding's handler-table bound no longer wraps at 32 bits.
* RT-56  a HALT operand outside 0..0x7FFFFFFF is a fault, not a truncation.
* RT-21  (part 2) per-context opcode allowlists: lifted code cannot reach the
         raw-memory n_* natives or n_call_ptr.
* RT-57  the reference VM (daedalus_ref) and the rolling codec
         (daedalus_rolling) follow the same rules as the C.
* RT-20  the rolling docstrings no longer claim static undecodability.

The native half compiles stub/tests/daedalus_vm_robustness_test.c (which
includes the unmodified interpreter source) with CMake + MSVC and skips
without that toolchain.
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
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "lifter"))

import daedalus_asm  # noqa: E402
import daedalus_ref  # noqa: E402
import operand_masks  # noqa: E402
import daedalus_rolling  # noqa: E402
import shuffle_opcodes  # noqa: E402
from daedalus_disasm import OPCODE_TABLE  # noqa: E402
from daedalus_ref import DaedalusError, RefVM  # noqa: E402

SRC = ROOT / "stub" / "src"
C_FAULT = -1
STEP_BUDGET = 1_000_000
MNEMONIC_BY_CANONICAL = {op: m for op, (m, _w, _k) in OPCODE_TABLE.items()}
RESERVED = ["fault_raise", "fault_raise_record", "fault_begin_try", "fault_end_try",
            "fault_handler_dispatch", "fault_continue", "fault_rethrow",
            "cleanup_push", "cleanup_pop", "cleanup_pop_quiet", "jmp_import"]
NATIVES = [m for _op, (m, _w, _k) in sorted(OPCODE_TABLE.items()) if m.startswith("n_")]
LIFTER_ONLY = ["store128", "load128a", "store128a", "call_import", "xadd64", "xchg8",
               "f64add", "f64toi64t", "udiv128", "cpuid", "rep_stos64", "xgetbv"]

# The canonical-map spine harness decodes deterministic nonzero operand wire
# masks (docs/VM_REDESIGN.md Decision 4 -- operand encoding) derived from the
# canonical layout master, so every program here -- native and reference --
# is assembled in that same per-build encoding.
MASKS = operand_masks.canonical_operand_masks()


# ---------------------------------------------------------------- programs
def _blob(source: str) -> bytes:
    return daedalus_asm.assemble(".code\n" + source.strip() + "\n", masks=MASKS)


def _code(blob: bytes) -> tuple[bytes, bytes]:
    ds = struct.unpack_from("<H", blob, 0)[0]
    return blob[2 + ds:], blob[2:2 + ds]


def _loop(iterations: int, result: int = 7) -> str:
    """4 * iterations + 4 instructions, then HALT `result`."""
    return f"""
        push_imm32 {iterations}
      L:
        push_imm8 1
        sub
        dup
        jnz L
        pop
        push_imm8 {result}
        halt
    """


def _halt(value: int) -> str:
    return f"push_imm64 0x{value:X}\nhalt"


def _opcode(mnemonic: str) -> str:
    """One instance of `mnemonic` (operand 0 if it takes one), then HALT 0."""
    width = daedalus_asm.OPCODES[mnemonic][1]
    return f"{mnemonic}{' 0' if width else ''}\npush_imm8 0\nhalt"


def _ins(mnemonic: str, operand: int = 0) -> bytes:
    """One canonical instruction with a literal operand (the assembler only
    takes labels for branch targets, and these targets are deliberately
    outside the program)."""
    opcode, width, kind = daedalus_asm.OPCODES[mnemonic]
    wire = operand_masks.encode_operand(kind, width, operand, MASKS)
    return bytes([opcode]) + wire.to_bytes(width, "little")


def _raw(*instructions: bytes) -> bytes:
    """[u16 data_size 0][code]: the same container the assembler emits."""
    return b"\0\0" + b"".join(instructions)


def _ref(blob: bytes, *, context=None, max_steps=STEP_BUDGET, args=(0, 0x2222)):
    """What the reference VM predicts for daedalus_vm_exec: a status or -1."""
    code, data = _code(blob)
    vm = RefVM(code, data, args=list(args), context=context, masks=MASKS)
    try:
        return vm.run_status(max_steps=max_steps)
    except DaedalusError:
        return C_FAULT


# ------------------------------------------------- reference VM (RT-57, RT-56)
@pytest.mark.parametrize("branch, cond", [("jz", 1), ("jnz", 0)])
def test_reference_faults_on_an_untaken_out_of_range_branch(branch: str, cond: int) -> None:
    """C range-checks a jz/jnz target whether or not the branch is taken
    (RT-57 item 1); the reference used to carry on and return 5."""
    code = _code(_untaken_oob(branch, cond))[0]
    with pytest.raises(DaedalusError, match="out of range"):
        RefVM(code, b"", masks=MASKS).run()
    assert _ref(_untaken_oob(branch, cond)) == C_FAULT
    in_range = _code(_blob(f"push_imm8 {cond}\n{branch} done\ndone:\npush_imm8 5\nhalt"))[0]
    assert RefVM(in_range, b"", masks=MASKS).run() == 5


def _untaken_oob(branch: str, cond: int) -> bytes:
    """T7: a conditional branch that is not taken, aimed past the end."""
    return _raw(_ins("push_imm8", cond), _ins(branch, 0xFFFF),
                _ins("push_imm8", 5), _ins("halt"))


@pytest.mark.parametrize("mnemonic", ["jmp", "call"])
def test_reference_faults_on_an_out_of_range_jump_or_call(mnemonic: str) -> None:
    code = _code(_raw(_ins(mnemonic, 0x40), _ins("push_imm8", 5), _ins("halt")))[0]
    with pytest.raises(DaedalusError, match="out of range"):
        RefVM(code, b"", masks=MASKS).run()


@pytest.mark.parametrize("value, status", [
    (0, 0), (1, 1), (0x7FFFFFFF, 0x7FFFFFFF),
    (0x80000000, C_FAULT), (0xFFFFFFFF, C_FAULT),
    (1 << 32, C_FAULT), ((1 << 64) - 1, C_FAULT),
])
def test_halt_status_is_never_truncated(value: int, status: int) -> None:
    """RT-56: run() keeps the raw operand; run_status() is daedalus_vm_exec's
    int contract, where an operand outside 0..0x7FFFFFFF is a fault."""
    code = _code(_blob(_halt(value)))[0]
    assert RefVM(code, b"", masks=MASKS).run() == value
    assert _ref(_blob(_halt(value))) == status
    if status == C_FAULT:
        with pytest.raises(DaedalusError, match="out of range"):
            daedalus_ref.halt_status(value)
    assert daedalus_ref.HALT_STATUS_MAX == 0x7FFFFFFF


def test_reference_step_budget_is_the_stub_budget_and_none_is_unbounded() -> None:
    """RT-42/RT-57 item 4: the default budget is DVM_MAX_STEPS, exactly
    (4n+4 instructions for _loop(n)); max_steps=None models lifted code."""
    header = (SRC / "daedalus_vm.h").read_text(encoding="utf-8")
    assert f"#define DVM_MAX_STEPS {STEP_BUDGET}u" in header
    assert daedalus_ref.DVM_MAX_STEPS == STEP_BUDGET
    fits, over = (STEP_BUDGET - 4) // 4, (STEP_BUDGET - 4) // 4 + 1
    assert _ref(_blob(_loop(fits))) == 7
    assert _ref(_blob(_loop(over))) == C_FAULT
    assert _ref(_blob(_loop(over)), max_steps=None) == 7


# ------------------------------------------------------ allowlists (RT-21)
def test_allowlists_match_the_header_contract() -> None:
    stub = daedalus_ref.OPCODE_ALLOWLISTS[daedalus_ref.CONTEXT_STUB]
    x64 = daedalus_ref.OPCODE_ALLOWLISTS[daedalus_ref.CONTEXT_X64]
    natives = {daedalus_asm.OPCODES[m][0] for m in NATIVES}
    assert natives == set(range(0x20, 0x2C))
    assert natives <= stub and not natives & x64
    reserved = {daedalus_asm.OPCODES[m][0] for m in RESERVED}
    assert not reserved & (stub | x64)
    decoys = set(range(shuffle_opcodes.DECOY_CANONICAL_BASE,
                       shuffle_opcodes.DECOY_CANONICAL_BASE + shuffle_opcodes.NUM_DECOYS))
    assert decoys <= stub and decoys <= x64
    header = (SRC / "daedalus_vm.h").read_text(encoding="utf-8")
    assert f"#define DVM_DECOY_CANONICAL_FIRST 0x{min(decoys):02X}" in header
    assert f"#define DVM_DECOY_CANONICAL_LAST  0x{max(decoys):02X}" in header
    # Every dispatched (non-reserved) canonical opcode runs somewhere.
    dispatched = set(OPCODE_TABLE) - reserved
    assert dispatched == (stub | x64) - decoys


@pytest.mark.parametrize("mnemonic", NATIVES)
def test_reference_x64_context_refuses_every_native(mnemonic: str) -> None:
    code = _code(_blob(_opcode(mnemonic)))[0]
    with pytest.raises(DaedalusError, match="not allowed in the x64 context"):
        RefVM(code, b"", context="x64", masks=MASKS).run()


@pytest.mark.parametrize("mnemonic", LIFTER_ONLY)
def test_reference_stub_context_refuses_lifter_only_opcodes(mnemonic: str) -> None:
    code = _code(_blob(_opcode(mnemonic)))[0]
    with pytest.raises(DaedalusError, match="not allowed in the stub context"):
        RefVM(code, b"", context="stub", masks=MASKS).run()


def _lift_corpus() -> list[tuple[str, bytes]]:
    pytest.importorskip("iced_x86")
    keystone = pytest.importorskip("keystone")
    import x64_lifter

    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
    snippets = [
        "mov rax, rcx; add rax, rdx; ret",
        "imul rcx, rdx; mov rax, rcx; ret",
        "xor edx, edx; mov rax, rcx; div r8; ret",
        "mov rax, rcx; cqo; idiv r8; ret",
        "lock xadd qword ptr [rcx], rdx; ret",
        "lock add dword ptr [rcx], edx; ret",
        "xchg qword ptr [rcx], rdx; ret",
        "mov rax, rdx; lock cmpxchg qword ptr [rcx], r8; ret",
        "mov rdi, rcx; mov rcx, rdx; xor eax, eax; rep stosb; ret",
        "mov r8, rbx; xor ecx, ecx; mov eax, 1; cpuid; mov rbx, r8; ret",
        "xor ecx, ecx; xgetbv; ret",
        "addsd xmm0, xmm1; mulsd xmm0, xmm2; divsd xmm0, xmm3; subsd xmm0, xmm1; ret",
        "sqrtsd xmm0, xmm1; maxsd xmm0, xmm2; minsd xmm0, xmm3; ret",
        "cvtsi2sd xmm0, rcx; cvttsd2si eax, xmm1; cvttsd2si rax, xmm1; ret",
        "comisd xmm0, xmm1; seta al; ucomisd xmm0, xmm1; setp cl; ret",
        "lzcnt rax, rcx; ret",
        "cmp rcx, rdx; setb al; cmovb rax, r8; ret",
        "shl rcx, 3; sar rdx, 1; ror r8, 5; shld rax, rcx, 7; ret",
        "movdqa xmm0, xmmword ptr [rcx]; movdqu xmmword ptr [rdx], xmm0; ret",
        "movups xmm0, xmmword ptr [rcx]; movaps xmmword ptr [rdx], xmm0; ret",
        "sub rsp, 40; call 0x9000; add rsp, 40; ret",
        "sub rsp, 40; call qword ptr [rip+0x2000]; add rsp, 40; ret",
        "call f; ret; f: mov eax, 1; ret",
        "xor eax, eax; L: add rax, rcx; dec rdx; jnz L; ret",
        "push rbx; mov rbx, rcx; movzx eax, byte ptr [rbx]; "
        "movsx rdx, word ptr [rbx+2]; add rax, rdx; pop rbx; ret",
        "mov rax, qword ptr gs:[0x30]; ret",
        "bswap ecx; mov eax, ecx; neg rax; not rdx; ret",
        "jmp 0x9000",
    ]
    lifted = []
    for source in snippets:
        code, _ = ks.asm(source, addr=0x1000)
        lifted.append((source, x64_lifter.lift_function(bytes(code), base=0x1000)))
    return lifted


def _mnemonics(blob: bytes) -> set[str]:
    return {m for _o, m, _w, _k, _op in daedalus_ref.iter_instructions(_code(blob)[0])}


def test_lifted_code_needs_nothing_outside_the_x64_allowlist() -> None:
    """RT-21 part 2 was checked against what the lifter really emits: a
    corpus spanning every lifted instruction family (including native calls,
    which lift to call_import) assembles to x64-allowed opcodes only, before
    and after the heaviest mutation level, and no lifter or mutation module
    names a native opcode at all."""
    import daedalus_mutate

    seen: set[str] = set()
    for source, text in _lift_corpus():
        for variant in (text, daedalus_mutate.mutate_source(text, seed=source, level=3)):
            used = _mnemonics(daedalus_asm.assemble(variant))
            denied = {m for m in used if not daedalus_ref.opcode_allowed("x64", m)}
            assert not denied, f"{source}: {sorted(denied)}"
            seen |= used
    assert {"call_import", "xadd64", "cmpxchg64", "rep_stos8", "f64add", "udiv128",
            "store128a", "cpuid", "xgetbv"} <= seen
    native = re.compile(r"""['"]n_[a-z_0-9]+""")
    for path in [*sorted((ROOT / "lifter").glob("*.py")),
                 ROOT / "daedalus" / "daedalus_mutate.py",
                 ROOT / "daedalus" / "daedalus_mba.py",
                 ROOT / "daedalus" / "daedalus_junk.py"]:
        assert not native.search(path.read_text(encoding="utf-8")), path


def test_stub_programs_fit_the_stub_allowlist() -> None:
    """Every .vasm program (the shipped derive_key included) stays runnable."""
    programs = sorted((ROOT / "daedalus" / "programs").glob("*.vasm"))
    assert any(p.name == "derive_key.vasm" for p in programs)
    for path in programs:
        used = _mnemonics(daedalus_asm.assemble(path.read_text(encoding="utf-8")))
        denied = {m for m in used if not daedalus_ref.opcode_allowed("stub", m)}
        assert not denied, f"{path.name}: {sorted(denied)}"


# --------------------------------------------------------- rolling (RT-57)
def _c_rolling_ranges() -> set[int]:
    source = (SRC / "daedalus_rolling.c").read_text(encoding="utf-8")
    start = source.index("static int dvm_roll_opcode_valid(uint8_t op)")
    body = source[start:source.index("\n}\n", start)]
    valid: set[int] = set()
    for low in re.findall(r"op <= (0x[0-9A-Fa-f]+) \|\|", body):
        valid |= set(range(0, int(low, 16) + 1))
    for low, high in re.findall(
            r"\(op >= (0x[0-9A-Fa-f]+) && op <= (0x[0-9A-Fa-f]+)\)", body):
        valid |= set(range(int(low, 16), int(high, 16) + 1))
    return valid


def test_rolling_validity_table_is_the_c_decoders() -> None:
    assert daedalus_rolling.ROLLING_VALID_CANONICAL == _c_rolling_ranges()


@pytest.mark.parametrize("mnemonic", ["call_import", "fault_raise", "cleanup_pop",
                                      "jmp_import"])
def test_rolling_codec_refuses_what_the_stub_decoder_refuses(mnemonic: str) -> None:
    """RT-57 item 3: the encoder used to build (and its round-trip proof to
    pass on) containers the stub's decoder rejects."""
    width = daedalus_asm.OPCODES[mnemonic][1]
    code = _code(_blob(f"{mnemonic}{' 4' if width else ''}\npush_imm8 0\nhalt"))[0]
    seed = bytes(range(16))
    with pytest.raises(DaedalusError, match="not valid in a rolling container"):
        daedalus_rolling.encrypt_code(code, seed)
    with pytest.raises(DaedalusError, match="not valid in a rolling container"):
        daedalus_rolling.encrypt_code_v2(code, seed)
    # A container smuggled past the encoder is refused by both decoders.
    ks = daedalus_rolling.keystream(seed, 0, daedalus_rolling.resync(seed, 0))
    forged = bytes([code[0] ^ ks[0]]) + code[1:]
    with pytest.raises(DaedalusError, match="bad opcode"):
        daedalus_rolling.RollingDecoder(forged, seed, [0]).fetch(0)
    chain = daedalus_rolling.compute_chain(seed, forged, [0])
    ks2 = daedalus_rolling.keystream(seed, 0, daedalus_rolling.resync2(seed, 0, chain[0]))
    forged2 = bytes([code[0] ^ ks2[0]]) + code[1:]
    with pytest.raises(DaedalusError, match="bad opcode"):
        daedalus_rolling.RollingDecoderV2(forged2, seed, [0]).fetch(0)


def test_rolling_docstrings_state_the_static_decode_limit() -> None:
    """RT-20: the seed ships next to the ciphertext and rolling is off in the
    shipped configuration; the module no longer claims otherwise."""
    doc = daedalus_rolling.__doc__
    assert "cannot random-access-decode" not in doc
    assert "no confidentiality against a static reader" in doc
    assert "OFF in the shipped configuration" in doc
    assert "seed is stored in clear" in daedalus_rolling.pack_rolling_blob.__doc__
    brief_path = ROOT / "docs" / "REDTEAM_BRIEF.md"
    if brief_path.is_file():
        brief = brief_path.read_text(encoding="utf-8")
        assert "enforced only in\n   `DVM_ROLLING_V2` builds" not in brief


# ------------------------------------------------------------ native half
def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.is_file():
        return False
    probe = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False)
    return probe.returncode == 0 and bool(probe.stdout.strip())


@pytest.fixture(scope="module")
def harness(tmp_path_factory) -> dict[str, Path]:
    if os.name != "nt":
        pytest.skip("the interpreter harness is Windows-only")
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("dvm-robustness")
    harness_c = (ROOT / "stub" / "tests" / "daedalus_vm_robustness_test.c").as_posix()
    sources = " ".join(f'"{(SRC / name).as_posix()}"' for name in
                       ("bytecode_pages.c", "crypto.c", "key_scatter.c", "markers.c"))
    # Canonical-map dispatch spine (identity unmap, decoys fault): the same
    # generator the production stub feeds its shuffled map to, so flat
    # programs run through the threaded fragments (DVM_SPINE) instead of the
    # legacy loop. The x64-context entry stays on the loop -- only
    # daedalus_vm_exec and daedalus_vm_exec_x64_blocks route to the spine.
    generated = work / "generated"
    generated.mkdir()
    fragments = (generated / "daedalus_fragments.asm").as_posix()
    opmasks_h = (generated / "daedalus_opmasks.h").as_posix()
    ran = subprocess.run(
        [sys.executable, str(ROOT / "daedalus" / "generate_fragments.py"),
         "--canonical", "--output", fragments,
         "--opmasks-header", opmasks_h],
        capture_output=True, text=True, check=False)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    targets = []
    for name, extra in (("vm_default", ""), ("vm_tier2", "DVM_TIER2_FAULT_OPS")):
        targets.append(f"""
add_executable({name} "{harness_c}" {sources} "{fragments}")
target_include_directories({name} PRIVATE "{SRC.as_posix()}" "{generated.as_posix()}")
target_compile_definitions({name} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX
    DVM_PAGED_RUNTIME DVM_SPINE {extra})
target_link_libraries({name} PRIVATE bcrypt)
target_compile_options({name} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX> $<$<COMPILE_LANGUAGE:C>:/O2>)
""")
    (work / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\nproject(dvm_robustness C ASM_MASM)\n"
        "set(CMAKE_C_STANDARD 11)\n" + "".join(targets), encoding="utf-8")
    build = work / "build"
    for command in (["cmake", "-S", str(work), "-B", str(build),
                     "-G", "Visual Studio 17 2022", "-A", "x64"],
                    ["cmake", "--build", str(build), "--config", "Release"]):
        ran = subprocess.run(command, capture_output=True, text=True, check=False)
        assert ran.returncode == 0, ran.stdout + ran.stderr
    return {name: build / "Release" / f"{name}.exe" for name in ("vm_default", "vm_tier2")}


STUB, X64 = 0, 1


def _run(exe: Path, tmp_path: Path, cases: list[tuple[int, bytes]],
         timeout_ms: int = 20_000) -> list[tuple[str, ...]]:
    path = tmp_path / "cases.bin"
    path.write_bytes(b"".join(struct.pack("<III", entry, timeout_ms, len(blob)) + blob
                              for entry, blob in cases))
    ran = subprocess.run([str(exe), str(path)], capture_output=True, text=True,
                         check=False, timeout=600)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    rows = [tuple(line.split()[1:]) for line in ran.stdout.splitlines()]
    assert len(rows) == len(cases), f"harness stopped early: {ran.stdout}"
    return rows


def _rc(row: tuple[str, ...]) -> int | str:
    return int(row[1]) if row[0] == "RC" else " ".join(row)


def test_native_stub_programs_have_a_step_budget_in_the_default_build(
        harness, tmp_path) -> None:
    """RT-42: `L: jmp L` hung the shipped build. Now it fails closed, at
    exactly DVM_MAX_STEPS, as the reference predicts."""
    fits, over = (STEP_BUDGET - 4) // 4, (STEP_BUDGET - 4) // 4 + 1
    cases = [_blob(_loop(fits)), _blob(_loop(over)), _blob("L:\njmp L")]
    rows = _run(harness["vm_default"], tmp_path, [(STUB, blob) for blob in cases])
    assert [_rc(row) for row in rows] == [7, C_FAULT, C_FAULT]
    assert [_ref(blob) for blob in cases] == [7, C_FAULT, C_FAULT]


def test_native_lifted_functions_have_no_step_budget(harness, tmp_path) -> None:
    """RT-42: a legitimate 1,200,000-iteration loop (4.8 million
    instructions) completes in the lifted context, as it does natively; only
    the stub's own programs are budgeted."""
    blob = _blob(_loop(1_200_000))
    rows = _run(harness["vm_default"], tmp_path, [(X64, blob), (STUB, blob)])
    assert [_rc(row) for row in rows] == [7, C_FAULT]
    assert _ref(blob, max_steps=None) == 7 and _ref(blob) == C_FAULT


@pytest.mark.parametrize("entry", [STUB, X64])
def test_native_halt_status_is_never_truncated(harness, tmp_path, entry: int) -> None:
    """RT-56: (int)2^32 used to read as success and (int)0x80000000 as a
    negative status."""
    values = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 32, (1 << 64) - 1]
    rows = _run(harness["vm_default"], tmp_path,
                [(entry, _blob(_halt(value))) for value in values])
    # (1 is DVM_X64_HALT_ABORT in the lifted context: returned as is, like
    # any status other than the #DE codes 2 and 3, which this list avoids.)
    want = [0, 1, 0x7FFFFFFF, C_FAULT, C_FAULT, C_FAULT, C_FAULT]
    assert [_rc(row) for row in rows] == want
    assert [_ref(_blob(_halt(value))) for value in values] == want


@pytest.mark.parametrize("entry", [STUB, X64])
def test_native_and_reference_agree_on_an_untaken_out_of_range_branch(
        harness, tmp_path, entry: int) -> None:
    """RT-57 item 1 (T7): C returned -1 while the reference returned 5."""
    cases = [_untaken_oob("jz", 1), _untaken_oob("jnz", 0)]
    rows = _run(harness["vm_default"], tmp_path, [(entry, blob) for blob in cases])
    assert [_rc(row) for row in rows] == [C_FAULT, C_FAULT]
    assert [_ref(blob) for blob in cases] == [C_FAULT, C_FAULT]


def _reserved_cases() -> list[bytes]:
    cases = []
    for mnemonic in RESERVED:
        width = daedalus_asm.OPCODES[mnemonic][1]
        cases.append(_blob(f"{mnemonic}{' 1' if width else ''}\npush_imm8 0\nhalt"))
    # T8: a raise and a continue used to run and return 0.
    cases.append(_blob("fault_raise 1\nfault_continue\npush_imm8 0\nhalt"))
    return cases


def _dispatch_case(table_offset: int) -> bytes:
    """T3/T4: a pending fault and a handler table whose offset sits in local 0."""
    return _blob(f"""
        local_addr 0
        push_imm32 0x{table_offset:X}
        store32
        fault_raise 0x1234
        fault_handler_dispatch 0
        push_imm8 7
        halt
    """)


@pytest.mark.parametrize("entry", [STUB, X64])
def test_native_reserved_opcodes_fault_in_every_context(harness, tmp_path,
                                                        entry: int) -> None:
    """RT-43: 0xA0-0xA9 and 0xB1 are "RESERVED, NOT DISPATCHED"; they used to
    run, and the 32-bit wrap in fault_handler_dispatch crashed the process."""
    cases = _reserved_cases() + [_dispatch_case(v) for v in
                                 (0xFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFFF, 0x3F9)]
    rows = _run(harness["vm_default"], tmp_path, [(entry, blob) for blob in cases])
    assert [_rc(row) for row in rows] == [C_FAULT] * len(cases)
    assert [_ref(blob) for blob in cases] == [C_FAULT] * len(cases)


def test_native_tier2_scaffolding_bound_does_not_wrap(harness, tmp_path) -> None:
    """RT-43: compiled in for development (DVM_TIER2_FAULT_OPS), the
    handler-table walk refuses a wrapping offset cleanly instead of reading
    ~4 GiB past the locals; an in-range table still works."""
    cases = [_dispatch_case(v) for v in (0xFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFFF, 0x3F9,
                                         0x3F8, 0x100)]
    rows = _run(harness["vm_tier2"], tmp_path, [(X64, blob) for blob in cases])
    # 0x3F8: the last in-range entry reads zeroes (the sentinel): no handler,
    # fall through to HALT 7. 0x100: likewise, inside the GPR frame's spare
    # locals. Everything else is refused before any read.
    assert [_rc(row) for row in rows] == [C_FAULT, C_FAULT, C_FAULT, C_FAULT, 7, 7]


def _native_probe(mnemonic: str, entry: int) -> bytes:
    """Aim a raw-memory native or n_call_ptr at the harness probe buffer:
    args[0] in the stub context, guest RCX in the lifted one."""
    pointer = "push_arg 0" if entry == STUB else "local_addr 8\nload64"
    if mnemonic == "n_zero_mem":
        body = f"{pointer}\npush_imm8 16\nn_zero_mem"
    elif mnemonic == "n_xor_const":
        body = f"{pointer}\npush_imm8 16\npush_imm8 0xFF\nn_xor_const"
    elif mnemonic == "n_copy_mem":
        body = f"{pointer}\n{pointer}\npush_imm8 8\nadd\npush_imm8 8\nn_copy_mem"
    else:   # n_call_ptr: argc 0, target = the probe address (never jumped to)
        body = f"push_imm8 0\n{pointer}\nn_call_ptr\npop"
    return _blob(body + "\npush_imm8 0\nhalt")


@pytest.mark.parametrize("mnemonic", ["n_zero_mem", "n_xor_const", "n_copy_mem",
                                      "n_call_ptr"])
def test_native_lifted_context_cannot_reach_raw_memory_natives(
        harness, tmp_path, mnemonic: str) -> None:
    """RT-21 part 2: the same native runs in the stub context and is refused,
    before touching memory or calling anything, in the lifted context."""
    rows = _run(harness["vm_default"], tmp_path,
                [(STUB, _native_probe(mnemonic, STUB)), (X64, _native_probe(mnemonic, X64))])
    stub, x64 = rows
    if mnemonic == "n_call_ptr":
        assert stub == ("RC", "0", "PROBE", "1", "CALLS", "1")
    elif mnemonic == "n_copy_mem":     # copies the probe onto itself: unchanged
        assert stub[:2] == ("RC", "0")
    else:
        assert stub == ("RC", "0", "PROBE", "0", "CALLS", "0")
    assert x64 == ("RC", "-1", "PROBE", "1", "CALLS", "0")
    with pytest.raises(DaedalusError, match="not allowed"):
        code = _code(_native_probe(mnemonic, X64))[0]
        RefVM(code, b"", context="x64", masks=MASKS).run()


@pytest.mark.parametrize("mnemonic", ["xadd64", "f64add", "udiv128", "cpuid", "store128"])
def test_native_stub_context_refuses_lifter_only_opcodes(harness, tmp_path,
                                                         mnemonic: str) -> None:
    """The stub's own programs get no lifter-only opcode (operands are
    supplied so the opcode itself would otherwise run)."""
    operands = {"xadd64": "push_arg 0\npush_imm8 1", "f64add": "push_imm8 0\npush_imm8 0",
                "udiv128": "push_imm8 0\npush_imm8 0\npush_imm8 1",
                "cpuid": "push_imm8 0\npush_imm8 0",
                "store128": "push_arg 0\npush_imm8 0\npush_imm8 0"}[mnemonic]
    blob = _blob(f"{operands}\n{mnemonic}\npush_imm8 0\nhalt")
    rows = _run(harness["vm_default"], tmp_path, [(STUB, blob)])
    assert _rc(rows[0]) == C_FAULT and rows[0][3] == "1"
    assert _ref(blob, context="stub") == C_FAULT


def test_native_allowlists_equal_the_reference(harness) -> None:
    ran = subprocess.run([str(harness["vm_default"]), "--allowlist"],
                         capture_output=True, text=True, check=False, timeout=60)
    assert ran.returncode == 0, "interpreter has no per-context allowlist"
    c_stub, c_x64 = set(), set()
    for line in ran.stdout.splitlines():
        op, stub, x64 = (int(field) for field in line.split())
        if stub:
            c_stub.add(op)
        if x64:
            c_x64.add(op)
    assert c_stub == daedalus_ref.OPCODE_ALLOWLISTS["stub"]
    assert c_x64 == daedalus_ref.OPCODE_ALLOWLISTS["x64"]
