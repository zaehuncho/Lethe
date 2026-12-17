"""Native proof for the SSE2 scalar-double (f64) opcodes in the shipping VM.

The C interpreter runs the host CPU's own instruction for each f64 opcode
(stub/src/daedalus_fp64.asm) under the thread's live MXCSR. Here the real
interpreter is linked and driven on the live CPU:

* every f64 opcode over the whole corpus of tests/fp64_corpus.py, under every
  initial MXCSR, must return the value and final MXCSR the bare instruction
  returns on this CPU (tests/fp64_hardware.py) -- which the suite separately
  holds equal to the recording and to the reference model;
* a sample of the corpus runs again through the rolling decoder, and through
  the authenticated paged runtime with shuffled opcodes, with the f64 opcode
  placed so its fetch window crosses a page boundary and a page has to be
  authenticated and decrypted right before the instruction executes;
* linked without the MASM leaves, every f64 opcode terminates the process
  rather than computing anything in C;
* every f64 opcode on an operand stack that is too shallow stops the run, in
  all three decoders, without reading or writing a slot, without touching the
  words below the stack and without executing the host instruction;
* whole lifted functions run through the generated shim and the bridge and
  must equal the native original in XMM0, RAX, the complete final MXCSR and
  XMM6-XMM15, over an operand matrix and every kind of MXCSR mode, including
  across native call-outs that raise status flags and change the rounding mode;
  one of them branches around each compare, so integer SF/OF are live into
  COMISD/UCOMISD and the flags after the join must be the CPU's on both paths;
  another reads every memory form from the last bytes of a page that is
  followed by an inaccessible one, where a load wider than the operand faults;
* with an SSE exception unmasked, the fault raised inside the interpreter is
  presented exactly as the original instruction raises it: status code, both
  exception parameters, address, RIP, every GPR, XMM0-XMM15 (pre-instruction
  values), CONTEXT.MxCsr, the live MXCSR in the handler and after unwinding;
* a handler that masks the exception in the CONTEXT and continues gets the
  instruction retried, repeatedly; one that also changes a guest register
  fails fast instead of diverging.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
from array import array
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import daedalus_fp as fp  # noqa: E402
import daedalus_rolling  # noqa: E402
import fp64_corpus as corpus  # noqa: E402
import fp64_hardware as hardware  # noqa: E402
import shuffle_opcodes  # noqa: E402
import value_masks  # noqa: E402
import test_lifter_native_callout_runtime as base  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter  # noqa: E402
from iced_x86 import Decoder, Mnemonic  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.name != "nt", reason="the production VM bridge is Win64-only")

SRC = ROOT / "stub/src"
MASTER_KEY = bytes(range(32))
PROGRAM_ID = bytes.fromhex("f64f64f64f64f64f0123456789abcdef")
PAGE_SALT = bytes.fromhex("00112233445566778899aabbccddeeff")
ROLLING_SEED = bytes.fromhex("00112233445566778899aabbccddeeff")
SHUFFLE_SEED = bytes.fromhex("5ca1ab1e" * 8)
PAGE_SIZE = 256

_HARNESS_PRELUDE = r"""
#define _CRT_SECURE_NO_WARNINGS
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include "daedalus_vm.h"

uint64_t daedalus_trampoline_call(void *func, int argc, const uint64_t *argv)
{ (void)func; (void)argc; (void)argv; return 0; }

#ifdef FP_PAGED
#include "key_scatter.h"
#else
int crypto_sha256(const void *data, size_t len, uint8_t out[32])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;
    if (len > 0xFFFFFFFFu)
        return 1;
    status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status >= 0)
        status = BCryptHash(algorithm, NULL, 0, (PUCHAR)data,
                            (ULONG)len, out, 32);
    if (algorithm)
        BCryptCloseAlgorithmProvider(algorithm, 0);
    return status < 0;
}
int crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len)
{
    (void)ikm; (void)ikm_len; (void)salt; (void)salt_len;
    (void)info; (void)info_len; (void)out; (void)out_len;
    return 1;
}
int key_scatter_init(uint8_t key[32]) { (void)key; return 1; }
#endif

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    uint8_t *buffer;
    long length;
    if (!file)
        return NULL;
    fseek(file, 0, SEEK_END);
    length = ftell(file);
    fseek(file, 0, SEEK_SET);
    buffer = (uint8_t *)malloc(length > 0 ? (size_t)length : 1);
    if (!buffer || fread(buffer, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        return NULL;
    }
    fclose(file);
    *size = (size_t)length;
    return buffer;
}

static int hex_bytes(const char *hex, uint8_t *out, size_t count)
{
    size_t i;
    if (strlen(hex) != count * 2)
        return 0;
    for (i = 0; i < count; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1)
            return 0;
        out[i] = (uint8_t)byte;
    }
    return 1;
}
"""

_VECTOR_HARNESS = _HARNESS_PRELUDE + r"""
/* argv: program, cases (u64 a, b, mxcsr), out (u64 value, mxcsr)
 *       [paged: master key hex, program id hex] */
int main(int argc, char **argv)
{
    size_t program_size = 0, input_size = 0, count, i;
    uint8_t *program, *raw;
    const uint64_t *cases;
    uint64_t *out;
    FILE *file;
    int failures = 0;
#ifdef FP_PAGED
    uint8_t key[32], program_id[16];
    if (argc != 6 || !hex_bytes(argv[4], key, 32) ||
            !hex_bytes(argv[5], program_id, 16) || key_scatter_init(key) != 0)
        return 2;
#else
    if (argc != 4)
        return 2;
#endif
    program = read_file(argv[1], &program_size);
    raw = read_file(argv[2], &input_size);
    if (!program || !raw || input_size % 24 != 0)
        return 3;
    cases = (const uint64_t *)raw;
    count = input_size / 24;
    out = (uint64_t *)calloc(count ? count : 1, 16);
    if (!out)
        return 4;
    for (i = 0; i < count; i++) {
        DaedalusX64Context context;
        unsigned int mxcsr;
        int rc;
        memset(&context, 0, sizeof(context));
        context.gpr[DVM_X64_RCX] = cases[3 * i];
        context.gpr[DVM_X64_RDX] = cases[3 * i + 1];
        context.gpr[DVM_X64_RAX] = UINT64_C(0xBAD0BAD0BAD0BAD0);
        context.rflags = UINT64_C(0x202);
        /* Nothing between these two MXCSR accesses but the interpreter. */
        _mm_setcsr((unsigned int)cases[3 * i + 2]);
#ifdef FP_PAGED
        rc = daedalus_vm_exec_x64_paged(
            program, (uint32_t)program_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000));
#else
        rc = daedalus_vm_exec_x64(
            program, (uint32_t)program_size, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000));
#endif
        mxcsr = _mm_getcsr();
        _mm_setcsr(0x1F80);
        if (rc != 0) {
            failures++;
            out[2 * i] = UINT64_C(0xFA11FA11FA11FA11);
            out[2 * i + 1] = UINT64_C(0xFFFFFFFF);
            continue;
        }
        out[2 * i] = context.gpr[DVM_X64_RAX];
        out[2 * i + 1] = mxcsr;
    }
    file = fopen(argv[3], "wb");
    if (!file || fwrite(out, 16, count, file) != count)
        return 5;
    fclose(file);
    return failures ? 6 : 0;
}
"""

# The f64 opcodes read their operands in place instead of going through
# dvm_pop, so each group carries its own depth check. The interpreter is
# compiled into this harness to run dvm_run on a VM it can look inside.
_UNDERFLOW_HARNESS = _HARNESS_PRELUDE + r"""
#include "daedalus_vm.c"

#define BELOW_WORDS 4
#define SHOWN_SLOTS 4
#define OUT_WORDS 15
/* Distinct signalling NaNs: an f64 opcode that consumed one raises a status
 * flag and writes a different word back. */
#define BELOW_PATTERN UINT64_C(0x7FF0000000000B00)
#define STACK_PATTERN UINT64_C(0x7FF00000000005A0)

typedef struct {
    uint64_t below[BELOW_WORDS];   /* where stack[-4] .. stack[-1] would be */
    DaedalusVM vm;
} Box;
typedef char box_layout[(offsetof(DaedalusVM, stack) == 0 &&
                         offsetof(Box, vm) == BELOW_WORDS * 8) ? 1 : -1];
static Box box;

/* argv: cases (u32 size, program)..., out [paged: master key hex, program id hex]
 * out per case: dvm_run's result, sp, pc, MXCSR, below[0..3], stack[0..3],
 *   every other slot untouched, the public entry's result, its context
 *   untouched. */
int main(int argc, char **argv)
{
    size_t input_size = 0, offset = 0, i;
    uint8_t *raw;
    FILE *file;
#ifdef FP_PAGED
    uint8_t key[32], program_id[16];
    if (argc != 5 || !hex_bytes(argv[3], key, 32) ||
            !hex_bytes(argv[4], program_id, 16) || key_scatter_init(key) != 0)
        return 2;
#else
    if (argc != 3)
        return 2;
#endif
    raw = read_file(argv[1], &input_size);
    file = fopen(argv[2], "wb");
    if (!raw || !file)
        return 3;
    while (offset < input_size) {
        const uint8_t *image_base = (const uint8_t *)(uintptr_t)UINT64_C(0x180000000);
        DaedalusX64Context context, before;
        uint64_t row[OUT_WORDS];
        const uint8_t *program;
        uint32_t size;
        int rc;
        if (input_size - offset < 4)
            return 4;
        memcpy(&size, raw + offset, 4);
        if (size > input_size - offset - 4)
            return 4;
        program = raw + offset + 4;
        offset += 4 + (size_t)size;

#ifdef FP_PAGED
        if (dvm_prepare_paged(&box.vm, program, size, program_id) != 0)
            return 5;
#else
        if (dvm_prepare(&box.vm, program, size, NULL, 0) != 0)
            return 5;
#endif
        for (i = 0; i < BELOW_WORDS; i++)
            box.below[i] = BELOW_PATTERN + i;
        for (i = 0; i < DVM_STACK_SIZE; i++)
            box.vm.stack[i] = STACK_PATTERN + i;
        _mm_setcsr(0x1F80);
        rc = dvm_run(&box.vm);
        row[3] = _mm_getcsr();
        _mm_setcsr(0x1F80);
        row[0] = (uint64_t)(int64_t)rc;
        row[1] = (uint64_t)(int64_t)box.vm.sp;
        row[2] = box.vm.pc;
        for (i = 0; i < BELOW_WORDS; i++)
            row[4 + i] = box.below[i];
        for (i = 0; i < SHOWN_SLOTS; i++)
            row[8 + i] = box.vm.stack[i];
        row[12] = 1;
        for (i = SHOWN_SLOTS; i < DVM_STACK_SIZE; i++)
            if (box.vm.stack[i] != STACK_PATTERN + i)
                row[12] = 0;
        dvm_state_wipe(&box.vm);

        /* The same program through the entry point the bridge calls. */
        memset(&context, 0, sizeof(context));
        for (i = 0; i < 16; i++)
            context.gpr[i] = UINT64_C(0x6770000000000000) + i;
        context.rflags = UINT64_C(0x202);
        before = context;
#ifdef FP_PAGED
        rc = daedalus_vm_exec_x64_paged(program, size, program_id, &context, image_base);
#else
        rc = daedalus_vm_exec_x64(program, size, &context, image_base);
#endif
        _mm_setcsr(0x1F80);
        row[13] = (uint64_t)(int64_t)rc;
        row[14] = memcmp(&context, &before, sizeof(context)) == 0;
        if (fwrite(row, 8, OUT_WORDS, file) != OUT_WORDS)
            return 6;
    }
    fclose(file);
    return 0;
}
"""


def _toolchain() -> bool:
    return bool(shutil.which("cmake")) and base._visual_studio_available()


def _vector_source(mnemonic: str, *, pad_to: int | None = None) -> str:
    """RAX = opcode(RCX, RDX) (binary) or opcode(RDX) (unary), then HALT 0.
    With `pad_to`, NOPs place the f64 opcode at that plaintext offset."""
    lines = [".code", "local_addr 0"]
    if mnemonic in fp.BINARY_OPCODES:
        lines += ["local_addr 8", "load64"]
    lines += ["local_addr 16", "load64"]
    if pad_to is not None:
        used = len(daedalus_asm.assemble("\n".join(lines) + "\n"))
        assert used <= pad_to
        lines += ["nop"] * (pad_to - used)
    lines += [mnemonic, "nop", "nop", "nop", "nop", "nop", "nop", "nop",
              "store64", "push_imm8 0", "halt"]
    return "\n".join(lines) + "\n"


def _shuffled_masks() -> dict:
    """The per-build operand wire masks of the same shuffle seed (the paged
    harness compiles DVM_SHUFFLED, so its interpreter decodes them)."""
    return shuffle_opcodes.generate_shuffle(SHUFFLE_SEED)["operand_masks"]


def _shuffled_vmask() -> dict:
    """The operand-stack value encoding of the same shuffle seed: under
    DVM_SHUFFLED the paged harness stores every resident slot as
    rotl64(v, rot) ^ mask64, so the raw words it dumps are encoded."""
    return shuffle_opcodes.generate_shuffle(SHUFFLE_SEED)["value_mask"]


def _shuffled_table() -> dict:
    """The per-build opcode table the paged harness is compiled against."""
    result = shuffle_opcodes.generate_shuffle(SHUFFLE_SEED)
    assert not shuffle_opcodes.verify_shuffle(result)
    return {
        name: (result["real_map"][name], width, kind)
        for name, (_byte, width, kind) in shuffle_opcodes.CANONICAL_OPCODES.items()
    }


def _generate_shuffled_headers(generated: Path) -> None:
    """Mint the opcode permutation and re-assemble the stub's own programs
    against it, exactly as stub/CMakeLists.txt does for a shuffled build."""
    daedalus = ROOT / "daedalus"
    for command in (
        [sys.executable, str(daedalus / "shuffle_opcodes.py"), "generate",
         "--seed", SHUFFLE_SEED.hex(),
         "--c-header", str(generated / "daedalus_opcodes_shuffled.h"),
         "--py-dict", str(generated / "daedalus_opcodes_shuffled.py")],
        [sys.executable, str(daedalus / "generate_programs.py"),
         "--shuffled-map", str(generated / "daedalus_opcodes_shuffled.py"),
         "--programs-dir", str(daedalus / "programs"),
         "--output", str(generated / "daedalus_programs_shuffled.h")],
    ):
        ran = subprocess.run(command, capture_output=True, text=True, check=False)
        assert ran.returncode == 0, ran.stdout + ran.stderr


@pytest.fixture(scope="module")
def vector_build(tmp_path_factory) -> Path:
    if not _toolchain():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("fp-vectors")
    (work / "vectors.c").write_text(_VECTOR_HARNESS, encoding="utf-8")
    (work / "underflow.c").write_text(_UNDERFLOW_HARNESS, encoding="utf-8")
    generated = work / "generated"
    generated.mkdir()
    _generate_shuffled_headers(generated)
    vm, fp64 = (SRC / "daedalus_vm.c").as_posix(), (SRC / "daedalus_fp64.asm").as_posix()
    (work / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_dvm_fp_vectors C ASM_MASM)
add_executable(vec_plain vectors.c "{vm}" "{fp64}")
add_executable(vec_rolling vectors.c "{vm}" "{fp64}"
    "{(SRC / 'daedalus_rolling.c').as_posix()}")
target_compile_definitions(vec_rolling PRIVATE DVM_ROLLING)
add_executable(vec_paged vectors.c "{vm}" "{fp64}"
    "{(SRC / 'bytecode_pages.c').as_posix()}" "{(SRC / 'crypto.c').as_posix()}"
    "{(SRC / 'key_scatter.c').as_posix()}" "{(SRC / 'markers.c').as_posix()}")
target_compile_definitions(vec_paged PRIVATE DVM_PAGED_RUNTIME DVM_SHUFFLED FP_PAGED)
target_include_directories(vec_paged PRIVATE "{generated.as_posix()}")
add_executable(vec_no_leaves vectors.c "{vm}")
add_executable(underflow_plain underflow.c "{fp64}")
add_executable(underflow_rolling underflow.c "{fp64}"
    "{(SRC / 'daedalus_rolling.c').as_posix()}")
target_compile_definitions(underflow_rolling PRIVATE DVM_ROLLING)
add_executable(underflow_paged underflow.c "{fp64}"
    "{(SRC / 'bytecode_pages.c').as_posix()}" "{(SRC / 'crypto.c').as_posix()}"
    "{(SRC / 'key_scatter.c').as_posix()}" "{(SRC / 'markers.c').as_posix()}")
target_compile_definitions(underflow_paged PRIVATE DVM_PAGED_RUNTIME DVM_SHUFFLED FP_PAGED)
target_include_directories(underflow_paged PRIVATE "{generated.as_posix()}")
foreach(target vec_plain vec_rolling vec_paged vec_no_leaves
        underflow_plain underflow_rolling underflow_paged)
    target_include_directories(${{target}} PRIVATE "{SRC.as_posix()}")
    target_compile_definitions(${{target}} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(${{target}} PRIVATE
        $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX>)
    target_link_libraries(${{target}} PRIVATE bcrypt)
endforeach()
""", encoding="utf-8")
    build = work / "build"
    configured = subprocess.run(
        ["cmake", "-S", str(work), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        capture_output=True, text=True, check=False)
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True, text=True, check=False)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    return build / "Release"


def _as_stream(x86_op: str, raw: bytes) -> array:
    """The harness's (value, mxcsr) pairs in the corpus stream layout."""
    pairs = array("Q")
    pairs.frombytes(raw)
    out = array("Q")
    for index in range(0, len(pairs), 2):
        value, mxcsr = pairs[index], pairs[index + 1]
        if x86_op in corpus.COMPARES:
            out.extend((0, mxcsr | (value << 32)))
        else:
            out.extend((value, mxcsr | (corpus.EFLAGS_MASK << 32)))
    return out


def _run_vectors(executable: Path, work: Path, x86_op: str, program: bytes,
                 inputs: array, extra: list[str]) -> None:
    program_path = work / f"{executable.stem}-{x86_op}.program"
    input_path = work / f"{executable.stem}-{x86_op}.in"
    output_path = work / f"{executable.stem}-{x86_op}.out"
    program_path.write_bytes(program)
    input_path.write_bytes(inputs.tobytes())
    ran = subprocess.run(
        [str(executable), str(program_path), str(input_path), str(output_path),
         *extra], check=False, timeout=300)
    assert ran.returncode == 0, (
        f"{executable.name} {x86_op}: harness returned {ran.returncode}")
    virtual = _as_stream(x86_op, output_path.read_bytes())
    native = hardware.run_array(x86_op, inputs)
    if virtual != native:
        for index in range(0, len(native), 2):
            if (virtual[index], virtual[index + 1]) != (native[index], native[index + 1]):
                a, b, mxcsr = inputs[index // 2 * 3:index // 2 * 3 + 3]
                pytest.fail(
                    f"{executable.name} {x86_op} a=0x{a:016X} b=0x{b:016X} "
                    f"mxcsr=0x{mxcsr:04X}: VM value=0x{virtual[index]:016X} "
                    f"state=0x{virtual[index + 1]:X}, CPU value=0x{native[index]:016X} "
                    f"state=0x{native[index + 1]:X}")


def _sample(x86_op: str, step: int) -> array:
    """Every `step`-th corpus case plus every named vector of the opcode."""
    out = array("Q")
    for index, (a, b, mxcsr) in enumerate(corpus.cases(x86_op)):
        if index % step == 0:
            out.extend((a, b, mxcsr))
    for op, a, b, mxcsr in corpus.NAMED.values():
        if op == x86_op:
            out.extend((a, b, mxcsr))
    return out


@pytest.mark.parametrize("x86_op", sorted(fp.X86_TO_VM))
def test_f64_opcode_matches_the_cpu_over_the_whole_corpus(
        vector_build: Path, tmp_path: Path, x86_op: str) -> None:
    program = daedalus_asm.assemble(_vector_source(fp.X86_TO_VM[x86_op]))
    _run_vectors(vector_build / "vec_plain.exe", tmp_path, x86_op, program,
                 corpus.input_array(x86_op), [])


@pytest.mark.parametrize("x86_op", sorted(fp.X86_TO_VM))
def test_f64_opcode_decodes_through_the_rolling_container(
        vector_build: Path, tmp_path: Path, x86_op: str) -> None:
    blob = daedalus_asm.assemble(_vector_source(fp.X86_TO_VM[x86_op]))
    rolling = daedalus_rolling.pack_rolling_blob(blob, ROLLING_SEED)
    _run_vectors(vector_build / "vec_rolling.exe", tmp_path, x86_op, rolling,
                 _sample(x86_op, 13), [])


@pytest.mark.parametrize("x86_op", sorted(fp.X86_TO_VM))
def test_f64_opcode_survives_a_page_miss_in_the_shuffled_paged_runtime(
        vector_build: Path, tmp_path: Path, x86_op: str) -> None:
    from packer import bytecode_pages

    table = _shuffled_table()
    # The opcode sits 6 bytes before the end of page 0, so its 9-byte fetch
    # window crosses into page 1: that page is authenticated and decrypted
    # (key reconstruction under the SRW lock, then the cipher) immediately
    # before the host instruction runs, and MXCSR has to come through intact.
    opcode_offset = PAGE_SIZE - 6
    source = _vector_source(fp.X86_TO_VM[x86_op], pad_to=opcode_offset)
    program = daedalus_asm.assemble(source, opcodes=table, masks=_shuffled_masks())
    wire = table[fp.X86_TO_VM[x86_op]][0]
    assert program[opcode_offset] == wire and len(program) > PAGE_SIZE
    envelope = bytecode_pages.seal_program(
        program, MASTER_KEY, program_id=PROGRAM_ID, page_size=PAGE_SIZE,
        salt=PAGE_SALT)
    _run_vectors(vector_build / "vec_paged.exe", tmp_path, x86_op, envelope,
                 _sample(x86_op, 97), [MASTER_KEY.hex(), PROGRAM_ID.hex()])


def test_f64_opcodes_fail_fast_when_the_masm_leaves_are_not_linked(
        vector_build: Path, tmp_path: Path) -> None:
    """daedalus_vm.c has no C implementation of the f64 opcodes. Linked
    without daedalus_fp64.asm, every leaf resolves to dvm_fp64_unavailable,
    and executing an f64 opcode must end the process (__fastfail:
    STATUS_STACK_BUFFER_OVERRUN) instead of returning some value. The stub
    itself is held to linking the real leaves by tools/stub_mxcsr_audit.py."""
    executable = vector_build / "vec_no_leaves.exe"
    inputs = array("Q", (corpus.ONE, corpus.d(3.0), 0x1F80))
    input_path = tmp_path / "one.in"
    input_path.write_bytes(inputs.tobytes())

    def run(mnemonic: str) -> tuple[int, Path]:
        program_path = tmp_path / f"{mnemonic}.program"
        output_path = tmp_path / f"{mnemonic}.out"
        program_path.write_bytes(daedalus_asm.assemble(_vector_source(mnemonic)))
        ran = subprocess.run(
            [str(executable), str(program_path), str(input_path), str(output_path)],
            check=False, timeout=60)
        return ran.returncode & 0xFFFFFFFF, output_path

    # The interpreter itself works in this build: the same program around a NOP.
    code, output_path = run("nop")
    assert code == 0
    assert array("Q", output_path.read_bytes()) == array("Q", (corpus.d(3.0), 0x1F80))
    for mnemonic in sorted(fp.OPCODES):
        code, output_path = run(mnemonic)
        assert code == 0xC0000409, f"{mnemonic} returned {code:#x} without the leaves"
        assert not output_path.exists()


_UNDERFLOW_OPERANDS = (corpus.ONE, corpus.d(3.0))
_BELOW_PATTERN, _STACK_PATTERN = 0x7FF0000000000B00, 0x7FF00000000005A0
_FAILED = (1 << 64) - 1                     # the interpreter's -1


def _underflow_cases() -> list[tuple[str, int, int]]:
    """(mnemonic, operands on the stack, operands the opcode needs): every
    depth that is too shallow, and the exact depth as a control."""
    return [(mnemonic, depth, need)
            for mnemonic in sorted(fp.OPCODES)
            for need in [2 if mnemonic in fp.BINARY_OPCODES else 1]
            for depth in range(need + 1)]


def _underflow_source(mnemonic: str, depth: int) -> str:
    operands = _UNDERFLOW_OPERANDS[len(_UNDERFLOW_OPERANDS) - depth:]
    return "\n".join([".code", *[f"push_imm64 0x{value:016X}" for value in operands],
                      mnemonic, "push_imm8 0", "halt"]) + "\n"


@pytest.mark.parametrize("container", ["plain", "rolling", "paged"])
def test_f64_opcode_on_a_short_stack_fails_and_touches_nothing(
        vector_build: Path, tmp_path: Path, container: str) -> None:
    """Lifted code never underflows, but the bytecode is input: an f64 opcode
    with too few operands must stop the run before it reads a slot, calls the
    host instruction or writes a result. The VM sits between known words, so
    a read or write below the stack is visible; the same program with enough
    operands runs, which shows the failure is the depth check's."""
    from packer import bytecode_pages

    cases = _underflow_cases()
    assert {mnemonic for mnemonic, _depth, _need in cases} == fp.OPCODES
    assert len(cases) == 8 * 3 + 6 * 2
    table = _shuffled_table() if container == "paged" else None
    extra = [MASTER_KEY.hex(), PROGRAM_ID.hex()] if container == "paged" else []
    bundle = bytearray()
    for mnemonic, depth, _need in cases:
        source = _underflow_source(mnemonic, depth)
        plain = daedalus_asm.assemble(source)
        # no data section: the opcode's pc is one PUSH_IMM64 per operand
        assert plain[:2] == b"\0\0"
        assert plain[2 + 9 * depth] == daedalus_asm.OPCODES[mnemonic][0]
        if container == "rolling":
            program = daedalus_rolling.pack_rolling_blob(plain, ROLLING_SEED)
        elif container == "paged":
            program = bytecode_pages.seal_program(
                daedalus_asm.assemble(source, opcodes=table,
                                      masks=_shuffled_masks()), MASTER_KEY,
                program_id=PROGRAM_ID, page_size=PAGE_SIZE, salt=PAGE_SALT)
        else:
            program = plain
        bundle += struct.pack("<I", len(program)) + program
    input_path, output_path = tmp_path / "underflow.in", tmp_path / "underflow.out"
    input_path.write_bytes(bundle)
    ran = subprocess.run(
        [str(vector_build / f"underflow_{container}.exe"), str(input_path),
         str(output_path), *extra], check=False, timeout=300)
    assert ran.returncode == 0, f"underflow harness returned {ran.returncode}"
    rows = array("Q")
    rows.frombytes(output_path.read_bytes())
    assert len(rows) == 15 * len(cases)

    below = [_BELOW_PATTERN + index for index in range(4)]
    fresh = [_STACK_PATTERN + index for index in range(4)]
    # The paged harness compiles DVM_SHUFFLED: every resident operand-stack
    # slot is stored rotl64-encoded (Decision 4 encoded guest values), so the
    # raw s0..s3 words it dumps are enc(plaintext) -- decode-side expectation,
    # not plaintext. The plain/rolling harnesses compile the identity
    # encoding, so enc() folds to a no-op there.
    vmask = _shuffled_vmask() if container == "paged" else None
    enc = lambda v: value_masks.value_encode(v, vmask)  # noqa: E731
    for index, (mnemonic, depth, need) in enumerate(cases):
        row = dict(zip(
            ("rc", "sp", "pc", "mxcsr", "b0", "b1", "b2", "b3", "s0", "s1", "s2",
             "s3", "rest untouched", "entry rc", "context untouched"),
            rows[15 * index:15 * index + 15]))
        seen = {key: f"0x{value:X}" for key, value in row.items()}
        operands = list(_UNDERFLOW_OPERANDS[len(_UNDERFLOW_OPERANDS) - depth:])
        if depth < need:
            expected = [_FAILED, depth, 9 * depth, 0x1F80, *below,
                        *[enc(o) for o in operands], *fresh[depth:],
                        1, _FAILED, 1]
        else:
            a, b = ([0] + operands)[-2:]
            value, flags = fp.compute(fp.VM_TO_X86[mnemonic], a, b, 0x1F80)
            # result, then the exit code HALT popped; pc rests on the HALT
            expected = [0, 1, 9 * depth + 3, 0x1F80 | flags, *below,
                        enc(value), enc(0), *fresh[2:], 1, 0,
                        row["context untouched"]]
        assert list(row.values()) == expected, (
            f"{container} {mnemonic} with {depth} of {need} operands: {seen}")


# ===========================================================================
# Whole functions through the generated shim, the bridge and the interpreter
# ===========================================================================
#
# Each original function is real x64 in the harness with its own unwind data
# (and, for the fault cases, its own language handler). It runs natively and
# as shim -> bridge -> VM, called by one MASM probe that loads the operands
# and the requested MXCSR, so both runs start from identical register state.

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
LIFT_BASE = base.LIFT_BASE
_FP_MNEMONICS = {
    Mnemonic.ADDSD, Mnemonic.SUBSD, Mnemonic.MULSD, Mnemonic.DIVSD,
    Mnemonic.MAXSD, Mnemonic.MINSD, Mnemonic.SQRTSD, Mnemonic.COMISD,
    Mnemonic.UCOMISD, Mnemonic.CVTSI2SD, Mnemonic.CVTTSD2SI, Mnemonic.SQRTPD,
    Mnemonic.CVTSS2SD,
}


def _tail(index: int) -> str:
    """A RIP-relative reference to 8-byte tail slot `index` placed after the
    function's code: a pointer for `call qword ptr`, or a constant operand."""
    return f"%%T{index}%%"


def _assemble_with_tail(source: str) -> tuple[bytes, int]:
    """Assemble at LIFT_BASE, aiming every %%Tn%% operand at tail slot n
    (8-aligned after the code). Returns (code, tail offset)."""
    order = [int(n) for n in re.findall(r"%%T(\d+)%%", source)]
    draft, _ = _KS.asm(re.sub(r"%%T\d+%%", "[rip + 0x100]", source), addr=LIFT_BASE)
    code = bytearray(draft)
    tail_offset = (len(code) + 7) & ~7
    relative = [ins for ins in Decoder(64, bytes(code), ip=LIFT_BASE)
                if ins.is_ip_rel_memory_operand]
    assert len(relative) == len(order)
    for ins, slot in zip(relative, order):
        # None of these forms carries an immediate: disp32 ends the instruction.
        target = LIFT_BASE + tail_offset + 8 * slot
        position = ins.ip - LIFT_BASE + ins.len - 4
        code[position:position + 4] = struct.pack("<i", target - (ins.ip + ins.len))
    for ins, slot in zip(
            [i for i in Decoder(64, bytes(code), ip=LIFT_BASE) if i.is_ip_rel_memory_operand],
            order):
        assert ins.memory_displacement == LIFT_BASE + tail_offset + 8 * slot
    return bytes(code), tail_offset


def _masm(name: str, code: bytes, tail_offset: int, tail, handler: str | None) -> str:
    """The function as a MASM PROC FRAME followed by its tail slots: a symbol
    name becomes a pointer, an int an 8-byte constant."""
    placeholders = [f"__TAIL{index}__" for index in range(len(tail))]
    text = base._masm_function(name, code, tail_offset, placeholders)
    for placeholder, item in zip(placeholders, tail):
        value = f"0{item:016X}h" if isinstance(item, int) else f"OFFSET {item}"
        text = text.replace(f"dq OFFSET {placeholder}", f"dq {value}")
    if handler:
        text = text.replace(f"{name} PROC FRAME", f"{name} PROC FRAME:{handler}")
    return text


def _bits(value: float) -> int:
    return corpus.d(value)


_SET_VOLATILES = (
    # Every register the fault CONTEXT carries is set by the guest itself, so
    # the native and the virtualized run present identical state.
    "mov rbx, 0xB0B; mov rdx, 0x2222; mov r9, 0x9999; "
    "mov r10, 0xA10; mov r11, 0xB11; "
    "mov rax, 0x4000000000000000; movq xmm2, rax; "
    "mov rax, 0x4008000000000000; movq xmm3, rax; "
    "mov rax, 0x4010000000000000; movq xmm4, rax; "
    "mov rax, 0x4014000000000000; movq xmm5, rax; "
)


def _fault_function(instruction: str, a: int, b: int, *, r8: int = 0x8888) -> str:
    return (
        "push rbx; sub rsp, 0x30; " + _SET_VOLATILES +
        f"mov r8, {r8}; "
        f"mov rax, {a}; movq xmm0, rax; mov rax, {b}; movq xmm1, rax; "
        "mov qword ptr [rsp + 0x20], rax; mov rcx, 0x1111; mov rax, 0x1234; "
        f"{instruction}; "
        "add rsp, 0x30; pop rbx; ret")


STATUS_FLOAT_DIVIDE_BY_ZERO = 0xC000008E
STATUS_FLOAT_INEXACT_RESULT = 0xC000008F
STATUS_FLOAT_INVALID_OPERATION = 0xC0000090
STATUS_FLOAT_OVERFLOW = 0xC0000091
STATUS_FLOAT_UNDERFLOW = 0xC0000093

# name -> (instruction, a, b, MXCSR with one exception unmasked, Windows
# status, MXCSR status flag the fault reports, extra keyword arguments)
_FAULTS = {
    "xz": ("divsd xmm0, xmm1", _bits(1.0), _bits(0.0), 0x1D80,
           STATUS_FLOAT_DIVIDE_BY_ZERO, fp.ZE, {}),
    "xp": ("divsd xmm0, xmm1", _bits(1.0), _bits(3.0), 0x0F80,
           STATUS_FLOAT_INEXACT_RESULT, fp.PE, {}),
    "xi": ("addsd xmm0, xmm1", _bits(1.0), corpus.SNAN, 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xd": ("mulsd xmm0, xmm1", _bits(1.0), corpus.MIN_DENORMAL, 0x1E80,
           STATUS_FLOAT_INVALID_OPERATION, fp.DE, {}),
    "xo": ("mulsd xmm0, xmm1", corpus.MAX_FINITE, _bits(2.0), 0x1B80,
           STATUS_FLOAT_OVERFLOW, fp.OE, {}),
    "xu": ("mulsd xmm0, xmm1", corpus.MIN_NORMAL, _bits(0.5), 0x1780,
           STATUS_FLOAT_UNDERFLOW, fp.UE, {}),
    # ... and through the other opcodes and a memory operand
    "xs": ("subsd xmm0, xmm1", corpus.INF, corpus.INF, 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xc": ("comisd xmm0, xmm1", _bits(1.0), corpus.QNAN, 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xn": ("ucomisd xmm0, xmm1", corpus.SNAN, _bits(1.0), 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xq": ("sqrtsd xmm0, xmm1", _bits(4.0), _bits(-1.0), 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    # SQRTPD: the low lane raises; the high lane (0.0) raises nothing.
    "xr": ("sqrtpd xmm0, xmm1", _bits(4.0), _bits(-1.0), 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    # A signalling float32 NaN widened with #I unmasked; then a float32
    # denormal with #D unmasked (DAZ clear).
    "xf": ("cvtss2sd xmm0, xmm1", _bits(1.0), 0x7FA00001, 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xg": ("cvtss2sd xmm0, xmm1", _bits(1.0), 0x00000001, 0x1E80,
           STATUS_FLOAT_INVALID_OPERATION, fp.DE, {}),
    "xm": ("maxsd xmm0, qword ptr [rsp + 0x20]", _bits(1.0), corpus.QNAN_PAYLOAD,
           0x1F00, STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xv": ("minsd xmm0, xmm1", _bits(1.0), corpus.MAX_DENORMAL, 0x1E80,
           STATUS_FLOAT_INVALID_OPERATION, fp.DE, {}),
    "xt": ("cvttsd2si eax, xmm1", _bits(1.0), corpus.QNAN, 0x1F00,
           STATUS_FLOAT_INVALID_OPERATION, fp.IE, {}),
    "xw": ("cvttsd2si rax, qword ptr [rsp + 0x20]", _bits(1.0), _bits(2.5), 0x0F80,
           STATUS_FLOAT_INEXACT_RESULT, fp.PE, {}),
    "xj": ("cvtsi2sd xmm0, r8", _bits(1.0), _bits(2.0), 0x0F80,
           STATUS_FLOAT_INEXACT_RESULT, fp.PE, {"r8": (1 << 53) + 1}),
}

_JOIN_CONDITIONS = ("o", "s", "l", "g", "a", "p")


def _join_segment(index: int, op: str, source: str, bypass: str, a: str, b: str) -> str:
    """An integer ADD of the operand's own bits, a branch on its flags around
    the compare, then six conditions read after the join. Shifts seven bits
    into RAX: [compare ran, OF, SF, L, G, A, P]. LEA, SETcc and MOVZX leave
    the flags alone, so every reader sees the join's flags."""
    readers = "".join(
        f"set{condition} cl; movzx ecx, cl; lea rax, [rcx + rax*2]; "
        for condition in _JOIN_CONDITIONS)
    return (f"movq rcx, {source}; add rcx, rcx; lea rax, [rax + rax]; "
            f"j{bypass} join{index}; {op} {a}, {b}; lea rax, [rax + 1]; "
            f"join{index}: {readers}")


# name -> (source, tail slots, language handler)
_NATIVE_FUNCTIONS = {
    # Arithmetic, a compare-and-branch loop, RIP-relative constants, a stack
    # spill, both conversions: every opcode at least once.
    "fa": (
        "push rbx; sub rsp, 0x30; "
        "movsd qword ptr [rsp + 0x20], xmm0; "
        "addsd xmm0, xmm1; divsd xmm0, xmm2; "
        f"mulsd xmm0, qword ptr {_tail(0)}; "
        "subsd xmm0, qword ptr [rsp + 0x20]; "
        "xor eax, eax; "
        "again: addsd xmm1, xmm2; inc eax; cmp eax, 6; jae done; "
        "comisd xmm1, xmm0; jb again; "
        "done: maxsd xmm0, xmm1; sqrtsd xmm3, xmm0; minsd xmm0, xmm3; "
        "cvttsd2si rcx, xmm0; add rax, rcx; cvtsi2sd xmm4, rax; "
        f"addsd xmm0, xmm4; cvtsi2sd xmm5, eax; mulsd xmm5, qword ptr {_tail(1)}; "
        "addsd xmm0, xmm5; "
        "ucomisd xmm0, xmm0; setp bl; movzx ebx, bl; shl rbx, 40; or rax, rbx; "
        "cvttsd2si ecx, xmm2; shl rcx, 8; xor rax, rcx; "
        "add rsp, 0x30; pop rbx; ret",
        [_bits(1.5), _bits(0.1)], None),
    # Native call-outs: one callee raises a status flag, one changes the
    # rounding mode; the caller keeps computing after each.
    "fb": (
        "sub rsp, 0x38; "
        "movsd qword ptr [rsp + 0x20], xmm0; movsd qword ptr [rsp + 0x28], xmm1; "
        "divsd xmm0, xmm1; movsd qword ptr [rsp + 0x30], xmm0; "
        f"call qword ptr {_tail(0)}; "
        "movsd xmm0, qword ptr [rsp + 0x20]; mulsd xmm0, qword ptr [rsp + 0x28]; "
        "addsd xmm0, qword ptr [rsp + 0x30]; movsd qword ptr [rsp + 0x30], xmm0; "
        f"call qword ptr {_tail(1)}; "
        "movsd xmm0, qword ptr [rsp + 0x20]; divsd xmm0, qword ptr [rsp + 0x28]; "
        "addsd xmm0, qword ptr [rsp + 0x30]; cvttsd2si rax, xmm0; "
        "add rsp, 0x38; ret",
        ["asm_raise_flags", "asm_round_up"], None),
    # A branch around each compare keeps the ADD's SF and OF live into it:
    # the optimized flag path stores them and the compare has to clear them.
    "fc": (
        "sub rsp, 0x28; xor eax, eax; "
        + _join_segment(0, "comisd", "xmm2", "c", "xmm0", "xmm1")
        + _join_segment(1, "ucomisd", "xmm1", "ns", "xmm1", "xmm0")
        + "add rsp, 0x28; ret",
        [], None),
    # Every memory form, with the operand in the last bytes of a page that is
    # followed by an inaccessible one: RCX -> the final dword, RDX -> the
    # final qword. A lifted load wider than the operand faults there.
    "fe": (
        "sub rsp, 0x28; "
        "cvtsi2sd xmm0, dword ptr [rcx]; cvtsi2sd xmm1, qword ptr [rdx]; "
        "addsd xmm0, xmm1; "
        + "".join(f"{op} xmm0, qword ptr [rdx]; "
                  for op in ("addsd", "mulsd", "subsd", "divsd", "maxsd", "minsd"))
        + "sqrtsd xmm1, qword ptr [rdx]; addsd xmm0, xmm1; "
        "xor eax, eax; comisd xmm0, qword ptr [rdx]; seta al; "
        "ucomisd xmm0, qword ptr [rdx]; setp cl; movzx ecx, cl; "
        "lea rax, [rcx + rax*2]; "
        "cvttsd2si r8, qword ptr [rdx]; lea rax, [r8 + rax*4]; "
        "cvttsd2si r9d, qword ptr [rdx]; shl r9, 20; xor rax, r9; "
        "add rsp, 0x28; ret",
        [], None),
    # Packed lanes: SQRTPD (both lanes, from a register and in place) and the
    # per-lane wrapping PADDQ/PSUBQ, folded back into XMM0 and RAX.
    "fp": (
        "sub rsp, 0x28; "
        "unpcklpd xmm1, xmm2; sqrtpd xmm3, xmm1; sqrtpd xmm1, xmm1; "
        "unpcklpd xmm0, xmm3; paddq xmm0, xmm3; psubq xmm0, xmm1; "
        "paddq xmm0, xmm0; movq rax, xmm0; punpckhqdq xmm0, xmm0; "
        "movq rcx, xmm0; xor rax, rcx; "
        "add rsp, 0x28; ret",
        [], None),
    "fr": (
        "push rbx; sub rsp, 0x20; mov rbx, 0xB0B; "
        "mov rdx, 0x2222; mov r8, 0x8888; mov r9, 0x9999; mov r10, 0xA10; "
        "mov r11, 0xB11; xorps xmm2, xmm2; xorps xmm3, xmm3; xorps xmm4, xmm4; "
        "xorps xmm5, xmm5; mov rcx, 0x1111; mov rax, 0x1234; "
        "divsd xmm0, xmm1; addsd xmm0, xmm0; "
        "add rsp, 0x20; pop rbx; ret",
        [], "retry_handler"),
}
for _name, (_instruction, _a, _b, _mxcsr, _code, _flag, _extra) in _FAULTS.items():
    _NATIVE_FUNCTIONS[_name] = (
        _fault_function(_instruction, _a, _b, **_extra), [], "frame_handler")

_FUNCTION_SUPPORT_ASM = r"""
OPTION CASEMAP:NONE
EXTERN fp_handler:PROC
EXTERN frame_handler:PROC
EXTERN retry_handler:PROC
PUBLIC fp_probe
PUBLIC fp_probe_resume
PUBLIC asm_raise_flags
PUBLIC asm_round_up
%(PUBLICS)s

.code

; int fp_probe(fn, const FpIn *in, FpOut *out)
;   FpIn:  u64 xmm0..xmm3 (low qwords), rcx, rdx, r8, r9, u32 mxcsr
;   FpOut: u64 rax, xmm0 (16 bytes), u32 mxcsr, pad, xmm6..xmm15 (160 bytes)
; Sets every nonvolatile GPR and XMM6-XMM15 to known values, loads the
; operands and MXCSR, calls fn, and records RAX, XMM0, the MXCSR fn left and
; XMM6-XMM15. Returns 0 when fn returned, 1 when fp_handler caught an
; exception and unwound to fp_probe_resume; +2 when a nonvolatile GPR changed.
; MXCSR is read back before anything else and then reset to 1F80h.
fp_probe PROC FRAME:fp_handler
    push    rbx
    .pushreg rbx
    push    rbp
    .pushreg rbp
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 0D8h
    .allocstack 0D8h
    .endprolog
%(SAVE_XMM)s
    mov     [rsp + 20h], r8
    mov     rax, rcx
    mov     r10, rdx
    mov     rbx, 1111h
    mov     rbp, 2222h
    mov     rsi, 3333h
    mov     rdi, 4444h
    mov     r12, 5555h
    mov     r13, 6666h
    mov     r14, 7777h
    mov     r15, 8888h
%(SENTINEL_XMM)s
    movq    xmm0, QWORD PTR [r10]
    movq    xmm1, QWORD PTR [r10 + 8]
    movq    xmm2, QWORD PTR [r10 + 16]
    movq    xmm3, QWORD PTR [r10 + 24]
    xorps   xmm4, xmm4
    xorps   xmm5, xmm5
    mov     rcx, [r10 + 32]
    mov     rdx, [r10 + 40]
    mov     r8, [r10 + 48]
    mov     r9, [r10 + 56]
    mov     r11, 0B11B11h
    ldmxcsr DWORD PTR [r10 + 64]
    call    rax
    xor     ecx, ecx
    jmp     fp_check
fp_probe_resume::
    mov     ecx, 1
fp_check:
    mov     rdx, [rsp + 20h]
    stmxcsr DWORD PTR [rdx + 24]
    mov     DWORD PTR [rsp + 28h], 1F80h
    ldmxcsr DWORD PTR [rsp + 28h]
    mov     [rdx], rax
    movups  XMMWORD PTR [rdx + 8], xmm0
%(STORE_XMM)s
    mov     eax, ecx
    cmp     rbx, 1111h
    jne     fp_bad
    cmp     rbp, 2222h
    jne     fp_bad
    cmp     rsi, 3333h
    jne     fp_bad
    cmp     rdi, 4444h
    jne     fp_bad
    cmp     r12, 5555h
    jne     fp_bad
    cmp     r13, 6666h
    jne     fp_bad
    cmp     r14, 7777h
    jne     fp_bad
    cmp     r15, 8888h
    jne     fp_bad
    jmp     fp_done
fp_bad:
    add     eax, 2
fp_done:
%(RESTORE_XMM)s
    add     rsp, 0D8h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
fp_probe ENDP

; Native callee that raises #Z into MXCSR (1.0 / 0.0) and nothing else.
asm_raise_flags PROC
    mov     rax, 3FF0000000000000h
    movq    xmm4, rax
    xorps   xmm5, xmm5
    divsd   xmm4, xmm5
    ret
asm_raise_flags ENDP

; fesetround(FE_UPWARD): changes only MXCSR.RC, keeping masks and status.
asm_round_up PROC
    stmxcsr DWORD PTR [rsp + 8]
    and     DWORD PTR [rsp + 8], 0FFFF9FFFh
    or      DWORD PTR [rsp + 8], 4000h
    ldmxcsr DWORD PTR [rsp + 8]
    ret
asm_round_up ENDP

%(FUNCTIONS)s

END
"""

_FUNCTION_HARNESS = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <xmmintrin.h>
#include "daedalus_vm.h"

int crypto_sha256(const void *data, size_t len, uint8_t out[32])
{ (void)data; (void)len; (void)out; return 1; }
int crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len)
{
    (void)ikm; (void)ikm_len; (void)salt; (void)salt_len;
    (void)info; (void)info_len; (void)out; (void)out_len;
    return 1;
}
int key_scatter_init(uint8_t key[32]) { (void)key; return 1; }
int daedalus_vm_exec_x64_paged(const uint8_t *envelope, uint32_t envelope_size,
                               const uint8_t expected_program_id[16],
                               DaedalusX64Context *context,
                               const uint8_t *image_base)
{
    (void)envelope; (void)envelope_size; (void)expected_program_id;
    (void)context; (void)image_base;
    return -1;
}
uint64_t daedalus_trampoline_call(void *func, int argc, const uint64_t *argv)
{ (void)func; (void)argc; (void)argv; return 0; }

typedef struct { uint64_t xmm[4]; uint64_t rcx, rdx, r8, r9; uint32_t mxcsr, pad; } FpIn;
typedef struct { uint64_t rax; uint64_t xmm0[2]; uint32_t mxcsr, pad; uint64_t nv[20]; } FpOut;
int fp_probe(void *fn, const FpIn *in, FpOut *out);
void fp_probe_resume(void);

%(PROGRAMS)s

#define BIND(fn) do { \
    desc_##fn.version = DVM_X64_DESCRIPTOR_VERSION; \
    desc_##fn.program_size = (uint32_t)sizeof(program_##fn); \
    desc_##fn.program = program_##fn; \
    desc_##fn.image_base = (const uint8_t *)(uintptr_t)&orig_##fn - LIFT_BASE; \
} while (0)

typedef struct {
    LONG first, unwind;
    DWORD64 first_pc, unwind_pc, first_frame, unwind_frame;
    DWORD code, parameters;
    DWORD64 information[2];
    DWORD64 address;
    DWORD live_mxcsr;   /* MXCSR as the handler itself runs */
    CONTEXT context;    /* the first pass's CONTEXT record */
} Seen;
static volatile Seen g_seen;
static int g_retry_mode;
static int g_page_edge;   /* fp_handler also catches an access violation */

static int is_fp_code(DWORD code)
{
    return code >= 0xC000008Du && code <= 0xC0000093u;
}

static void record_first_pass(PEXCEPTION_RECORD record, PVOID frame,
                              PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    g_seen.live_mxcsr = _mm_getcsr();
    g_seen.first++;
    g_seen.first_pc = dispatch->ControlPc;
    g_seen.first_frame = (DWORD64)(uintptr_t)frame;
    g_seen.code = record->ExceptionCode;
    g_seen.parameters = record->NumberParameters;
    g_seen.information[0] = record->NumberParameters > 0 ? record->ExceptionInformation[0] : 0;
    g_seen.information[1] = record->NumberParameters > 1 ? record->ExceptionInformation[1] : 0;
    g_seen.address = (DWORD64)(uintptr_t)record->ExceptionAddress;
    memcpy((void *)&g_seen.context, context, sizeof(CONTEXT));
}

/* Stand-in for the original function's own language handler. */
EXCEPTION_DISPOSITION frame_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        g_seen.unwind++;
        g_seen.unwind_pc = dispatch->ControlPc;
        g_seen.unwind_frame = (DWORD64)(uintptr_t)frame;
    } else {
        record_first_pass(record, frame, context, dispatch);
    }
    return ExceptionContinueSearch;
}

/* fr's handler: mask every SSE exception in the CONTEXT and resume, as an
 * application-level FP trap handler does. Mode 1 also changes a guest
 * register, which the VM cannot apply in the middle of an instruction. */
EXCEPTION_DISPOSITION retry_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (!is_fp_code(record->ExceptionCode))
        return ExceptionContinueSearch;
    record_first_pass(record, frame, context, dispatch);
    context->MxCsr |= 0x1F80u;
    if (g_retry_mode == 1)
        context->Rbx += 1;
    return ExceptionContinueExecution;
}

EXCEPTION_DISPOSITION fp_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (!is_fp_code(record->ExceptionCode) &&
            !(g_page_edge && record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION))
        return ExceptionContinueSearch;
    RtlUnwindEx(frame, (PVOID)(uintptr_t)&fp_probe_resume, record,
                (PVOID)(uintptr_t)1, context, dispatch->HistoryTable);
    return ExceptionContinueSearch;
}

static int nonvolatile_xmm_intact(const FpOut *out)
{
    int i;
    for (i = 0; i < 10; i++)
        if (out->nv[2 * i] != UINT64_C(0xF6F6F6F6F6F60006) + (uint64_t)i ||
                out->nv[2 * i + 1] != UINT64_C(0xF6F6F6F6F6F60006) + (uint64_t)i)
            return 0;
    return 1;
}

static const uint64_t OPERANDS[] = {
    UINT64_C(0x0000000000000000), UINT64_C(0x8000000000000000),
    UINT64_C(0x3FF0000000000000), UINT64_C(0xC004000000000000),
    UINT64_C(0x4008000000000000), UINT64_C(0x3FB999999999999A),
    UINT64_C(0x0000000000000001), UINT64_C(0x7FEFFFFFFFFFFFFF),
    UINT64_C(0x0010000000000000), UINT64_C(0x7FF0000000000000),
    UINT64_C(0x7FF8000000001234), UINT64_C(0x7FF0000000000001),
    UINT64_C(0x40C3880000000000), UINT64_C(0xBFE0000000000000),
};
#define OPERAND_COUNT (sizeof(OPERANDS) / sizeof(OPERANDS[0]))
/* rounding modes, DAZ, FTZ, and two modes entered with status flags set */
static const uint32_t MODES[] = {
    0x1F80, 0x3F80, 0x5F80, 0x7F80, 0x1FC0, 0x9F80, 0xFFC0, 0x1FBF, 0x7F95,
};
#define MODE_COUNT (sizeof(MODES) / sizeof(MODES[0]))

static int same_result(void *native_fn, void *virtual_fn, const FpIn *in, int tag,
                       FpOut *last)
{
    FpOut native, virt;
    int native_rc, virtual_rc;
    memset(&native, 0, sizeof(native));
    memset(&virt, 0, sizeof(virt));
    native_rc = fp_probe(native_fn, in, &native);
    virtual_rc = fp_probe(virtual_fn, in, &virt);
    if (native_rc != 0 || virtual_rc != 0 ||
            native.rax != virt.rax || native.xmm0[0] != virt.xmm0[0] ||
            native.xmm0[1] != virt.xmm0[1] || native.mxcsr != virt.mxcsr ||
            !nonvolatile_xmm_intact(&native) || !nonvolatile_xmm_intact(&virt)) {
        fprintf(stderr,
                "case %%d a=%%016llx b=%%016llx c=%%016llx mxcsr=%%04x: rc %%d/%%d "
                "rax %%016llx/%%016llx xmm0 %%016llx/%%016llx mxcsr %%04x/%%04x\n",
                tag, (unsigned long long)in->xmm[0], (unsigned long long)in->xmm[1],
                (unsigned long long)in->xmm[2], in->mxcsr, native_rc, virtual_rc,
                (unsigned long long)native.rax, (unsigned long long)virt.rax,
                (unsigned long long)native.xmm0[0], (unsigned long long)virt.xmm0[0],
                native.mxcsr, virt.mxcsr);
        return 0;
    }
    *last = virt;
    return 1;
}

/* One compare of fc: [ran, OF, SF, L, G, A, P]. A compare that ran cleared
 * OF and SF on any CPU; when it was bypassed they are the integer ADD's. */
#define JOIN_RAN 0x40u
#define JOIN_OF  0x20u
#define JOIN_SF  0x10u
static int join_flags_sane(uint64_t rax, int segment, uint32_t *seen)
{
    uint32_t bits = (uint32_t)(rax >> (7 * segment)) & 0x7Fu;
    if (bits & JOIN_RAN) {
        if (bits & (JOIN_OF | JOIN_SF))
            return 0;
        *seen |= 1u;
    } else {
        if (bits & JOIN_OF) *seen |= 2u;
        if (bits & JOIN_SF) *seen |= 4u;
    }
    return 1;
}

static int run_matrix(void)
{
    FpIn in;
    FpOut out;
    size_t a, b, c, m;
    uint32_t sticky = 0, comisd_join = 0, ucomisd_join = 0;
    memset(&in, 0, sizeof(in));
    for (m = 0; m < MODE_COUNT; m++)
        for (a = 0; a < OPERAND_COUNT; a++)
            for (b = 0; b < OPERAND_COUNT; b++) {
                in.mxcsr = MODES[m];
                in.xmm[0] = OPERANDS[a];
                in.xmm[1] = OPERANDS[b];
                for (c = 0; c < OPERAND_COUNT; c++) {
                    in.xmm[2] = OPERANDS[c];
                    if (!same_result((void *)(uintptr_t)&orig_fa,
                                     (void *)(uintptr_t)&virtual_fa, &in, 1, &out))
                        return 10;
                    sticky |= out.mxcsr;
                    if (!same_result((void *)(uintptr_t)&orig_fc,
                                     (void *)(uintptr_t)&virtual_fc, &in, 3, &out))
                        return 15;
                    if ((out.rax >> 14) != 0 ||
                            !join_flags_sane(out.rax, 1, &comisd_join) ||
                            !join_flags_sane(out.rax, 0, &ucomisd_join))
                        return 16;
                }
                in.xmm[2] = 0;
                if (!same_result((void *)(uintptr_t)&orig_fb,
                                 (void *)(uintptr_t)&virtual_fb, &in, 2, &out))
                    return 11;
                /* The round-up callee's mode is in force when fb returns ... */
                if ((out.mxcsr & 0x6000u) != 0x4000u)
                    return 12;
                /* ... and the #Z the first callee raised is still set. */
                if (!(out.mxcsr & 0x4u))
                    return 13;
            }
    /* The sweep really exercised every status flag. */
    if ((sticky & 0x3Fu) != 0x3Fu)
        return 14;
    /* Each compare both ran and was bypassed with the ADD's OF still set;
     * the COMISD bypass (JC) also carried a set SF past it. */
    if (comisd_join != 7u || (ucomisd_join & 3u) != 3u)
        return 17;
    return 0;
}

/* fe's memory operands are the last four and the last eight bytes of a
 * committed page whose successor is reserved but not committed. The native
 * function reads exactly its operands and never faults; a lifted load that
 * is any wider raises an access violation, which fp_handler turns into a
 * probe result of 1. */
static int run_page_edge(void)
{
    SYSTEM_INFO system;
    MEMORY_BASIC_INFORMATION after;
    uint8_t *region, *end;
    FpIn in;
    FpOut out;
    size_t value, m;
    int rc = 0;
    GetSystemInfo(&system);
    region = (uint8_t *)VirtualAlloc(NULL, 2 * (SIZE_T)system.dwPageSize,
                                     MEM_RESERVE, PAGE_NOACCESS);
    if (!region || !VirtualAlloc(region, system.dwPageSize, MEM_COMMIT, PAGE_READWRITE))
        return 1;
    end = region + system.dwPageSize;
    if (VirtualQuery(end, &after, sizeof(after)) != sizeof(after) ||
            after.BaseAddress != (PVOID)end || after.State != MEM_RESERVE)
        return 2;
    memset(&in, 0, sizeof(in));
    in.rcx = (uint64_t)(uintptr_t)(end - 4);
    in.rdx = (uint64_t)(uintptr_t)(end - 8);
    g_page_edge = 1;
    for (m = 0; m < MODE_COUNT && !rc; m++)
        for (value = 0; value < OPERAND_COUNT && !rc; value++) {
            memcpy(end - 8, &OPERANDS[value], 8);
            in.mxcsr = MODES[m];
            if (!same_result((void *)(uintptr_t)&orig_fe,
                             (void *)(uintptr_t)&virtual_fe, &in, 4, &out))
                rc = 3;
        }
    g_page_edge = 0;
    VirtualFree(region, 0, MEM_RELEASE);
    return rc;
}

typedef struct {
    const char *name;
    void *native_fn, *virtual_fn;
    uint32_t mxcsr, code, flag;
    uint32_t fault_offset;
} FaultCase;

%(FAULT_TABLE)s

/* The fault as a handler sees it. Compared field by field: status code, both
 * exception parameters (the second is MXCSR at the fault), the address, RIP,
 * every GPR, XMM0-XMM15 and CONTEXT.MxCsr.
 *
 * CONTEXT.EFlags is deliberately not compared. The bridge rebuilds the five
 * arithmetic flags from the VM's flag locals, and the lifter stores a flag
 * only when a later guest instruction reads it, so at a fault a dead flag
 * holds an older value than the native EFLAGS (AF is not modeled at all).
 * No lifted code can read it, flags are undefined across an unwind, and a
 * resumed fault is compared against the same locals. */
static int same_presented_fault(const Seen *native, const Seen *virt, const char *name)
{
    const DWORD64 *a = &native->context.Rax, *b = &virt->context.Rax;
    const M128A *x = &native->context.Xmm0, *y = &virt->context.Xmm0;
    int i;
    if (native->code != virt->code || native->parameters != virt->parameters ||
            native->information[0] != virt->information[0] ||
            native->information[1] != virt->information[1] ||
            native->address != virt->address ||
            native->context.Rip != virt->context.Rip ||
            native->context.Rip != native->address ||
            native->context.MxCsr != virt->context.MxCsr ||
            native->live_mxcsr != virt->live_mxcsr) {
        fprintf(stderr, "%%s: code %%lx/%%lx params %%lu/%%lu info1 %%llx/%%llx "
                "address %%llx/%%llx rip %%llx/%%llx mxcsr %%lx/%%lx live %%lx/%%lx\n",
                name, native->code, virt->code, native->parameters, virt->parameters,
                (unsigned long long)native->information[1],
                (unsigned long long)virt->information[1],
                (unsigned long long)native->address, (unsigned long long)virt->address,
                (unsigned long long)native->context.Rip,
                (unsigned long long)virt->context.Rip,
                native->context.MxCsr, virt->context.MxCsr,
                native->live_mxcsr, virt->live_mxcsr);
        return 0;
    }
    for (i = 0; i < 16; i++)
        if (a[i] != b[i]) {
            fprintf(stderr, "%%s: gpr %%d native=%%llx virtual=%%llx\n", name, i,
                    (unsigned long long)a[i], (unsigned long long)b[i]);
            return 0;
        }
    for (i = 0; i < 16; i++)
        if (x[i].Low != y[i].Low || x[i].High != y[i].High) {
            fprintf(stderr, "%%s: xmm%%d native=%%llx:%%llx virtual=%%llx:%%llx\n", name, i,
                    (unsigned long long)x[i].High, (unsigned long long)x[i].Low,
                    (unsigned long long)y[i].High, (unsigned long long)y[i].Low);
            return 0;
        }
    return 1;
}

static int run_fault(const FaultCase *fault)
{
    static Seen native, virt;
    FpIn in;
    FpOut native_out, virtual_out;
    memset(&in, 0, sizeof(in));
    in.mxcsr = fault->mxcsr;

    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (fp_probe(fault->native_fn, &in, &native_out) != 1)
        return 1;
    memcpy(&native, (const void *)&g_seen, sizeof(native));
    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (fp_probe(fault->virtual_fn, &in, &virtual_out) != 1)
        return 2;
    memcpy(&virt, (const void *)&g_seen, sizeof(virt));

    /* The native run is the specification; check it is the fault we meant. */
    if (native.first != 1 || native.unwind != 1 || native.code != fault->code ||
            native.address != (DWORD64)(uintptr_t)fault->native_fn + fault->fault_offset ||
            native.first_pc != native.address || native.parameters != 2 ||
            native.information[0] != 0 ||
            (DWORD)native.information[1] != native.context.MxCsr ||
            !(native.context.MxCsr & fault->flag) ||
            (native.context.MxCsr & 0xFFC0u) != (fault->mxcsr & 0xFFC0u) ||
            native.live_mxcsr != native.context.MxCsr) {
        fprintf(stderr, "%%s native: first=%%ld unwind=%%ld code=%%lx address=%%llx "
                "pc=%%llx params=%%lu info=%%llx/%%llx mxcsr=%%lx live=%%lx\n",
                fault->name, native.first, native.unwind, native.code,
                (unsigned long long)native.address, (unsigned long long)native.first_pc,
                native.parameters, (unsigned long long)native.information[0],
                (unsigned long long)native.information[1], native.context.MxCsr,
                native.live_mxcsr);
        return 3;
    }
    if (virt.first != 1 || virt.unwind != 1)
        return 4;
    if (virt.first_pc != native.first_pc || virt.unwind_pc != native.unwind_pc ||
            virt.first_frame != native.first_frame ||
            virt.unwind_frame != native.unwind_frame)
        return 5;
    if (!same_presented_fault(&native, &virt, fault->name))
        return 6;
    /* MXCSR after the exception has unwound to the catching frame, and the
     * nonvolatile XMM registers of that frame. */
    if (native_out.mxcsr != virtual_out.mxcsr ||
            !nonvolatile_xmm_intact(&native_out) || !nonvolatile_xmm_intact(&virtual_out))
        return 7;
    return 0;
}

static int resume_once(void *fn, FpOut *out)
{
    FpIn in;
    memset(&in, 0, sizeof(in));
    in.xmm[0] = UINT64_C(0x3FF0000000000000);   /* 1.0 */
    in.xmm[1] = 0;                              /* / 0.0 with #Z unmasked */
    in.mxcsr = 0x1D80;
    memset((void *)&g_seen, 0, sizeof(g_seen));
    return fp_probe(fn, &in, out);
}

/* More resumes than the runtime has fault slots: a leaked slot would leave a
 * later fault presented as the interpreter's. */
static int run_resume(void)
{
    static Seen native;
    FpOut native_out, virtual_out;
    int i;
    if (resume_once((void *)(uintptr_t)&orig_fr, &native_out) != 0 || g_seen.first != 1)
        return 1;
    memcpy(&native, (const void *)&g_seen, sizeof(native));
    /* The retried divide completed under the masked response: +inf, doubled. */
    if (native_out.xmm0[0] != UINT64_C(0x7FF0000000000000) ||
            native_out.mxcsr != (0x1F80u | 0x4u) ||
            native.code != 0xC000008Eu)
        return 2;
    for (i = 0; i < 40; i++) {
        if (resume_once((void *)(uintptr_t)&virtual_fr, &virtual_out) != 0 ||
                g_seen.first != 1)
            return 3;
        if (!same_presented_fault(&native, (const Seen *)&g_seen, "fr"))
            return 4;
        if (virtual_out.xmm0[0] != native_out.xmm0[0] ||
                virtual_out.xmm0[1] != native_out.xmm0[1] ||
                virtual_out.rax != native_out.rax ||
                virtual_out.mxcsr != native_out.mxcsr ||
                !nonvolatile_xmm_intact(&virtual_out))
            return 5;
    }
    return 0;
}

int main(int argc, char **argv)
{
    size_t i;
    int rc;
    %(BINDS)s
    if (argc > 1 && strcmp(argv[1], "changed-registers") == 0) {
        FpOut out;
        g_retry_mode = 1;
        resume_once((void *)(uintptr_t)&virtual_fr, &out);
        return 60;    /* unreachable: the continue handler fails fast */
    }
    if (argc > 1 && strcmp(argv[1], "native-changed-registers") == 0) {
        /* Natively the same handler is honored: RBX is nonvolatile and the
         * function restores it, so this simply completes. */
        FpOut out;
        g_retry_mode = 1;
        return resume_once((void *)(uintptr_t)&orig_fr, &out) == 0 ? 61 : 62;
    }
    rc = run_matrix();
    if (rc) { fprintf(stderr, "matrix failed: %%d\n", rc); return rc; }
    rc = run_page_edge();
    if (rc) { fprintf(stderr, "page edge failed: %%d\n", rc); return 70 + rc; }
    for (i = 0; i < sizeof(FAULTS) / sizeof(FAULTS[0]); i++) {
        rc = run_fault(&FAULTS[i]);
        if (rc) {
            fprintf(stderr, "fault %%s failed: %%d\n", FAULTS[i].name, rc);
            return 100 + (int)i * 10 + rc;
        }
    }
    rc = run_resume();
    if (rc) { fprintf(stderr, "resume failed: %%d\n", rc); return 30 + rc; }
    /* The virtualized paths still work after faults abandoned VM frames. */
    rc = run_matrix();
    if (rc) { fprintf(stderr, "matrix after faults failed: %%d\n", rc); return 40 + rc; }
    return 0;
}
"""


def _xmm_lines(template: str) -> str:
    return "\n".join(template.format(reg=6 + i, offset=0x30 + 16 * i, out=32 + 16 * i,
                                     value=0xF6F6F6F6F6F60006 + i)
                     for i in range(10))


def _fault_offset(code: bytes) -> int:
    hits = [ins for ins in Decoder(64, code, ip=LIFT_BASE) if ins.mnemonic in _FP_MNEMONICS]
    assert len(hits) == 1, "a fault function has exactly one FP instruction"
    return hits[0].ip - LIFT_BASE


@pytest.fixture(scope="module")
def function_build(tmp_path_factory) -> Path:
    if not _toolchain():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("fp-functions")
    programs, functions, fault_rows = [], [], []
    for name, (source, tail, handler) in _NATIVE_FUNCTIONS.items():
        code, tail_offset = _assemble_with_tail(source)
        analysis = x64_lifter.analyze_internal_calls(code, base=LIFT_BASE)
        raising = {ins.ip for ins in Decoder(64, code, ip=LIFT_BASE)
                   if ins.mnemonic in _FP_MNEMONICS
                   and (ins.mnemonic != Mnemonic.CVTSI2SD
                        or x64_lifter._cvtsi2sd_rounds(ins))}
        assert raising <= set(analysis.published_fault_rvas)
        program = daedalus_asm.assemble(
            x64_lifter.lift_function(code, base=LIFT_BASE, strict_frame=True))
        programs.append(
            f"static const uint8_t program_{name}[] = {{ "
            + ", ".join(f"0x{b:02X}" for b in program) + " };\n"
            f"DaedalusX64Descriptor desc_{name};\n"
            f"void orig_{name}(void);\nvoid virtual_{name}(void);")
        functions.append(_masm(f"orig_{name}", code, tail_offset, tail, handler))
        (work / f"virtual_{name}.asm").write_text(
            win64_thunk.render_entry_thunk(f"virtual_{name}", f"desc_{name}"),
            encoding="utf-8")
        if name in _FAULTS:
            _instruction, _a, _b, mxcsr, status, flag, _extra = _FAULTS[name]
            fault_rows.append(
                f'    {{ "{name}", (void *)(uintptr_t)&orig_{name}, '
                f"(void *)(uintptr_t)&virtual_{name}, 0x{mxcsr:04X}u, "
                f"0x{status:08X}u, 0x{flag:02X}u, {_fault_offset(code)}u }},")
    support = _FUNCTION_SUPPORT_ASM % {
        "PUBLICS": "\n".join(f"PUBLIC orig_{name}" for name in _NATIVE_FUNCTIONS),
        "SAVE_XMM": _xmm_lines(
            "    movups  XMMWORD PTR [rsp + 0{offset:X}h], xmm{reg}"),
        "SENTINEL_XMM": _xmm_lines(
            "    mov     r11, 0{value:016X}h\n    movq    xmm{reg}, r11\n"
            "    punpcklqdq xmm{reg}, xmm{reg}"),
        "STORE_XMM": _xmm_lines(
            "    movups  XMMWORD PTR [rdx + {out}], xmm{reg}"),
        "RESTORE_XMM": _xmm_lines(
            "    movups  xmm{reg}, XMMWORD PTR [rsp + 0{offset:X}h]"),
        "FUNCTIONS": "\n\n".join(functions),
    }
    (work / "support.asm").write_text(support, encoding="utf-8")
    harness = _FUNCTION_HARNESS % {
        "PROGRAMS": f"#define LIFT_BASE {LIFT_BASE}\n" + "\n".join(programs),
        "FAULT_TABLE": "static const FaultCase FAULTS[] = {\n"
                       + "\n".join(fault_rows) + "\n};",
        "BINDS": " ".join(f"BIND({name});" for name in _NATIVE_FUNCTIONS),
    }
    (work / "harness.c").write_text(harness, encoding="utf-8")
    sources = [
        "harness.c", "support.asm",
        *[f"virtual_{name}.asm" for name in _NATIVE_FUNCTIONS],
        f'"{(SRC / "daedalus_vm.c").as_posix()}"',
        f'"{(SRC / "daedalus_fp64.asm").as_posix()}"',
        f'"{(SRC / "daedalus_x64_thunk.asm").as_posix()}"',
        f'"{(SRC / "daedalus_x64_callout.asm").as_posix()}"',
    ]
    (work / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_dvm_fp_functions C ASM_MASM)
add_executable(fp_functions {' '.join(sources)})
target_include_directories(fp_functions PRIVATE "{SRC.as_posix()}")
target_compile_definitions(fp_functions PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_PLAIN_DESCRIPTOR_TEST_ONLY)
target_compile_options(fp_functions PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX>)
""", encoding="utf-8")
    build = work / "build"
    configured = subprocess.run(
        ["cmake", "-S", str(work), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        capture_output=True, text=True, check=False)
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True, text=True, check=False)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    return build / "Release/fp_functions.exe"


def test_join_function_keeps_integer_flags_live_into_both_compares() -> None:
    """fc is only a witness for the SF/OF clear if the optimized flag path
    stores the ADD's SF and OF before each compare. No toolchain needed."""
    code, _tail_offset = _assemble_with_tail(_NATIVE_FUNCTIONS["fc"][0])
    instructions = x64_lifter._decode_exact(code, LIFT_BASE)
    live = x64_lifter._compute_flag_liveness(
        instructions, LIFT_BASE, LIFT_BASE + len(code))
    compares = [index for index, ins in enumerate(instructions)
                if ins.mnemonic in (Mnemonic.COMISD, Mnemonic.UCOMISD)]
    assert len(compares) == 2
    for index in compares:
        add = instructions[index - 3]
        assert add.mnemonic == Mnemonic.ADD
        assert live[add.ip] >= {"SF", "OF"}
        assert live[instructions[index].ip] >= {"SF", "OF"}


def test_functions_match_native_and_faults_present_the_original_instruction(
        function_build: Path) -> None:
    """One process: the operand x MXCSR matrix through arithmetic and through
    native call-outs (value, RAX, complete final MXCSR, XMM6-XMM15), then the
    memory forms against the end of a page with nothing mapped after it, every
    unmasked SSE exception presented as the original instruction, then a fault
    resumed forty times by a handler that masks it, then the matrix again."""
    ran = subprocess.run([str(function_build)], capture_output=True, text=True,
                         check=False, timeout=600)
    assert ran.returncode == 0, (
        f"native FP harness returned {ran.returncode}: {ran.stderr[-2000:]}")


def test_resuming_with_changed_guest_registers_fails_fast(function_build: Path) -> None:
    # Natively the handler's register change is simply honored ...
    native = subprocess.run([str(function_build), "native-changed-registers"],
                            check=False, timeout=60)
    assert native.returncode == 61
    # ... the VM cannot apply it mid-instruction and must not guess:
    # __fastfail terminates with STATUS_STACK_BUFFER_OVERRUN.
    changed = subprocess.run([str(function_build), "changed-registers"],
                             check=False, timeout=60)
    assert changed.returncode & 0xFFFFFFFF == 0xC0000409, (
        f"resuming with changed guest registers returned {changed.returncode:#x}")
