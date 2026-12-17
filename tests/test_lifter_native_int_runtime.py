"""Native proof for the integer VM opcodes at canonical 0xD0..0xDC.

Each original function below is real x64 using one of the instructions those
opcodes carry: 64-bit DIV/IDIV (udiv128/sdiv128), LZCNT and 64-bit BSR
(lzcnt64), LOCK CMPXCHG at every width (cmpxchg8..64), CPUID, XGETBV, 32-bit BSR (bsr32) and
REP STOS / STOS (rep_stos8..64). The harness runs each one natively on the
host CPU and through the production interpreter (daedalus_vm.c via the Win64
entry thunk) on the same input buffer, and requires byte-identical results:
registers (stored to the buffer), the flags the instruction defines
(materialized with SETcc) and every byte of memory the instruction wrote.

This is where the reference VM's choices are checked against real hardware,
including the cases Unicorn cannot witness: a successful 32-bit CMPXCHG keeps
RAX's upper half, and CPUID/XGETBV answer for the host CPU. The thread is
pinned to one CPU so CPUID leaf 1's APIC ID is the same for both runs.
Fault presentation for these instructions (#DE, a fault mid REP STOSW, a
faulting LOCK CMPXCHG) is proven by test_lifter_native_eh_runtime.py.
"""
from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import test_lifter_native_callout_runtime as base  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter  # noqa: E402

M64 = (1 << 64) - 1
IO_WORDS = 48                  # [0..7] in/out registers, [8..47] memory area
_PRE = "push rbx; push rdi; sub rsp, 0x20; mov r8, rcx; "
_POST = "add rsp, 0x20; pop rdi; pop rbx; ret"


def _flags_to(offset: int, flags: str) -> str:
    """SETcc each flag into a byte at io+offset.. (CF, ZF, SF, OF, PF order)."""
    cc = {"C": "setc", "Z": "setz", "S": "sets", "O": "seto", "P": "setp"}
    parts = []
    for index, flag in enumerate(flags):
        parts.append(f"{cc[flag]} r9b; mov byte ptr [r8+{offset + index}], r9b; ")
    return "".join(parts)


_FUNCTIONS: dict[str, str] = {
    "udiv": (f"{_PRE}mov rax, [r8]; mov rdx, [r8+8]; mov rbx, [r8+16]; div rbx; "
             f"mov [r8+24], rax; mov [r8+32], rdx; {_POST}"),
    "sdiv": (f"{_PRE}mov rax, [r8]; mov rdx, [r8+8]; mov rbx, [r8+16]; idiv rbx; "
             f"mov [r8+24], rax; mov [r8+32], rdx; {_POST}"),
    "udivm": (f"{_PRE}mov rax, [r8]; mov rdx, [r8+8]; div qword ptr [r8+16]; "
              f"mov [r8+24], rax; mov [r8+32], rdx; {_POST}"),
    "lzcnt": (f"{_PRE}mov rdx, [r8]; mov rax, [r8+8]; mov rcx, rax; mov rbx, rax; "
              "lzcnt rax, rdx; " + _flags_to(64, "CZ")
              + "lzcnt ecx, edx; " + _flags_to(66, "CZ")
              + "lzcnt bx, dx; " + _flags_to(68, "CZ")
              + f"mov [r8+16], rax; mov [r8+24], rcx; mov [r8+32], rbx; {_POST}"),
    "bsr": (f"{_PRE}mov rdx, [r8]; mov rcx, [r8+8]; bsr rcx, rdx; "
            + _flags_to(64, "Z") + f"mov [r8+16], rcx; {_POST}"),
    # 32-bit BSR runs the host's own instruction (bsr32): with a zero source
    # the destination's upper half is whatever this CPU leaves, natively and
    # in the VM alike. A register and a memory source.
    "bsr32": (f"{_PRE}mov rdx, [r8]; mov rcx, [r8+8]; mov rbx, rcx; "
              "bsr ecx, edx; " + _flags_to(64, "Z")
              + "bsr ebx, dword ptr [r8]; " + _flags_to(66, "Z")
              + f"mov [r8+16], rcx; mov [r8+24], rbx; {_POST}"),
    "cpuid": (f"{_PRE}mov eax, [r8]; mov ecx, [r8+4]; cpuid; mov [r8+8], rax; "
              f"mov [r8+16], rbx; mov [r8+24], rcx; mov [r8+32], rdx; {_POST}"),
    "xgetbv": (f"{_PRE}mov rax, -1; mov rdx, -1; xor ecx, ecx; xgetbv; "
               f"mov [r8+8], rax; mov [r8+16], rdx; {_POST}"),
}
for _width, _ptr, _src in ((8, "byte", "dl"), (16, "word", "dx"),
                           (32, "dword", "edx"), (64, "qword", "rdx")):
    for _lock in ("lock ", ""):
        _FUNCTIONS[f"cx{_width}{'l' if _lock else 'n'}"] = (
            f"{_PRE}mov rax, [r8]; mov rdx, [r8+8]; "
            f"{_lock}cmpxchg {_ptr} ptr [r8+72], {_src}; "
            + _flags_to(64, "CZSOP") + f"mov [r8+16], rax; {_POST}")
for _width, _mnem in ((8, "stosb"), (16, "stosw"), (32, "stosd"), (64, "stosq")):
    # [0] = destination (an offset into the memory area, fixed up to an
    # address by the harness), [1] = count, [2] = value.
    _FUNCTIONS[f"rep{_width}"] = (
        f"{_PRE}mov rdi, [r8]; mov rcx, [r8+8]; mov rax, [r8+16]; rep {_mnem}; "
        f"mov [r8+24], rdi; mov [r8+32], rcx; {_POST}")
    _FUNCTIONS[f"one{_width}"] = (
        f"{_PRE}mov rdi, [r8]; mov rcx, [r8+8]; mov rax, [r8+16]; {_mnem}; "
        f"mov [r8+24], rdi; mov [r8+32], rcx; {_POST}")

# Functions whose io[0] is a memory-area offset the harness turns into an address.
_STOS = sorted(name for name in _FUNCTIONS if name.startswith(("rep", "one")))


def _vectors() -> dict[str, list[list[int]]]:
    rng = random.Random(0x1D0DC)
    vectors: dict[str, list[list[int]]] = {name: [] for name in _FUNCTIONS}

    def io(*values):
        out = [rng.getrandbits(64) for _ in range(IO_WORDS)]
        out[:len(values)] = [v & M64 for v in values]
        return out

    for _ in range(64):
        d = rng.getrandbits(64) or 1
        hi = rng.getrandbits(64) % d
        vectors["udiv"].append(io(rng.getrandbits(64), hi, d))
        vectors["udivm"].append(io(rng.getrandbits(64), hi, d))
        # Signed: a sign-extended dividend, or one whose quotient still fits.
        lo = rng.getrandbits(64)
        sd = rng.getrandbits(64) or 1
        vectors["sdiv"].append(io(lo, M64 if lo >> 63 else 0, sd))
    vectors["udiv"] += [io(M64, M64 - 1, M64), io(0, 1, 2), io(5, 0, 7)]
    vectors["sdiv"] += [io(1 << 63, M64, 1), io(1 << 63, M64, 2),
                        io(1, 0x3FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF),
                        io(1 << 63, 0xC000000000000000, 0x7FFFFFFFFFFFFFFF),
                        io((-7) & M64, M64, (-2) & M64)]
    for value in (0, 1, 2, 0x8000, 0xFFFF, 0x10000, 1 << 31, 0xFFFFFFFF,
                  1 << 32, 1 << 63, M64, 0x00F0F0F0F0F0F0F0):
        vectors["lzcnt"].append(io(value, 0xAAAABBBBCCCCDDDD))
        vectors["bsr"].append(io(value, 0xAAAABBBBCCCCDDDD))
        vectors["bsr32"].append(io(value, 0xAAAABBBBCCCCDDDD))
    for _ in range(16):
        value = rng.getrandbits(64) >> rng.randrange(64)
        vectors["lzcnt"].append(io(value))
        vectors["bsr"].append(io(value))
        vectors["bsr32"].append(io(value))
    for leaf, subleaf in ((0, 0), (1, 0), (7, 0), (7, 1), (4, 0), (4, 1), (0xD, 0),
                          (0xD, 1), (0x80000000, 0), (0x80000001, 0),
                          (0x80000008, 0)):
        vectors["cpuid"].append(io(leaf | (subleaf << 32)))
    vectors["xgetbv"].append(io())
    for name in _FUNCTIONS:
        if not name.startswith("cx"):
            continue
        width = int(name[2:-1])
        mask = (1 << width) - 1
        for _ in range(24):
            case = io(rng.getrandbits(64), rng.getrandbits(64))
            old = case[9] & mask          # memory operand: io word 9 (byte 72)
            if rng.random() < 0.5:
                case[0] = (case[0] & ~mask & M64) | old
            vectors[name].append(case)
        # The flag corners: equal, signed overflow both ways, carry.
        for acc, old in ((5, 5), (0, 1), (1, 0), (1 << (width - 1), 1),
                         ((1 << (width - 1)) - 1, mask)):
            case = io(acc | (0xFFFF_EEEE_DDDD_CCCC & ~mask & M64), 0x1234567890ABCDEF)
            case[9] = (case[9] & ~mask & M64) | old
            vectors[name].append(case)
    for name in _STOS:
        size = int(name[3:]) // 8
        for count in (0, 1, 2, 7, 31):
            if name.startswith("one") and count > 2:
                continue
            start = rng.randrange(0, (IO_WORDS - 8) * 8 - count * size - 8)
            vectors[name].append(io(start, count, rng.getrandbits(64)))
    return vectors


_HARNESS = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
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

EXCEPTION_DISPOSITION nv_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    (void)record; (void)frame; (void)context; (void)dispatch;
    return ExceptionContinueSearch;
}

int nv_probe(void *fn, uint64_t a, uint64_t b);

#define IO_WORDS %(IO_WORDS)d

%(PROGRAMS)s

#define BIND(fn) do { \
    desc_##fn.version = DVM_X64_DESCRIPTOR_VERSION; \
    desc_##fn.program_size = (uint32_t)sizeof(program_##fn); \
    desc_##fn.program = program_##fn; \
    desc_##fn.image_base = (const uint8_t *)(uintptr_t)&orig_##fn - LIFT_BASE; \
} while (0)

static __declspec(align(16)) uint64_t g_io[IO_WORDS];
static uint64_t g_native[IO_WORDS];

static void load(const uint64_t *vector, int stos)
{
    memcpy(g_io, vector, sizeof(g_io));
    if (stos)   /* offset into the memory area -> address */
        g_io[0] = (uint64_t)(uintptr_t)((uint8_t *)&g_io[8] + vector[0]);
}

static int run(const char *name, void *native_fn, void *virtual_fn,
               const uint64_t (*vectors)[IO_WORDS], int count, int stos)
{
    int i, w;
    for (i = 0; i < count; i++) {
        load(vectors[i], stos);
        if (nv_probe(native_fn, (uint64_t)(uintptr_t)g_io, 0) != 0) {
            fprintf(stderr, "%%s[%%d]: native run failed\n", name, i);
            return 1;
        }
        memcpy(g_native, g_io, sizeof(g_io));
        load(vectors[i], stos);
        if (nv_probe(virtual_fn, (uint64_t)(uintptr_t)g_io, 0) != 0) {
            fprintf(stderr, "%%s[%%d]: virtual run failed\n", name, i);
            return 2;
        }
        for (w = 0; w < IO_WORDS; w++)
            if (g_native[w] != g_io[w]) {
                fprintf(stderr, "%%s[%%d] word %%d: native=%%016llx virtual=%%016llx\n",
                        name, i, w, (unsigned long long)g_native[w],
                        (unsigned long long)g_io[w]);
                return 3;
            }
    }
    return 0;
}

int main(void)
{
    /* One CPU for both runs: CPUID leaf 1 reports the running core's APIC ID. */
    if (!SetThreadAffinityMask(GetCurrentThread(), 1))
        return 90;
%(BINDS)s
%(RUNS)s
    return 0;
}
"""


def _build(tmp_path: Path) -> Path:
    vectors = _vectors()
    programs, functions, binds, runs = [], [], [], []
    for name, source in _FUNCTIONS.items():
        code, slots_offset = base._assemble_with_slots(source, 0)
        x64_lifter.analyze_internal_calls(code, base=base.LIFT_BASE)
        program = daedalus_asm.assemble(
            x64_lifter.lift_function(code, base=base.LIFT_BASE, strict_frame=True))
        rows = ",\n".join(
            "{" + ", ".join(f"UINT64_C(0x{v:X})" for v in row) + "}"
            for row in vectors[name])
        programs.append(
            f"static const uint8_t program_{name}[] = {{ "
            + ", ".join(f"0x{b:02X}" for b in program) + " };\n"
            f"DaedalusX64Descriptor desc_{name};\n"
            f"uint64_t orig_{name}(uint64_t *);\n"
            f"uint64_t virtual_{name}(uint64_t *);\n"
            f"static const uint64_t vec_{name}[][IO_WORDS] = {{\n{rows}\n}};")
        functions.append(base._masm_function(f"orig_{name}", code, slots_offset, []))
        (tmp_path / f"virtual_{name}.asm").write_text(
            win64_thunk.render_entry_thunk(f"virtual_{name}", f"desc_{name}"),
            encoding="utf-8")
        binds.append(f"    BIND({name});")
        runs.append(
            f"    if (run(\"{name}\", (void *)(uintptr_t)&orig_{name}, "
            f"(void *)(uintptr_t)&virtual_{name}, vec_{name}, "
            f"(int)(sizeof(vec_{name}) / sizeof(vec_{name}[0])), "
            f"{1 if name in _STOS else 0})) return {10 + len(runs)};")
    support = base._SUPPORT_ASM % {"FUNCTIONS": "\n\n".join(functions)}
    support = support.replace(
        "PUBLIC asm_volatiles",
        "PUBLIC asm_volatiles\n" + "\n".join(f"PUBLIC orig_{n}" for n in _FUNCTIONS))
    (tmp_path / "support.asm").write_text(support, encoding="utf-8")
    harness = _HARNESS % {
        "IO_WORDS": IO_WORDS,
        "PROGRAMS": f"#define LIFT_BASE {base.LIFT_BASE}\n" + "\n".join(programs),
        "BINDS": "\n".join(binds),
        "RUNS": "\n".join(runs),
    }
    (tmp_path / "harness.c").write_text(harness, encoding="utf-8")
    sources = [
        "harness.c", "support.asm", *[f"virtual_{n}.asm" for n in _FUNCTIONS],
        f'"{(ROOT / "stub/src/daedalus_vm.c").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_thunk.asm").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_callout.asm").as_posix()}"',
    ]
    (tmp_path / "CMakeLists.txt").write_text(
        f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_dvm_int_test C ASM_MASM)
add_executable(int_harness {' '.join(sources)})
target_include_directories(int_harness PRIVATE "{(ROOT / 'stub/src').as_posix()}")
target_compile_definitions(int_harness PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_PLAIN_DESCRIPTOR_TEST_ONLY)
target_compile_options(int_harness PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX>)
""",
        encoding="utf-8")
    build = tmp_path / "build"
    configured = subprocess.run(
        ["cmake", "-S", str(tmp_path), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        capture_output=True, text=True, check=False)
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True, text=True, check=False)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    return build / "Release/int_harness.exe"


def test_every_function_lifts_through_the_new_opcodes() -> None:
    expected = {
        "udiv": "udiv128", "sdiv": "sdiv128", "udivm": "udiv128",
        "lzcnt": "lzcnt64", "bsr": "lzcnt64", "bsr32": "bsr32", "cpuid": "cpuid",
        "xgetbv": "xgetbv",
    }
    for name, source in _FUNCTIONS.items():
        code, _ = base._assemble_with_slots(source, 0)
        text = x64_lifter.lift_function(code, base=base.LIFT_BASE, strict_frame=True)
        if name.startswith("cx"):
            opcode = f"cmpxchg{name[2:-1]}"
        elif name.startswith("rep"):
            opcode = f"rep_stos{name[3:]}"
        elif name.startswith("one"):
            opcode = f"store{name[3:]}"
        else:
            opcode = expected[name]
        assert opcode in text.split(), (name, opcode)


@pytest.mark.skipif(os.name != "nt", reason="the production VM bridge is Win64-only")
def test_integer_opcodes_match_the_host_cpu(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not base._visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    executable = _build(tmp_path)
    ran = subprocess.run([str(executable)], capture_output=True, text=True,
                         check=False, timeout=120)
    assert ran.returncode == 0, (
        f"native integer-opcode harness returned {ran.returncode}: {ran.stderr}")
