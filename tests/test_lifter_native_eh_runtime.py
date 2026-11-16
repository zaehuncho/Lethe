"""Native proof that exceptions see the ORIGINAL frame of a virtualized function.

Each original function below is real x64 with its own language handler (a C
routine standing in for __CxxFrameHandler4 / __GSHandlerCheck). The harness
raises through it natively and through shim -> bridge -> VM, and requires:

* the handler runs in both passes with the same ControlPc (the faulting
  instruction, or the return address of the throwing call) and the same
  EstablisherFrame as natively -- for a fault inside the interpreter (the
  bridge presents the guest frame) and for a native callee's exception (the
  call-out's machine frame);
* every Win64 nonvolatile is restored for the catching frame;
* after the exception has unwound past the VM, no copy of the VM's register
  locals is left in dead stack memory (the VM is wiped on unwind).
"""
from __future__ import annotations

import os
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

# Distinct values the guest loads into r12..r15 right before raising. In the
# VM's locals they sit at offsets 96..127 followed by the CF/ZF/SF/OF locals
# (each 0 or 1) -- a 64-byte signature no CONTEXT record, register spill or
# call-out request reproduces.
_K = (0x5EC1000000000012, 0x5EC1000000000013,
      0x5EC1000000000014, 0x5EC1000000000015)

_FUNCTIONS = {
    # In-VM fault: `mov rax, [rcx]` with rcx = 0.
    "fh": (
        "push rbx; push r12; push r13; push r14; push r15; sub rsp, 0x20; "
        f"mov rbx, 0xB0B; mov r12, {_K[0]}; mov r13, {_K[1]}; "
        f"mov r14, {_K[2]}; mov r15, {_K[3]}; xor eax, eax; mov rax, [rcx]; "
        "add rsp, 0x20; pop r15; pop r14; pop r13; pop r12; pop rbx; ret",
        [],
    ),
    # Native callee raises (RaiseException).
    "fi": (
        "push rbx; push r12; push r13; push r14; push r15; sub rsp, 0x20; "
        f"mov rbx, 0xB0B; mov r12, {_K[0]}; mov r13, {_K[1]}; "
        f"mov r14, {_K[2]}; mov r15, {_K[3]}; xor eax, eax; "
        # The NOP keeps the return address out of the epilogue (MSVC does the
        # same in EH functions: a frame whose IP is in its epilogue is treated
        # as already exited and its handler is not called).
        f"{base._slot_call(0)}; nop; "
        "add rsp, 0x20; pop r15; pop r14; pop r13; pop r12; pop rbx; ret",
        ["c_raise"],
    ),
}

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

__declspec(noinline) void c_raise(void) { RaiseException(0xE0001234u, 0, 0, NULL); }

%(PROGRAMS)s

uint64_t orig_fh(const uint64_t *);
uint64_t virtual_fh(const uint64_t *);
uint64_t orig_fi(void);
uint64_t virtual_fi(void);
int nv_probe(void *fn, uint64_t a, uint64_t b);
void nv_probe_resume(void);

typedef struct {
    LONG first, unwind;
    DWORD64 first_pc, unwind_pc, first_frame, unwind_frame;
} Seen;
static volatile Seen g_seen;

/* Stand-in for the original function's language handler. */
EXCEPTION_DISPOSITION frame_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    (void)context;
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        g_seen.unwind++;
        g_seen.unwind_pc = dispatch->ControlPc;
        g_seen.unwind_frame = (DWORD64)(uintptr_t)frame;
    } else {
        g_seen.first++;
        g_seen.first_pc = dispatch->ControlPc;
        g_seen.first_frame = (DWORD64)(uintptr_t)frame;
    }
    return ExceptionContinueSearch;
}

EXCEPTION_DISPOSITION nv_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (record->ExceptionCode != 0xE0001234u &&
            record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return ExceptionContinueSearch;
    RtlUnwindEx(frame, (PVOID)(uintptr_t)&nv_probe_resume, record,
                (PVOID)(uintptr_t)1, context, dispatch->HistoryTable);
    return ExceptionContinueSearch;
}

/* Search committed dead stack below the caller for the VM-locals signature. */
static __declspec(noinline) int vm_locals_left_behind(void)
{
    static const uint64_t k[4] = {
        UINT64_C(%(K0)s), UINT64_C(%(K1)s), UINT64_C(%(K2)s), UINT64_C(%(K3)s)
    };
    volatile uint8_t probe = 0;
    uint8_t *top = (uint8_t *)(uintptr_t)&probe;
    uint8_t *cursor = top;
    MEMORY_BASIC_INFORMATION info;
    int found = 0;
    while (VirtualQuery(cursor - 1, &info, sizeof(info)) == sizeof(info) &&
           info.State == MEM_COMMIT && !(info.Protect & PAGE_GUARD)) {
        uint8_t *low = (uint8_t *)info.BaseAddress;
        uint64_t *q;
        for (q = (uint64_t *)(uintptr_t)(((uintptr_t)cursor - 64) & ~(uintptr_t)7);
             (uint8_t *)q >= low; q--) {
            if (q[0] == k[0] && q[1] == k[1] && q[2] == k[2] && q[3] == k[3] &&
                    q[4] <= 1 && q[5] <= 1 && q[6] <= 1 && q[7] <= 1)
                found++;
        }
        cursor = low;
        if ((size_t)(top - cursor) > 0x40000)
            break;
    }
    return found;
}

#define BIND(fn) do { \
    desc_##fn.version = DVM_X64_DESCRIPTOR_VERSION; \
    desc_##fn.program_size = (uint32_t)sizeof(program_##fn); \
    desc_##fn.program = program_##fn; \
    desc_##fn.image_base = (const uint8_t *)(uintptr_t)&orig_##fn - LIFT_BASE; \
} while (0)

static int run_case(void *native_fn, void *virtual_fn, DWORD64 expected_pc,
                    int base_code)
{
    Seen native, virt;
    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (nv_probe(native_fn, 0, 0) != 1)
        return base_code + 1;
    memcpy(&native, (const void *)&g_seen, sizeof(native));
    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (nv_probe(virtual_fn, 0, 0) != 1)
        return base_code + 2;
    memcpy(&virt, (const void *)&g_seen, sizeof(virt));
    if (native.first != 1 || native.unwind != 1 || native.first_pc != expected_pc) {
        fprintf(stderr, "native first=%%ld unwind=%%ld pc=%%llx expected=%%llx upc=%%llx\n",
                native.first, native.unwind, (unsigned long long)native.first_pc,
                (unsigned long long)expected_pc, (unsigned long long)native.unwind_pc);
        return base_code + 3;
    }
    if (virt.first != 1 || virt.unwind != 1)
        return base_code + 4;
    if (virt.first_pc != native.first_pc || virt.unwind_pc != native.unwind_pc)
        return base_code + 5;
    if (virt.first_frame != native.first_frame ||
            virt.unwind_frame != native.unwind_frame)
        return base_code + 6;
    if (vm_locals_left_behind() != 0)
        return base_code + 7;
    return 0;
}

int main(void)
{
    int rc;
    BIND(fh); BIND(fi);
    rc = run_case((void *)(uintptr_t)&orig_fh, (void *)(uintptr_t)&virtual_fh,
                  (DWORD64)(uintptr_t)&orig_fh + FH_FAULT_OFFSET, 10);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fi, (void *)(uintptr_t)&virtual_fi,
                  (DWORD64)(uintptr_t)&orig_fi + FI_RETURN_OFFSET, 20);
    if (rc) return rc;
    return 0;
}
"""


def _fault_offsets() -> dict[str, int]:
    from iced_x86 import Decoder, Mnemonic
    offsets = {}
    for name, (source, slots) in _FUNCTIONS.items():
        code, _ = base._assemble_with_slots(source, len(slots))
        for ins in Decoder(64, code, ip=base.LIFT_BASE):
            if name == "fh" and ins.mnemonic == Mnemonic.MOV and ins.op_count == 2 \
                    and ins.op_kind(1) == 24:   # OpKind.MEMORY
                offsets["FH_FAULT_OFFSET"] = ins.ip - base.LIFT_BASE
            if name == "fi" and ins.mnemonic == Mnemonic.CALL:
                offsets["FI_RETURN_OFFSET"] = ins.ip + ins.len - base.LIFT_BASE
    return offsets


def _build(tmp_path: Path) -> Path:
    programs = []
    functions = []
    for name, (source, slots) in _FUNCTIONS.items():
        code, slots_offset = base._assemble_with_slots(source, len(slots))
        x64_lifter.analyze_internal_calls(code, base=base.LIFT_BASE)
        program = daedalus_asm.assemble(
            x64_lifter.lift_function(code, base=base.LIFT_BASE, strict_frame=True))
        programs.append(
            f"static const uint8_t program_{name}[] = {{ "
            + ", ".join(f"0x{b:02X}" for b in program) + " };\n"
            f"DaedalusX64Descriptor desc_{name};"
        )
        functions.append(
            base._masm_function(f"orig_{name}", code, slots_offset, slots)
            .replace(f"orig_{name} PROC FRAME", f"orig_{name} PROC FRAME:frame_handler")
        )
        (tmp_path / f"virtual_{name}.asm").write_text(
            win64_thunk.render_entry_thunk(f"virtual_{name}", f"desc_{name}"),
            encoding="utf-8")
    support = base._SUPPORT_ASM % {"FUNCTIONS": "\n\n".join(functions)}
    support = support.replace(
        "PUBLIC asm_volatiles",
        "PUBLIC asm_volatiles\nEXTERN c_raise:PROC\nEXTERN frame_handler:PROC\n"
        + "\n".join(f"PUBLIC orig_{name}" for name in _FUNCTIONS))
    (tmp_path / "support.asm").write_text(support, encoding="utf-8")
    defines = "\n".join(f"#define {k} {v}" for k, v in _fault_offsets().items())
    harness = _HARNESS % {
        "PROGRAMS": f"#define LIFT_BASE {base.LIFT_BASE}\n{defines}\n" + "\n".join(programs),
        "K0": hex(_K[0]), "K1": hex(_K[1]), "K2": hex(_K[2]), "K3": hex(_K[3]),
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
project(lethe_dvm_eh_test C ASM_MASM)
add_executable(eh_harness {' '.join(sources)})
target_include_directories(eh_harness PRIVATE "{(ROOT / 'stub/src').as_posix()}")
target_compile_definitions(eh_harness PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_PLAIN_DESCRIPTOR_TEST_ONLY)
target_compile_options(eh_harness PRIVATE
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
    return build / "Release/eh_harness.exe"


@pytest.mark.skipif(os.name != "nt", reason="the production VM bridge is Win64-only")
def test_exceptions_present_the_original_frame_and_wipe_the_vm(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not base._visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    executable = _build(tmp_path)
    ran = subprocess.run([str(executable)], check=False, timeout=60)
    assert ran.returncode == 0, f"native EH harness returned {ran.returncode}"
