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
  locals is left in dead stack memory (the VM is wiped on unwind);
* a fault inside the interpreter reaches handlers with the native exception
  code, exception address and register context (GPRs, RIP, RSP, XMM), and a
  guest #DE is raised as STATUS_INTEGER_DIVIDE_BY_ZERO / _OVERFLOW (32- and
  64-bit DIV/IDIV); a fault part-way through REP STOSW presents the CPU's
  RCX/RDI progress, and a faulting LOCK CMPXCHG commits nothing;
* a handler that makes the faulting access valid and continues execution
  retries the guest load, repeatedly; one that continues with changed guest
  registers fails fast instead of diverging.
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

_PROLOG = (
    "push rbx; push r12; push r13; push r14; push r15; sub rsp, 0x20; "
    f"mov rbx, 0xB0B; mov r12, {_K[0]}; mov r13, {_K[1]}; "
    f"mov r14, {_K[2]}; mov r15, {_K[3]}; "
    # Every volatile the fault context carries is set here, so the native and
    # virtualized runs present identical registers.
    "mov r10, 0xA10; mov r11, 0xB11; movq xmm1, r12; "
)
_EPILOG = "add rsp, 0x20; pop r15; pop r14; pop r13; pop r12; pop rbx; ret"
# The same frame with RDI saved too, for REP STOS (which writes RDI).
_PROLOG_RDI = _PROLOG.replace("push rbx; push r12;", "push rbx; push rdi; push r12;") \
                     .replace("sub rsp, 0x20;", "sub rsp, 0x28;")
_EPILOG_RDI = "add rsp, 0x28; pop r15; pop r14; pop r13; pop r12; pop rdi; pop rbx; ret"

# name -> (source, pointer-slot symbols, language handler)
_FUNCTIONS = {
    # In-VM fault: `mov rax, [rcx]` with rcx = 0.
    "fh": (f"{_PROLOG}xor eax, eax; mov rax, [rcx]; {_EPILOG}", [], "frame_handler"),
    # Native callee raises (RaiseException).
    "fi": (
        f"{_PROLOG}xor eax, eax; "
        # The NOP keeps the return address out of the epilogue (MSVC does the
        # same in EH functions: a frame whose IP is in its epilogue is treated
        # as already exited and its handler is not called).
        f"{base._slot_call(0)}; nop; {_EPILOG}",
        ["c_raise"],
        "frame_handler",
    ),
    # In-VM #DE: divide by a zero register.
    "fd": (f"{_PROLOG}xor edx, edx; mov eax, 7; div ecx; {_EPILOG}", [], "frame_handler"),
    # In-VM #DE: INT_MIN / -1 quotient overflow.
    "fo": (
        f"{_PROLOG}mov eax, 0x80000000; mov edx, 0xFFFFFFFF; mov ecx, 0xFFFFFFFF; "
        f"idiv ecx; {_EPILOG}",
        [],
        "frame_handler",
    ),
    # In-VM #DE from the 64-bit udiv128 path: RDX:RAX / RCX with RCX = 0.
    "fq": (f"{_PROLOG}xor edx, edx; mov eax, 7; div rcx; {_EPILOG}", [], "frame_handler"),
    # In-VM #DE from sdiv128: INT64_MIN / -1 overflows the quotient.
    "fv": (
        f"{_PROLOG}mov rax, 0x8000000000000000; mov rdx, -1; mov rcx, -1; "
        f"idiv rcx; {_EPILOG}",
        [],
        "frame_handler",
    ),
    # In-VM fault part-way through REP STOSW: RCX = the last two writable
    # words of a page followed by a no-access page. Natively two words land
    # and the #PF presents RCX = 4, RDI = the page boundary.
    "fs": (
        f"{_PROLOG_RDI}mov rdi, rcx; mov ecx, 6; mov eax, 0x1234; rep stosw; "
        f"{_EPILOG_RDI}",
        [],
        "frame_handler",
    ),
    # In-VM fault in LOCK CMPXCHG through a null pointer: nothing committed.
    "fx": (f"{_PROLOG}xor eax, eax; mov edx, 5; lock cmpxchg [rcx], rdx; {_EPILOG}",
           [], "frame_handler"),
    # In-VM fault its own handler repairs (unprotects the page) and resumes.
    # Stores what it read at [rcx+8].
    "fc": ("push rbx; sub rsp, 0x20; mov rbx, 0xB0B; xor eax, eax; "
           "mov r10d, 10; mov r11d, 11; movq xmm1, rbx; "
           "mov rax, [rcx]; mov [rcx+8], rax; add rsp, 0x20; pop rbx; ret",
           [], "retry_handler"),
}
# The instruction each function's handler sees as the faulting one.
_FAULTING = {"fh": "MOV", "fd": "DIV", "fo": "IDIV", "fc": "MOV",
             "fq": "DIV", "fv": "IDIV", "fs": "STOSW", "fx": "CMPXCHG"}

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
uint64_t orig_fd(void);
uint64_t virtual_fd(void);
uint64_t orig_fo(void);
uint64_t virtual_fo(void);
uint64_t orig_fc(const uint64_t *);
uint64_t virtual_fc(const uint64_t *);
uint64_t orig_fq(void);
uint64_t virtual_fq(void);
uint64_t orig_fv(void);
uint64_t virtual_fv(void);
uint64_t orig_fs(uint16_t *);
uint64_t virtual_fs(uint16_t *);
uint64_t orig_fx(uint64_t *);
uint64_t virtual_fx(uint64_t *);
int nv_probe(void *fn, uint64_t a, uint64_t b);
void nv_probe_resume(void);

typedef struct {
    LONG first, unwind;
    DWORD64 first_pc, unwind_pc, first_frame, unwind_frame;
    DWORD code;
    DWORD64 address;
    CONTEXT context;    /* the first pass's CONTEXT record (filters see this) */
} Seen;
static volatile Seen g_seen;

static void record_first_pass(PEXCEPTION_RECORD record, PVOID frame,
                              PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    g_seen.first++;
    g_seen.first_pc = dispatch->ControlPc;
    g_seen.first_frame = (DWORD64)(uintptr_t)frame;
    g_seen.code = record->ExceptionCode;
    g_seen.address = (DWORD64)(uintptr_t)record->ExceptionAddress;
    memcpy((void *)&g_seen.context, context, sizeof(CONTEXT));
}

/* Stand-in for the original function's language handler. */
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

/* fc's language handler: make the faulting page readable and resume, as a
 * lazy-commit or guard-page handler would. In mode 1 it also changes a guest
 * register first, which the VM cannot apply mid-instruction. */
static uint8_t *g_retry_page;
static int g_retry_mode;
EXCEPTION_DISPOSITION retry_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    DWORD old;
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !g_retry_page)
        return ExceptionContinueSearch;
    record_first_pass(record, frame, context, dispatch);
    if (!VirtualProtect(g_retry_page, 4096, PAGE_READWRITE, &old))
        return ExceptionContinueSearch;
    if (g_retry_mode == 1)
        context->Rbx += 1;
    return ExceptionContinueExecution;
}

EXCEPTION_DISPOSITION nv_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (record->ExceptionCode != 0xE0001234u &&
            record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION &&
            record->ExceptionCode != EXCEPTION_INT_DIVIDE_BY_ZERO &&
            record->ExceptionCode != EXCEPTION_INT_OVERFLOW)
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

/* The fault as a handler sees it: code, address, and the CONTEXT's GPRs, RIP
 * and XMM1 (set by the guest). Arithmetic flags are not compared: the lifter
 * materializes only flags a guest instruction reads. */
static int same_presented_fault(const Seen *native, const Seen *virt)
{
    const DWORD64 *a = &native->context.Rax, *b = &virt->context.Rax;
    int i;
    if (native->code != virt->code || native->address != virt->address ||
            native->context.Rip != virt->context.Rip ||
            native->context.Rip != native->address)
        return 0;
    for (i = 0; i < 16; i++)
        if (a[i] != b[i]) {
            fprintf(stderr, "gpr %%d native=%%llx virtual=%%llx\n", i,
                    (unsigned long long)a[i], (unsigned long long)b[i]);
            return 0;
        }
    return native->context.Xmm1.Low == virt->context.Xmm1.Low &&
           native->context.Xmm1.High == virt->context.Xmm1.High;
}

/* fs's target: the last 4 bytes of a writable page, then a no-access page. */
static uint8_t *g_stos_pages;
static void reset_stos_pages(void)
{
    if (g_stos_pages)
        memset(g_stos_pages + 4096 - 4, 0, 4);
}
static int stos_progress_ok(void)
{
    const uint16_t *tail = (const uint16_t *)(g_stos_pages + 4096 - 4);
    return tail[0] == 0x1234 && tail[1] == 0x1234;
}

static int run_case_arg(void *native_fn, void *virtual_fn, uint64_t arg,
                        DWORD64 expected_pc, DWORD expected_code, int base_code)
{
    static Seen native, virt;
    reset_stos_pages();
    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (nv_probe(native_fn, arg, 0) != 1)
        return base_code + 1;
    if (arg && !stos_progress_ok())
        return base_code + 9;
    memcpy(&native, (const void *)&g_seen, sizeof(native));
    reset_stos_pages();
    memset((void *)&g_seen, 0, sizeof(g_seen));
    if (nv_probe(virtual_fn, arg, 0) != 1)
        return base_code + 2;
    if (arg && !stos_progress_ok())
        return base_code + 9;
    memcpy(&virt, (const void *)&g_seen, sizeof(virt));
    if (native.first != 1 || native.unwind != 1 || native.first_pc != expected_pc ||
            native.code != expected_code) {
        fprintf(stderr, "native first=%%ld unwind=%%ld pc=%%llx expected=%%llx "
                "code=%%lx expected=%%lx\n",
                native.first, native.unwind, (unsigned long long)native.first_pc,
                (unsigned long long)expected_pc, native.code, expected_code);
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
    /* A native callee's exception is raised by the callee itself. */
    if (expected_code != 0xE0001234u && !same_presented_fault(&native, &virt)) {
        fprintf(stderr, "presented code=%%lx/%%lx address=%%llx/%%llx rip=%%llx/%%llx\n",
                native.code, virt.code, (unsigned long long)native.address,
                (unsigned long long)virt.address,
                (unsigned long long)native.context.Rip,
                (unsigned long long)virt.context.Rip);
        return base_code + 8;
    }
    return 0;
}

static int run_case(void *native_fn, void *virtual_fn, DWORD64 expected_pc,
                    DWORD expected_code, int base_code)
{
    return run_case_arg(native_fn, virtual_fn, 0, expected_pc, expected_code,
                        base_code);
}

#define RETRY_VALUE UINT64_C(0x0123456789ABCDEF)

/* 1 when fn returned normally (nonvolatiles intact) having read the value. */
static int retry_once(void *fn)
{
    volatile uint64_t *page = (volatile uint64_t *)g_retry_page;
    DWORD old;
    page[0] = RETRY_VALUE;
    page[1] = 0;
    VirtualProtect(g_retry_page, 4096, PAGE_NOACCESS, &old);
    memset((void *)&g_seen, 0, sizeof(g_seen));
    return nv_probe(fn, (uint64_t)(uintptr_t)g_retry_page, 0) == 0 &&
           page[1] == RETRY_VALUE;
}

/* More resumes than the runtime has fault slots: a slot that leaked would
 * leave a later fault presented as the interpreter's. */
static int run_retry(void)
{
    static Seen native;
    int i;
    g_retry_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                           PAGE_READWRITE);
    if (!g_retry_page)
        return 51;
    if (!retry_once((void *)(uintptr_t)&orig_fc) || g_seen.first != 1)
        return 52;
    memcpy(&native, (const void *)&g_seen, sizeof(native));
    for (i = 0; i < 40; i++) {
        if (!retry_once((void *)(uintptr_t)&virtual_fc) || g_seen.first != 1)
            return 53;
        if (!same_presented_fault(&native, (const Seen *)&g_seen))
            return 54;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int rc;
    DWORD old_protect;
    BIND(fh); BIND(fi); BIND(fd); BIND(fo); BIND(fc);
    BIND(fq); BIND(fv); BIND(fs); BIND(fx);
    if (argc > 1 && strcmp(argv[1], "changed-registers") == 0) {
        g_retry_mode = 1;
        g_retry_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                               PAGE_READWRITE);
        retry_once((void *)(uintptr_t)&virtual_fc);
        return 60;    /* unreachable: the continue handler fails fast */
    }
    rc = run_case((void *)(uintptr_t)&orig_fh, (void *)(uintptr_t)&virtual_fh,
                  (DWORD64)(uintptr_t)&orig_fh + FH_FAULT_OFFSET,
                  EXCEPTION_ACCESS_VIOLATION, 10);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fi, (void *)(uintptr_t)&virtual_fi,
                  (DWORD64)(uintptr_t)&orig_fi + FI_RETURN_OFFSET, 0xE0001234u, 20);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fd, (void *)(uintptr_t)&virtual_fd,
                  (DWORD64)(uintptr_t)&orig_fd + FD_FAULT_OFFSET,
                  EXCEPTION_INT_DIVIDE_BY_ZERO, 30);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fo, (void *)(uintptr_t)&virtual_fo,
                  (DWORD64)(uintptr_t)&orig_fo + FO_FAULT_OFFSET,
                  EXCEPTION_INT_OVERFLOW, 40);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fq, (void *)(uintptr_t)&virtual_fq,
                  (DWORD64)(uintptr_t)&orig_fq + FQ_FAULT_OFFSET,
                  EXCEPTION_INT_DIVIDE_BY_ZERO, 70);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fv, (void *)(uintptr_t)&virtual_fv,
                  (DWORD64)(uintptr_t)&orig_fv + FV_FAULT_OFFSET,
                  EXCEPTION_INT_OVERFLOW, 80);
    if (rc) return rc;
    rc = run_case((void *)(uintptr_t)&orig_fx, (void *)(uintptr_t)&virtual_fx,
                  (DWORD64)(uintptr_t)&orig_fx + FX_FAULT_OFFSET,
                  EXCEPTION_ACCESS_VIOLATION, 90);
    if (rc) return rc;
    g_stos_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE,
                                           PAGE_READWRITE);
    if (!g_stos_pages ||
            !VirtualProtect(g_stos_pages + 4096, 4096, PAGE_NOACCESS, &old_protect))
        return 100;
    rc = run_case_arg((void *)(uintptr_t)&orig_fs, (void *)(uintptr_t)&virtual_fs,
                      (uint64_t)(uintptr_t)(g_stos_pages + 4096 - 4),
                      (DWORD64)(uintptr_t)&orig_fs + FS_FAULT_OFFSET,
                      EXCEPTION_ACCESS_VIOLATION, 110);
    if (rc) return rc;
    return run_retry();
}
"""


def _fault_offsets() -> dict[str, int]:
    from iced_x86 import Decoder, Mnemonic, OpKind
    offsets = {}
    for name, (source, slots, _handler) in _FUNCTIONS.items():
        code, _ = base._assemble_with_slots(source, len(slots))
        for ins in Decoder(64, code, ip=base.LIFT_BASE):
            if name in _FAULTING and ins.mnemonic == getattr(Mnemonic, _FAULTING[name]) \
                    and (ins.mnemonic != Mnemonic.MOV
                         or (ins.op_count == 2 and ins.op_kind(1) == OpKind.MEMORY)):
                offsets[f"{name.upper()}_FAULT_OFFSET"] = ins.ip - base.LIFT_BASE
            if name == "fi" and ins.mnemonic == Mnemonic.CALL:
                offsets["FI_RETURN_OFFSET"] = ins.ip + ins.len - base.LIFT_BASE
    return offsets


def _build(tmp_path: Path) -> Path:
    programs = []
    functions = []
    for name, (source, slots, handler) in _FUNCTIONS.items():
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
            .replace(f"orig_{name} PROC FRAME", f"orig_{name} PROC FRAME:{handler}")
        )
        (tmp_path / f"virtual_{name}.asm").write_text(
            win64_thunk.render_entry_thunk(f"virtual_{name}", f"desc_{name}"),
            encoding="utf-8")
    support = base._SUPPORT_ASM % {"FUNCTIONS": "\n\n".join(functions)}
    support = support.replace(
        "PUBLIC asm_volatiles",
        "PUBLIC asm_volatiles\nEXTERN c_raise:PROC\nEXTERN frame_handler:PROC\n"
        "EXTERN retry_handler:PROC\n"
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
    # __fastfail terminates with STATUS_STACK_BUFFER_OVERRUN.
    changed = subprocess.run([str(executable), "changed-registers"],
                             check=False, timeout=60)
    assert changed.returncode & 0xFFFFFFFF == 0xC0000409, (
        f"resuming with changed guest registers returned {changed.returncode:#x}")
