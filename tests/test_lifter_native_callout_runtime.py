"""Native runtime proof for lifted native call-outs.

Each original function below is real, executable x64 inside the harness (its
MASM PROC FRAME gives it genuine unwind data, like a source function whose
RUNTIME_FUNCTION the packer retains). The harness calls it natively and through
the generated shim -> common bridge -> Daedalus VM -> `call_import` call-out,
and requires identical results. It also raises exceptions from a native callee
and from inside the VM, catches them in a frame above the virtualized function
with a language handler that unwinds to a known continuation, and checks that
every Win64 nonvolatile register was restored exactly.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter  # noqa: E402
from iced_x86 import Decoder, Mnemonic, OpKind, Register  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
LIFT_BASE = 0x1000
_REG_NAMES = {
    Register.RBX: "rbx", Register.RBP: "rbp", Register.RSI: "rsi",
    Register.RDI: "rdi", Register.R12: "r12", Register.R13: "r13",
    Register.R14: "r14", Register.R15: "r15",
}


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        return False
    probe = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False,
    )
    return probe.returncode == 0 and bool(probe.stdout.strip())


def _slot_call(slot_index: int) -> str:
    return f"%%SLOT{slot_index}%%"


def _slot_tail(slot_index: int) -> str:
    """A top-level tail jump through pointer slot n (`jmp qword ptr [rip+d]`)."""
    return f"%%TAIL{slot_index}%%"


def _assemble_with_slots(source: str, slot_count: int) -> tuple[bytes, int]:
    """Assemble `source` at LIFT_BASE; each %%SLOTn%% becomes
    `call qword ptr [rip+disp]` aimed at pointer slot n placed (8-aligned)
    right after the code. Returns (code, slots_offset)."""
    text = source
    for index in range(slot_count):
        text = text.replace(_slot_call(index), ".byte 0xFF, 0x15, 0, 0, 0, 0")
        text = text.replace(_slot_tail(index), ".byte 0xFF, 0x25, 0, 0, 0, 0")
    draft, _ = _KS.asm(text, addr=LIFT_BASE)
    code = bytearray(draft)
    slots_offset = (len(code) + 7) & ~7
    calls = [
        ins for ins in Decoder(64, bytes(code), ip=LIFT_BASE)
        if ins.mnemonic in (Mnemonic.CALL, Mnemonic.JMP)
        and ins.op_kind(0) == OpKind.MEMORY
    ]
    order = []
    remaining = source
    while "%%SLOT" in remaining or "%%TAIL" in remaining:
        found = [remaining.find(tag) for tag in ("%%SLOT", "%%TAIL")]
        begin = min(index for index in found if index >= 0)
        start = begin + len("%%SLOT")
        end = remaining.index("%%", start)
        order.append(int(remaining[start:end]))
        remaining = remaining[end + 2:]
    assert len(order) == len(calls)
    for ins, slot_index in zip(calls, order):
        slot_va = LIFT_BASE + slots_offset + 8 * slot_index
        disp = slot_va - (ins.ip + ins.len)
        offset = ins.ip - LIFT_BASE + 2
        code[offset:offset + 4] = struct.pack("<i", disp)
    return bytes(code), slots_offset


def _masm_function(name: str, code: bytes, slots_offset: int,
                   slot_symbols: list[str]) -> str:
    """Emit `code` as a PROC FRAME with unwind directives for its prolog,
    followed by its pointer slots."""
    lines = ["ALIGN 16", f"{name} PROC FRAME"]
    instructions = list(Decoder(64, code, ip=LIFT_BASE))
    in_prolog = True
    for ins in instructions:
        raw = code[ins.ip - LIFT_BASE:ins.ip - LIFT_BASE + ins.len]
        lines.append("    db " + ", ".join(f"0{b:02X}h" for b in raw))
        if not in_prolog:
            continue
        if ins.mnemonic == Mnemonic.PUSH and ins.op_kind(0) == OpKind.REGISTER:
            lines.append(f"    .pushreg {_REG_NAMES[ins.op_register(0)]}")
        elif (ins.mnemonic == Mnemonic.MOV and ins.op_register(0) == Register.RBP
              and ins.op_kind(1) == OpKind.REGISTER
              and ins.op_register(1) == Register.RSP):
            lines.append("    .setframe rbp, 0")
        elif (ins.mnemonic == Mnemonic.SUB and ins.op_kind(0) == OpKind.REGISTER
              and ins.op_register(0) == Register.RSP):
            lines.append(f"    .allocstack {ins.immediate(1)}")
            lines.append("    .endprolog")
            in_prolog = False
        else:
            raise AssertionError(f"unexpected prolog instruction in {name}")
    assert not in_prolog, f"{name} needs a sub rsp prolog terminator"
    padding = slots_offset - len(code)
    if padding:
        lines.append("    db " + ", ".join(["0CCh"] * padding))
    for symbol in slot_symbols:
        lines.append(f"    dq OFFSET {symbol}")
    lines.append(f"{name} ENDP")
    return "\n".join(lines)


# name -> (source, slot symbols)
_FUNCTIONS = {
    "fa": (
        "push rbx; push rsi; sub rsp, 0x48; mov rbx, rcx; mov rsi, rdx; "
        "mov qword ptr [rsp+0x20], r8; mov qword ptr [rsp+0x28], r9; "
        "mov rcx, rbx; mov rdx, rsi; mov r8d, 3; mov r9d, 4; "
        f"{_slot_call(0)}; mov rsi, rax; "
        "mov qword ptr [rsp+0x30], 0; lea rcx, [rsp+0x30]; "
        f"{_slot_call(1)}; add rsi, [rsp+0x30]; add rsi, rax; add rsi, rbx; "
        "mov rax, rsi; add rsp, 0x48; pop rsi; pop rbx; ret",
        ["c_sum6", "c_store"],
    ),
    "fb": (
        "push rbp; mov rbp, rsp; sub rsp, 0x700; mov [rbp-8], rcx; "
        "mov qword ptr [rsp+0x20], 99; mov qword ptr [rsp], 0x77; "
        "mov [rsp+0x40], rdx; mov [rsp+8], rdx; "
        f"{_slot_call(0)}; mov rcx, [rbp-8]; add rcx, [rsp+0x40]; "
        "add rcx, [rsp]; mov rax, rcx; mov rsp, rbp; pop rbp; ret",
        ["c_half"],
    ),
    "fc": (
        "push rbx; push rdi; push r12; sub rsp, 0x20; mov rbx, 0xB0B; "
        "mov rdi, 0xD0D; mov r12, 0x1212; "
        f"{_slot_call(0)}; xor eax, eax; add rsp, 0x20; pop r12; pop rdi; "
        "pop rbx; ret",
        ["c_raise"],
    ),
    "fd": (
        "push rbx; sub rsp, 0x20; mov rbx, 0x5555; mov rax, [rcx]; "
        "add rsp, 0x20; pop rbx; ret",
        [],
    ),
    "fe": (
        "push rbx; sub rsp, 0x20; "
        f"{_slot_call(0)}; adc rax, rdx; add rax, r8; add rax, r9; add rax, r10; "
        "add rax, r11; setc bl; movzx ebx, bl; add rax, rbx; add rsp, 0x20; "
        "pop rbx; ret",
        ["asm_volatiles"],
    ),
    "ff": (
        "sub rsp, 0x28; "
        f"{_slot_call(0)}; add rax, 5; add rsp, 0x28; ret",
        ["c_from_double"],
    ),
    # Tail jumps: the frame is torn down, then control leaves for the callee,
    # which returns straight to the original caller.
    "fg": (
        "push rbx; sub rsp, 0x20; mov rbx, rcx; lea rcx, [rbx+rdx*2]; "
        "mov rdx, 0x77; add rsp, 0x20; pop rbx; "
        f"{_slot_tail(0)}",
        ["c_tail"],
    ),
    # Six arguments, two on the stack: swap pairs, including the caller-owned
    # stack-argument slots, then tail-call c_sum6.
    "fh": (
        "sub rsp, 0x28; mov rax, rcx; mov rcx, rdx; mov rdx, rax; "
        "mov rax, r8; mov r8, r9; mov r9, rax; add rsp, 0x28; "
        "mov rax, [rsp+0x28]; mov r10, [rsp+0x30]; mov [rsp+0x28], r10; "
        f"mov [rsp+0x30], rax; {_slot_tail(0)}",
        ["c_sum6"],
    ),
    # The tail callee raises: the virtualized frame is already gone, so the
    # exception unwinds from the callee straight to the caller.
    "fi": (
        "push rbx; sub rsp, 0x20; mov rbx, 0x999; add rsp, 0x20; pop rbx; "
        f"{_slot_tail(0)}",
        ["c_raise"],
    ),
    # Return on one path, tail jump on the other.
    "fj": (
        "sub rsp, 0x28; test rcx, rcx; jz skip; add rsp, 0x28; "
        f"{_slot_tail(0)}; skip: mov eax, 0x55; add rsp, 0x28; ret",
        ["c_tail"],
    ),
}


_HARNESS = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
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

__declspec(noinline) uint64_t c_sum6(uint64_t a, uint64_t b, uint64_t c,
                                     uint64_t d, uint64_t e, uint64_t f)
{ return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f; }
__declspec(noinline) uint64_t c_store(uint64_t *p) { *p = 0x1234; return 7; }
__declspec(noinline) double c_half(uint64_t x) { return (double)x * 0.5; }
__declspec(noinline) void c_raise(void) { RaiseException(0xE0001234u, 0, 0, NULL); }
__declspec(noinline) uint64_t c_from_double(double x) { return (uint64_t)(x * 4.0); }
__declspec(noinline) uint64_t c_tail(uint64_t a, uint64_t b) { return a * 3 + b; }

%(PROGRAMS)s

uint64_t orig_fa(uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t virtual_fa(uint64_t, uint64_t, uint64_t, uint64_t);
double orig_fb(uint64_t, uint64_t);
double virtual_fb(uint64_t, uint64_t);
uint64_t orig_fc(void);
uint64_t virtual_fc(void);
uint64_t orig_fd(const uint64_t *);
uint64_t virtual_fd(const uint64_t *);
uint64_t orig_fe(void);
uint64_t virtual_fe(void);
uint64_t orig_ff(double);
uint64_t virtual_ff(double);
uint64_t orig_fg(uint64_t, uint64_t);
uint64_t virtual_fg(uint64_t, uint64_t);
uint64_t orig_fh(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t virtual_fh(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t orig_fi(void);
uint64_t virtual_fi(void);
uint64_t orig_fj(uint64_t, uint64_t);
uint64_t virtual_fj(uint64_t, uint64_t);
int nv_probe(void *fn, uint64_t a, uint64_t b);
void nv_probe_resume(void);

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

#define BIND(fn) do { \
    desc_##fn.version = DVM_X64_DESCRIPTOR_VERSION; \
    desc_##fn.program_size = (uint32_t)sizeof(program_##fn); \
    desc_##fn.program = program_##fn; \
    desc_##fn.image_base = (const uint8_t *)(uintptr_t)&orig_##fn - LIFT_BASE; \
} while (0)

int main(void)
{
    static const uint64_t args[][4] = {
        { 1, 2, 3, 4 },
        { 0x1111, 0x2222, 0x3333, 0x4444 },
        { UINT64_C(0xFFFFFFFFFFFFFF00), 7, UINT64_C(0x8000000000000000), 9 },
    };
    unsigned int i;
    uint64_t poison = 0;

    BIND(fa); BIND(fb); BIND(fc); BIND(fd); BIND(fe); BIND(ff);
    BIND(fg); BIND(fh); BIND(fi); BIND(fj);

    for (i = 0; i < sizeof(args) / sizeof(args[0]); i++) {
        if (virtual_fa(args[i][0], args[i][1], args[i][2], args[i][3])
                != orig_fa(args[i][0], args[i][1], args[i][2], args[i][3]))
            return 10 + (int)i;
        if (virtual_fb(args[i][0], args[i][1]) != orig_fb(args[i][0], args[i][1]))
            return 20 + (int)i;
        if (virtual_ff((double)args[i][1] + 0.25) != orig_ff((double)args[i][1] + 0.25))
            return 30 + (int)i;
    }
    if (virtual_fe() != orig_fe())
        return 40;
    for (i = 0; i < sizeof(args) / sizeof(args[0]); i++) {
        if (virtual_fg(args[i][0], args[i][1]) != orig_fg(args[i][0], args[i][1]))
            return 90 + (int)i;
        if (virtual_fh(args[i][0], args[i][1], args[i][2], args[i][3], 5, 6)
                != orig_fh(args[i][0], args[i][1], args[i][2], args[i][3], 5, 6))
            return 93 + (int)i;
        if (virtual_fj(args[i][0] & 1, args[i][1]) != orig_fj(args[i][0] & 1, args[i][1]))
            return 96 + (int)i;
    }
    /* Tail jumps keep every nonvolatile and the caller's frame exact. */
    if (nv_probe((void *)(uintptr_t)&virtual_fg, 5, 6) != 0)
        return 52;
    if (nv_probe((void *)(uintptr_t)&virtual_fj, 0, 6) != 0
            || nv_probe((void *)(uintptr_t)&virtual_fj, 1, 6) != 0)
        return 53;
    if (nv_probe((void *)(uintptr_t)&orig_fi, 0, 0) != 1)
        return 62;
    if (nv_probe((void *)(uintptr_t)&virtual_fi, 0, 0) != 1)
        return 63;
    /* Normal return: every nonvolatile survives the virtualized call. */
    if (nv_probe((void *)(uintptr_t)&virtual_fa, 5, 6) != 0)
        return 50;
    if (nv_probe((void *)(uintptr_t)&virtual_fb, 5, 6) != 0)
        return 51;
    /* Exception from a native callee unwinds through the virtualized frame
     * exactly like the native original (restores rbx/rdi/r12 from the guest
     * frame through the retained unwind data). */
    if (nv_probe((void *)(uintptr_t)&orig_fc, 0, 0) != 1)
        return 60;
    if (nv_probe((void *)(uintptr_t)&virtual_fc, 0, 0) != 1)
        return 61;
    /* A guest memory fault inside the interpreter unwinds via the bridge's
     * machine frame straight to the caller. */
    if (nv_probe((void *)(uintptr_t)&orig_fd, 0, 0) != 1)
        return 70;
    if (nv_probe((void *)(uintptr_t)&virtual_fd, 0, 0) != 1)
        return 71;
    poison = 0x4242;
    if (virtual_fd(&poison) != 0x4242)
        return 72;
    /* The virtualized paths still work after exceptions abandoned VM frames. */
    if (virtual_fa(1, 2, 3, 4) != orig_fa(1, 2, 3, 4))
        return 80;
    return 0;
}
"""

_SUPPORT_ASM = r"""
EXTERN nv_handler:PROC
PUBLIC nv_probe
PUBLIC nv_probe_resume
PUBLIC asm_volatiles

.code

; int nv_probe(fn, a, b): set every nonvolatile to a known value, call fn(a, b,
; 3, 4). 0/3 = returned normally with nonvolatiles intact/corrupted; 1/2 =
; exception caught by nv_handler (RtlUnwindEx to nv_probe_resume, RAX = 1)
; with nonvolatiles intact/corrupted.
nv_probe PROC FRAME:nv_handler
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
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8d, 3
    mov     r9d, 4
    mov     rbx, 1111h
    mov     rbp, 2222h
    mov     rsi, 3333h
    mov     rdi, 4444h
    mov     r12, 5555h
    mov     r13, 6666h
    mov     r14, 7777h
    mov     r15, 8888h
    call    rax
    xor     ecx, ecx
    jmp     nv_check
nv_probe_resume::
    mov     ecx, 1
nv_check:
    mov     eax, ecx
    cmp     rbx, 1111h
    jne     nv_bad
    cmp     rbp, 2222h
    jne     nv_bad
    cmp     rsi, 3333h
    jne     nv_bad
    cmp     rdi, 4444h
    jne     nv_bad
    cmp     r12, 5555h
    jne     nv_bad
    cmp     r13, 6666h
    jne     nv_bad
    cmp     r14, 7777h
    jne     nv_bad
    cmp     r15, 8888h
    jne     nv_bad
    jmp     nv_done
nv_bad:
    add     eax, 2
nv_done:
    add     rsp, 28h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
nv_probe ENDP

; Leaf callee that sets every volatile GPR and leaves CF=1, ZF=1.
asm_volatiles PROC
    mov     rdx, 10h
    mov     r8, 200h
    mov     r9, 3000h
    mov     r10, 40000h
    mov     r11, 500000h
    mov     rax, -1
    add     rax, 1
    mov     rax, 6000000h
    ret
asm_volatiles ENDP

%(FUNCTIONS)s

END
"""


@pytest.mark.skipif(os.name != "nt", reason="the production VM bridge is Win64-only")
def test_native_callouts_match_original_functions(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")

    programs = []
    functions = []
    for name, (source, slots) in _FUNCTIONS.items():
        code, slots_offset = _assemble_with_slots(source, len(slots))
        analysis = x64_lifter.analyze_internal_calls(code, base=LIFT_BASE)
        assert len(analysis.external_calls) + len(analysis.tail_exits) == len(slots)
        program = daedalus_asm.assemble(
            x64_lifter.lift_function(code, base=LIFT_BASE, strict_frame=True))
        programs.append(
            f"static const uint8_t program_{name}[] = {{ "
            + ", ".join(f"0x{b:02X}" for b in program) + " };\n"
            f"DaedalusX64Descriptor desc_{name};"
        )
        functions.append(_masm_function(f"orig_{name}", code, slots_offset, slots))
        (tmp_path / f"virtual_{name}.asm").write_text(
            win64_thunk.render_entry_thunk(f"virtual_{name}", f"desc_{name}"),
            encoding="utf-8",
        )
    extern_slots = sorted({sym for _src, slots in _FUNCTIONS.values() for sym in slots}
                          - {"asm_volatiles"})
    support = _SUPPORT_ASM % {"FUNCTIONS": "\n\n".join(functions)}
    support = support.replace(
        "PUBLIC asm_volatiles",
        "PUBLIC asm_volatiles\n"
        + "\n".join(f"EXTERN {sym}:PROC" for sym in extern_slots)
        + "\n" + "\n".join(f"PUBLIC orig_{name}" for name in _FUNCTIONS),
    )
    (tmp_path / "support.asm").write_text(support, encoding="utf-8")
    harness = _HARNESS % {
        "PROGRAMS": f"#define LIFT_BASE {LIFT_BASE}\n" + "\n".join(programs)
    }
    (tmp_path / "harness.c").write_text(harness, encoding="utf-8")

    sources = [
        "harness.c", "support.asm",
        *[f"virtual_{name}.asm" for name in _FUNCTIONS],
        f'"{(ROOT / "stub/src/daedalus_vm.c").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_thunk.asm").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_callout.asm").as_posix()}"',
    ]
    (tmp_path / "CMakeLists.txt").write_text(
        f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_dvm_callout_test C ASM_MASM)
add_executable(callout_harness {' '.join(sources)})
target_include_directories(callout_harness PRIVATE "{(ROOT / 'stub/src').as_posix()}")
target_compile_definitions(callout_harness PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_PLAIN_DESCRIPTOR_TEST_ONLY)
target_compile_options(callout_harness PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX>)
target_link_options(callout_harness PRIVATE /CETCOMPAT)
""",
        encoding="utf-8",
    )
    build = tmp_path / "build"
    configured = subprocess.run(
        ["cmake", "-S", str(tmp_path), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        capture_output=True, text=True, check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True, text=True, check=False,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    ran = subprocess.run([str(build / "Release/callout_harness.exe")],
                         check=False, timeout=60)
    assert ran.returncode == 0, f"native call-out harness returned {ran.returncode}"
