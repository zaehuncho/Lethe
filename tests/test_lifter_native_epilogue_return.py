"""Native proof for native calls that return straight into an epilogue.

Natively, when a call's return address is the first instruction of
`add rsp, N; pop ...; ret`, the unwinder decodes those bytes, treats the frame
as already exiting, does not call its language handler and unwinds by
simulating them. A virtualized function presents that same return address, so
the bytes there must still say "epilogue": the Tier-1 policy keeps them native
(lifter/exception_policy.py) and the planner tombstones everything else.

Each function below exists three times in the harness, with the same unwind
data and language handler:

* `native`: the original bytes, called directly;
* `tomb`:   `E9 rel32` and INT3 everywhere (what an all-INT3 tombstone gives);
* `kept`:   the tombstone the production policy and planner produce.

The same lifted program runs against `tomb` and `kept` through the shipping
shim, bridge, interpreter and call-out. A native callee walks the stack to the
function's frame with RtlVirtualUnwind and then raises; the harness records
which handlers ran in which pass, what the walk saw at the frame (PC, handler,
establisher, the caller's context after unwinding, XMM6-XMM15) and whether the
catching frame got every nonvolatile register back. `kept` must equal `native`
field for field; `tomb` must show the handler being called, so the test fails
if the hazard it guards against stops being reproduced.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifter"))
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

import daedalus_asm  # noqa: E402
import exception_policy  # noqa: E402
import test_lifter_native_callout_runtime as base  # noqa: E402
import unwind_epilogue  # noqa: E402
import virtualization_plan as plan  # noqa: E402
import win64_thunk  # noqa: E402
import x64_lifter  # noqa: E402
from iced_x86 import Decoder, Mnemonic, OpKind, Register  # noqa: E402

LIFT_BASE = base.LIFT_BASE
# Guest r12..r15 right before the call: the VM-locals signature the harness
# searches dead stack memory for (see tests/test_lifter_native_eh_runtime.py).
_K = (0x5EC1000000000012, 0x5EC1000000000013,
      0x5EC1000000000014, 0x5EC1000000000015)
_PROLOG = (
    "push rbx; push r12; push r13; push r14; push r15; sub rsp, 0x20; "
    f"mov rbx, 0xB0B; mov r12, {_K[0]}; mov r13, {_K[1]}; "
    f"mov r14, {_K[2]}; mov r15, {_K[3]}; "
)
_EPILOG = "add rsp, 0x20; pop r15; pop r14; pop r13; pop r12; pop rbx; ret"

# name -> (source, slot targets, language handler, epilogue return sites)
# A slot target starting with "@" is another function of this table: the
# native image calls its native image, a protected image calls its thunk.
_FUNCTIONS = {
    # The callee raises; the call returns straight into the epilogue.
    "ea": (f"{_PROLOG}{base._slot_call(0)}; {_EPILOG}",
           ["asm_home_raise"], "frame_handler", 1),
    # Control: a NOP keeps the return address out of the epilogue.
    "eb": (f"{_PROLOG}{base._slot_call(0)}; nop; {_EPILOG}",
           ["asm_home_raise"], "frame_handler", 0),
    # The smallest frame the policy accepts.
    "ec": (f"sub rsp, 0x28; {base._slot_call(0)}; add rsp, 0x28; ret",
           ["asm_home_raise"], "frame_handler", 1),
    # The callee faults instead of raising.
    "ed": (f"{_PROLOG}{base._slot_call(0)}; {_EPILOG}",
           ["c_fault"], "frame_handler", 1),
    # XMM work runs in the interpreter before the call: whatever it does with
    # vector registers must not reach the unwinder's view of XMM6-XMM15.
    "ex": ("sub rsp, 0x28; movq xmm0, rcx; movaps xmm1, xmm0; pxor xmm2, xmm2; "
           "xorps xmm3, xmm0; cvtdq2pd xmm4, xmm0; psrldq xmm1, 4; "
           "pslldq xmm3, 2; movsd xmm5, xmm4; movups [rsp+0x10], xmm3; "
           f"{base._slot_call(0)}; add rsp, 0x28; ret",
           ["asm_home_raise"], "frame_handler", 1),
    # Two return sites; the argument picks one.
    "et": ("sub rsp, 0x28; test rcx, rcx; jz other; "
           f"{base._slot_call(0)}; add rsp, 0x28; ret; "
           f"other: {base._slot_call(1)}; add rsp, 0x28; ret",
           ["asm_home_raise", "asm_home_raise"], "frame_handler", 2),
    # Nested: the outer function calls another virtualized function, whose own
    # call is followed by a NOP. The inner handler runs, the outer's does not.
    "en": (f"{_PROLOG}{base._slot_call(0)}; {_EPILOG}",
           ["@ei"], "frame_handler", 1),
    "ei": (f"{_PROLOG}{base._slot_call(0)}; nop; {_EPILOG}",
           ["asm_home_raise"], "inner_handler", 0),
    # An internal subroutine. The lifted CALL leaves its return address on the
    # guest stack, so an exception raised under the subroutine walks this
    # function twice: the subroutine's part of the frame, then the function
    # again at that address. The argument picks the subroutine's call or the
    # top-level one, whose return address is the function's epilogue.
    "es": ("sub rsp, 0x28; test rcx, rcx; jz top; call inner; nop; "
           f"top: {base._slot_call(1)}; add rsp, 0x28; ret; "
           f"inner: sub rsp, 0x28; {base._slot_call(0)}; nop; add rsp, 0x28; ret",
           ["asm_home_raise", "asm_home_raise"], "frame_handler", 1),
}
# (case, function, argument)
_CASES = [("ea", "ea", 0), ("eb", "eb", 0), ("ec", "ec", 0), ("ed", "ed", 0),
          ("ex", "ex", 3), ("et-first", "et", 1), ("et-second", "et", 0),
          ("en", "en", 0), ("es-sub", "es", 1), ("es-top", "es", 0)]
# Cases whose exception is raised under an internal subroutine: the function
# is walked at the subroutine's return site and at the internal return
# address, neither of which starts an epilogue.
_SUBROUTINE_CASES = {"es-sub"}
_IMAGES = ("native", "tomb", "kept")

# The policy needs an image to read: the function at LIFT_BASE, an
# EHANDLER|UHANDLER UNWIND_INFO whose handler is `__C_specific_handler` with an
# empty scope table (accepted as resume-free).
_UNWIND_RVA = 0x3000
_HANDLER_THUNK = 0x2000
_HANDLER_SLOT = 0x5000
_FLAGS = exception_policy.UNW_FLAG_EHANDLER | exception_policy.UNW_FLAG_UHANDLER


def _decide(code: bytes):
    """The production Tier-1 decision and call analysis for `code`."""
    memory = bytearray(0x6000)
    memory[LIFT_BASE:LIFT_BASE + len(code)] = code
    memory[_HANDLER_THUNK:_HANDLER_THUNK + 6] = b"\xFF\x25" + struct.pack(
        "<i", _HANDLER_SLOT - (_HANDLER_THUNK + 6))
    info = bytes([1 | (_FLAGS << 3), 4, 0, 0]) + struct.pack(
        "<II", _HANDLER_THUNK, 0)
    memory[_UNWIND_RVA:_UNWIND_RVA + len(info)] = info

    def read(rva: int, size: int) -> bytes:
        if rva < 0 or rva + size > len(memory):
            raise ValueError("outside image")
        return bytes(memory[rva:rva + size])

    names = {_HANDLER_SLOT: "__C_specific_handler"}
    analysis = x64_lifter.analyze_internal_calls(code, base=LIFT_BASE)
    decision = exception_policy.tier1_decision(
        read, names, exception_policy.identifier_for(read, names), LIFT_BASE,
        _UNWIND_RVA, _FLAGS, analysis, tuple(Decoder(64, code, ip=LIFT_BASE)))
    return decision, analysis


def _images(code: bytes) -> tuple[dict[str, bytes], int]:
    """The three byte images of one function and how many sites were kept.
    `kept` comes from the production policy and planner, not from this test."""
    decision, analysis = _decide(code)
    assert decision.reason is None, decision.reason
    spec = plan.FunctionSpec("f", LIFT_BASE, len(code))
    preserved = plan._validate_preserved(spec, code, decision.preserved, analysis)
    displacement = 0x7000 - (LIFT_BASE + plan.TARGET_ENTRY_PATCH_SIZE)
    kept, fragments = plan.tombstone_patches(spec, code, displacement, preserved)
    tomb, _ = plan.tombstone_patches(spec, code, displacement, ())
    assert not fragments and len(kept) == len(tomb) == len(code)
    assert tomb[5:] == b"\xCC" * (len(code) - 5)
    return {"native": code, "tomb": tomb, "kept": kept}, len(preserved)


def _masm_image(name: str, code: bytes, image: bytes, slots_offset: int,
                slot_symbols: list[str], handler: str) -> str:
    """`image` as a PROC FRAME with the unwind directives of `code`'s prolog at
    the same offsets, so every image of a function has identical unwind data."""
    lines = ["ALIGN 16", f"{name} PROC FRAME:{handler}"]
    in_prolog = True
    for ins in Decoder(64, code, ip=LIFT_BASE):
        raw = image[ins.ip - LIFT_BASE:ins.ip - LIFT_BASE + ins.len]
        lines.append("    db " + ", ".join(f"0{b:02X}h" for b in raw))
        if not in_prolog:
            continue
        if ins.mnemonic == Mnemonic.PUSH and ins.op_kind(0) == OpKind.REGISTER:
            lines.append(f"    .pushreg {base._REG_NAMES[ins.op_register(0)]}")
        elif (ins.mnemonic == Mnemonic.SUB and ins.op_kind(0) == OpKind.REGISTER
              and ins.op_register(0) == Register.RSP):
            lines.append(f"    .allocstack {ins.immediate(1)}")
            lines.append("    .endprolog")
            in_prolog = False
        else:
            raise AssertionError(f"unexpected prolog instruction in {name}")
    assert not in_prolog
    padding = slots_offset - len(code)
    if padding:
        lines.append("    db " + ", ".join(["0CCh"] * padding))
    for symbol in slot_symbols:
        lines.append(f"    dq OFFSET {symbol}")
    lines.append(f"{name} ENDP")
    return "\n".join(lines)


_XMM_PATTERN = [bytes([0x60 + index] * 8 + [0xA0 + index] * 8) for index in range(10)]

_SUPPORT_ASM = r"""
EXTERN ep_handler:PROC
EXTERN frame_handler:PROC
EXTERN inner_handler:PROC
EXTERN c_raise:PROC
EXTERN c_fault:PROC
%(EXTERNS)s
PUBLIC ep_probe
PUBLIC ep_probe_resume
PUBLIC asm_home_raise
%(PUBLICS)s

.data
ALIGN 16
ep_xmm_values LABEL XMMWORD
%(XMM_VALUES)s

.code

; int ep_probe(fn, a): set every nonvolatile GPR and XMM6-XMM15 to known
; values and call fn(a). 0/2 = fn returned with them intact/changed; 1/3 = an
; exception was caught by ep_handler (RtlUnwindEx to ep_probe_resume) with
; them intact/changed.
ep_probe PROC FRAME:ep_handler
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
    sub     rsp, 0C8h
    .allocstack 0C8h
%(XMM_SAVES)s
    .endprolog
    mov     rax, rcx
    mov     rcx, rdx
    mov     rbx, 1111h
    mov     rbp, 2222h
    mov     rsi, 3333h
    mov     rdi, 4444h
    mov     r12, 5555h
    mov     r13, 6666h
    mov     r14, 7777h
    mov     r15, 8888h
%(XMM_LOADS)s
    call    rax
    xor     ecx, ecx
    jmp     ep_check
ep_probe_resume::
    mov     ecx, 1
ep_check:
    mov     eax, ecx
    cmp     rbx, 1111h
    jne     ep_bad
    cmp     rbp, 2222h
    jne     ep_bad
    cmp     rsi, 3333h
    jne     ep_bad
    cmp     rdi, 4444h
    jne     ep_bad
    cmp     r12, 5555h
    jne     ep_bad
    cmp     r13, 6666h
    jne     ep_bad
    cmp     r14, 7777h
    jne     ep_bad
    cmp     r15, 8888h
    jne     ep_bad
%(XMM_CHECKS)s
    jmp     ep_done
ep_bad:
    add     eax, 2
ep_done:
%(XMM_RESTORES)s
    add     rsp, 0C8h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
ep_probe ENDP

; A callee that uses its home space, as compiled code may, then raises. A
; leaf: the tail jump leaves no frame of its own behind.
asm_home_raise PROC
    mov     [rsp + 8], rcx
    mov     [rsp + 10h], rdx
    mov     [rsp + 18h], r8
    mov     [rsp + 20h], r9
    jmp     c_raise
asm_home_raise ENDP

%(FUNCTIONS)s

END
"""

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

int ep_probe(void *fn, uint64_t a);
void ep_probe_resume(void);

typedef struct {
    M128A xmm_at[10], xmm_after[10];  /* XMM6..XMM15 at / after the frame */
    DWORD64 pc_offset, establisher, rip, rsp;
    DWORD64 gpr[8];                   /* rbx rbp rsi rdi r12 r13 r14 r15 */
    LONG first, unwind;               /* frame_handler, per pass */
    LONG inner_first, inner_unwind;   /* inner_handler, per pass */
    int walked, walk_handler;
    int reserved[2];
} Seen;
static Seen g_seen;
/* The image of the function under test: its frame is the one the walk and
 * the handler counters describe. */
static const uint8_t *g_begin;
static size_t g_size;

static void count(PEXCEPTION_RECORD record, LONG *first, LONG *unwind)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        (*unwind)++;
    else
        (*first)++;
}

/* Stand-ins for the original functions' language handlers. */
EXCEPTION_DISPOSITION frame_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    (void)frame; (void)context; (void)dispatch;
    count(record, &g_seen.first, &g_seen.unwind);
    return ExceptionContinueSearch;
}

EXCEPTION_DISPOSITION inner_handler(PEXCEPTION_RECORD record, PVOID frame,
                                    PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    (void)frame; (void)context; (void)dispatch;
    count(record, &g_seen.inner_first, &g_seen.inner_unwind);
    return ExceptionContinueSearch;
}

EXCEPTION_DISPOSITION ep_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (record->ExceptionCode != 0xE0001234u &&
            record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return ExceptionContinueSearch;
    RtlUnwindEx(frame, (PVOID)(uintptr_t)&ep_probe_resume, record,
                (PVOID)(uintptr_t)1, context, dispatch->HistoryTable);
    return ExceptionContinueSearch;
}

/* A plain stack walk from the callee to the frame of the function under
 * test: what RtlVirtualUnwind reports there and the caller's context after. */
static __declspec(noinline) void walk_to_frame(void)
{
    CONTEXT context;
    int depth;
    RtlCaptureContext(&context);
    for (depth = 0; depth < 64; depth++) {
        DWORD64 image_base = 0, establisher = 0;
        PVOID handler_data = NULL;
        PEXCEPTION_ROUTINE handler;
        PRUNTIME_FUNCTION entry =
            RtlLookupFunctionEntry(context.Rip, &image_base, NULL);
        int target = context.Rip >= (DWORD64)(uintptr_t)g_begin &&
                     context.Rip < (DWORD64)(uintptr_t)g_begin + g_size;
        if (!entry) {
            context.Rip = *(DWORD64 *)(uintptr_t)context.Rsp;
            context.Rsp += 8;
            continue;
        }
        if (target) {
            g_seen.pc_offset = context.Rip - (DWORD64)(uintptr_t)g_begin;
            memcpy(g_seen.xmm_at, &context.Xmm6, sizeof(g_seen.xmm_at));
        }
        handler = RtlVirtualUnwind(UNW_FLAG_EHANDLER, image_base, context.Rip,
                                   entry, &context, &handler_data, &establisher,
                                   NULL);
        if (target) {
            g_seen.walked = 1;
            g_seen.walk_handler = handler != NULL;
            g_seen.establisher = establisher;
            g_seen.rip = context.Rip;
            g_seen.rsp = context.Rsp;
            g_seen.gpr[0] = context.Rbx; g_seen.gpr[1] = context.Rbp;
            g_seen.gpr[2] = context.Rsi; g_seen.gpr[3] = context.Rdi;
            g_seen.gpr[4] = context.R12; g_seen.gpr[5] = context.R13;
            g_seen.gpr[6] = context.R14; g_seen.gpr[7] = context.R15;
            memcpy(g_seen.xmm_after, &context.Xmm6, sizeof(g_seen.xmm_after));
            return;
        }
    }
}

static volatile int *volatile g_null;

__declspec(noinline) void c_raise(void)
{
    walk_to_frame();
    RaiseException(0xE0001234u, 0, 0, NULL);
}

__declspec(noinline) void c_fault(void)
{
    walk_to_frame();
    *g_null = 1;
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

%(PROGRAMS)s

static void print_xmm(const char *label, const M128A *values)
{
    int i;
    printf(" %%s=", label);
    for (i = 0; i < 10; i++)
        printf("%%016llx%%016llx%%s", (unsigned long long)values[i].Low,
               (unsigned long long)values[i].High, i == 9 ? "" : ",");
}

/* One run: `entry` is what gets called, `image` the function whose frame the
 * unwinder is expected to see. Stack-relative values are printed relative to
 * `anchor`, a local of the common caller. */
static __declspec(noinline) void run(const char *name, const char *image_name,
                                     void *entry, const uint8_t *image,
                                     size_t size, uint64_t argument, int is_vm,
                                     const uint8_t *anchor)
{
    int probe, leftovers, i;
    memset(&g_seen, 0, sizeof(g_seen));
    g_begin = image;
    g_size = size;
    probe = ep_probe(entry, argument);
    leftovers = is_vm ? vm_locals_left_behind() : 0;
    printf("case=%%s image=%%s probe=%%d first=%%ld unwind=%%ld inner_first=%%ld "
           "inner_unwind=%%ld walked=%%d walk_handler=%%d pc=%%llx est=%%llx "
           "rip_is_probe=%%d rsp=%%llx leftovers=%%d gpr=",
           name, image_name, probe, g_seen.first, g_seen.unwind,
           g_seen.inner_first, g_seen.inner_unwind, g_seen.walked,
           g_seen.walk_handler, (unsigned long long)g_seen.pc_offset,
           (unsigned long long)((DWORD64)(uintptr_t)anchor - g_seen.establisher),
           g_seen.rip > (DWORD64)(uintptr_t)&ep_probe &&
               g_seen.rip < (DWORD64)(uintptr_t)&ep_probe_resume,
           (unsigned long long)((DWORD64)(uintptr_t)anchor - g_seen.rsp),
           leftovers);
    for (i = 0; i < 8; i++)
        printf("%%llx%%s", (unsigned long long)g_seen.gpr[i], i == 7 ? "" : ",");
    print_xmm("xmm_at", g_seen.xmm_at);
    print_xmm("xmm_after", g_seen.xmm_after);
    printf("\n");
}

int main(void)
{
    volatile uint8_t anchor = 0;
    const uint8_t *base = (const uint8_t *)(uintptr_t)&anchor;
%(BINDS)s
%(RUNS)s
    return 0;
}
"""


def _symbol(image: str, name: str) -> str:
    return f"orig_{name}" if image == "native" else f"virtual_{image}_{name}"


def _build(tmp_path: Path) -> tuple[Path, dict[str, int]]:
    programs, functions, externs, publics, binds, runs = [], [], set(), [], [], []
    kept_sites = {}
    sizes = {}
    for name, (source, slots, handler, epilogue_sites) in _FUNCTIONS.items():
        code, slots_offset = base._assemble_with_slots(source, len(slots))
        analysis = x64_lifter.analyze_internal_calls(code, base=LIFT_BASE)
        assert len(analysis.external_calls) == len(slots)
        # The layout under test: every call returns straight into an epilogue
        # exactly where the table says it does.
        scanned = [unwind_epilogue.scan(code, site.return_rva - LIFT_BASE).in_epilogue
                   for site in analysis.external_calls]
        assert sum(scanned) == epilogue_sites, (name, scanned)
        images, kept = _images(code)
        kept_sites[name] = kept
        sizes[name] = len(code)
        program = daedalus_asm.assemble(
            x64_lifter.lift_function(code, base=LIFT_BASE, strict_frame=True))
        programs.append(
            f"static const uint8_t program_{name}[] = {{ "
            + ", ".join(f"0x{b:02X}" for b in program) + " };")
        for image in _IMAGES:
            label = f"orig_{name}" if image == "native" else f"{image}_{name}"
            symbols = []
            for slot in slots:
                symbol = _symbol(image, slot[1:]) if slot.startswith("@") else slot
                symbols.append(symbol)
                if symbol.startswith("virtual_"):
                    externs.add(symbol)
            functions.append(_masm_image(
                label, code, images[image], slots_offset, symbols, handler))
            publics.append(label)
            programs.append(f"extern const uint8_t {label}[];")
            if image == "native":
                continue
            programs.append(f"DaedalusX64Descriptor desc_{image}_{name};")
            programs.append(f"uint64_t virtual_{image}_{name}(uint64_t);")
            binds.append(
                f"    desc_{image}_{name}.version = DVM_X64_DESCRIPTOR_VERSION;\n"
                f"    desc_{image}_{name}.program_size = (uint32_t)sizeof(program_{name});\n"
                f"    desc_{image}_{name}.program = program_{name};\n"
                f"    desc_{image}_{name}.image_base = {label} - {LIFT_BASE};")
            (tmp_path / f"virtual_{image}_{name}.asm").write_text(
                win64_thunk.render_entry_thunk(
                    f"virtual_{image}_{name}", f"desc_{image}_{name}"),
                encoding="utf-8")
    for case, name, argument in _CASES:
        for image in _IMAGES:
            label = f"orig_{name}" if image == "native" else f"{image}_{name}"
            entry = label if image == "native" else f"virtual_{image}_{name}"
            runs.append(
                f'    run("{case}", "{image}", (void *)(uintptr_t)&{entry}, {label}, '
                f"{sizes[name]}, {argument}, {int(image != 'native')}, base);")
    offsets = [0x20 + 16 * index for index in range(10)]
    support = _SUPPORT_ASM % {
        "EXTERNS": "\n".join(f"EXTERN {symbol}:PROC" for symbol in sorted(externs)),
        "PUBLICS": "\n".join(f"PUBLIC {symbol}" for symbol in publics),
        "XMM_VALUES": "\n".join(
            "    db " + ", ".join(f"0{b:02X}h" for b in pattern)
            for pattern in _XMM_PATTERN),
        "XMM_SAVES": "\n".join(
            f"    movaps  XMMWORD PTR [rsp + 0{offset:X}h], xmm{6 + index}\n"
            f"    .savexmm128 xmm{6 + index}, 0{offset:X}h"
            for index, offset in enumerate(offsets)),
        "XMM_LOADS": "\n".join(
            f"    movaps  xmm{6 + index}, XMMWORD PTR [ep_xmm_values + {16 * index}]"
            for index in range(10)),
        "XMM_CHECKS": "\n".join(
            f"    movaps  xmm0, xmm{6 + index}\n"
            f"    pcmpeqb xmm0, XMMWORD PTR [ep_xmm_values + {16 * index}]\n"
            "    pmovmskb edx, xmm0\n"
            "    cmp     edx, 0FFFFh\n"
            "    jne     ep_bad"
            for index in range(10)),
        "XMM_RESTORES": "\n".join(
            f"    movaps  xmm{6 + index}, XMMWORD PTR [rsp + 0{offset:X}h]"
            for index, offset in enumerate(offsets)),
        "FUNCTIONS": "\n\n".join(functions),
    }
    (tmp_path / "support.asm").write_text(support, encoding="utf-8")
    harness = _HARNESS % {
        "PROGRAMS": "\n".join(programs), "BINDS": "\n".join(binds),
        "RUNS": "\n".join(runs),
        "K0": hex(_K[0]), "K1": hex(_K[1]), "K2": hex(_K[2]), "K3": hex(_K[3]),
    }
    (tmp_path / "harness.c").write_text(harness, encoding="utf-8")
    thunks = [f"virtual_{image}_{name}.asm"
              for name in _FUNCTIONS for image in _IMAGES if image != "native"]
    sources = [
        "harness.c", "support.asm", *thunks,
        f'"{(ROOT / "stub/src/daedalus_vm.c").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_thunk.asm").as_posix()}"',
        f'"{(ROOT / "stub/src/daedalus_x64_callout.asm").as_posix()}"',
    ]
    (tmp_path / "CMakeLists.txt").write_text(
        f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_dvm_epilogue_test C ASM_MASM)
add_executable(epilogue_harness {' '.join(sources)})
target_include_directories(epilogue_harness PRIVATE "{(ROOT / 'stub/src').as_posix()}")
target_compile_definitions(epilogue_harness PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_PLAIN_DESCRIPTOR_TEST_ONLY)
target_compile_options(epilogue_harness PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4> $<$<COMPILE_LANGUAGE:C>:/WX>)
target_link_options(epilogue_harness PRIVATE /CETCOMPAT)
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
    return build / "Release/epilogue_harness.exe", kept_sites


def _records(output: str) -> dict[tuple[str, str], dict[str, str]]:
    records = {}
    for line in output.splitlines():
        fields = dict(item.split("=", 1) for item in line.split())
        records[(fields.pop("case"), fields.pop("image"))] = fields
    return records


def test_the_policy_keeps_exactly_the_epilogue_return_sites() -> None:
    for name, (source, slots, _handler, epilogue_sites) in _FUNCTIONS.items():
        code, _ = base._assemble_with_slots(source, len(slots))
        decision, _analysis = _decide(code)
        assert decision.reason is None
        assert len(decision.preserved) == epilogue_sites, name


def test_a_frame_smaller_than_the_home_space_is_refused() -> None:
    # The callee owns [RSP, RSP+20h) at the call. Here the epilogue would pop
    # RBX from inside it: natively the unwinder reads whatever the callee
    # stored there, while a call-out runs the callee on a copy of that window.
    code, _ = base._assemble_with_slots(
        f"push rbx; sub rsp, 0x10; mov rbx, 0xB0B; {base._slot_call(0)}; "
        "add rsp, 0x10; pop rbx; ret", 1)
    decision, _analysis = _decide(code)
    assert decision.preserved == ()
    assert decision.reason.endswith(
        "returns into an epilogue of a handler-bearing function: the epilogue "
        "reads stack slots inside the callee's home space (add rsp, 0x10)")


def test_a_subroutine_may_not_keep_its_epilogue_or_return_into_one() -> None:
    # "es" is accepted because its subroutine's native call and its internal
    # call both return to a NOP. Without either NOP the unwinder would decode
    # an epilogue at a PC the function is walked at: kept bytes there would end
    # in an internal return, and an internal return address is never kept.
    source, slots, _handler, _sites = _FUNCTIONS["es"]
    assert source.count("; nop; ") == 2
    without_inner = "; ".join(source.rsplit("; nop; ", 1))
    code, _ = base._assemble_with_slots(without_inner, len(slots))
    decision, _analysis = _decide(code)
    assert decision.preserved == ()
    assert decision.reason.endswith(
        "returns into an epilogue of a handler-bearing function: the epilogue "
        "ends in an internal return, after which the unwinder continues inside "
        "the function")

    code, _ = base._assemble_with_slots(
        "sub rsp, 0x28; call inner; add rsp, 0x28; ret; "
        f"inner: sub rsp, 0x28; {base._slot_call(0)}; nop; add rsp, 0x28; ret", 1)
    decision, analysis = _decide(code)
    call, = analysis.internal_call_rvas
    assert decision.preserved == ()
    assert decision.reason == (
        f"internal call at 0x{call:X} returns into an epilogue of a "
        "handler-bearing function: the unwinder reaches that return address on "
        "the guest stack and would decode the tombstone")


@pytest.mark.skipif(os.name != "nt", reason="the production VM bridge is Win64-only")
def test_kept_epilogue_bytes_make_unwinding_native(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not base._visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    executable, kept_sites = _build(tmp_path)
    ran = subprocess.run([str(executable)], capture_output=True, text=True,
                         check=False, timeout=120)
    assert ran.returncode == 0, (ran.returncode, ran.stdout, ran.stderr)
    records = _records(ran.stdout)
    assert set(records) == {
        (case, image) for case, _name, _arg in _CASES for image in _IMAGES}
    expected_xmm = ",".join(
        pattern[:8][::-1].hex() + pattern[8:][::-1].hex() for pattern in _XMM_PATTERN)

    for case, name, _argument in _CASES:
        native = records[(case, "native")]
        tomb = records[(case, "tomb")]
        kept = records[(case, "kept")]
        in_epilogue = bool(kept_sites[name])
        if case in _SUBROUTINE_CASES:
            # The handler runs for both frames in every image, and the walk's
            # first step ends at the internal return address, not in the probe.
            native_calls = tomb_calls = ("2", "2", "1")
            resumes_in_probe = "0"
        else:
            # Natively the handler is skipped exactly when the return address
            # starts an epilogue; an all-INT3 tombstone always reports and
            # calls it.
            native_calls = ("0" if in_epilogue else "1",) * 3
            tomb_calls = ("1", "1", "1")
            resumes_in_probe = "1"
        for image, record in (("native", native), ("tomb", tomb), ("kept", kept)):
            context = (case, image, record)
            # The exception was caught above the frame with every nonvolatile
            # GPR and XMM6-XMM15 intact, the walk found the frame, the caller
            # resumes in the probe, and no VM state was left on the stack.
            assert record["probe"] == "1", context
            assert record["walked"] == "1", context
            assert record["rip_is_probe"] == resumes_in_probe, context
            assert record["leftovers"] == "0", context
            # What the unwinder saw in XMM6-XMM15 at the frame is what the
            # caller put there (the interpreter does not disturb them).
            assert record["xmm_at"] == expected_xmm, context
            assert record["xmm_after"] == expected_xmm, context
        assert (native["first"], native["unwind"], native["walk_handler"]) == (
            native_calls), (case, native)
        # The fix: the kept image is indistinguishable from the native one.
        assert kept == native, (case, kept, native)
        # The all-INT3 tombstone leaves the same context behind.
        assert (tomb["first"], tomb["unwind"], tomb["walk_handler"]) == (
            tomb_calls), (case, tomb)
        for field in ("pc", "est", "rsp", "gpr", "inner_first", "inner_unwind"):
            assert tomb[field] == native[field], (case, field)
    nested = records[("en", "native")]
    assert (nested["inner_first"], nested["inner_unwind"]) == ("1", "1")
