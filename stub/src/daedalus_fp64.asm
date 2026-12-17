; One-instruction SSE2 scalar-double boundaries for the Daedalus f64 opcodes.
;
; Each routine executes exactly one floating-point instruction of the host CPU
; on 64-bit patterns: RCX = a (the x86 destination operand), RDX = b (the
; source); the result returns in RAX. Unary routines take their operand in RCX.
;
; The instruction runs under the thread's live MXCSR, which is the guest's:
; nothing in the stub reads or writes MXCSR, so the rounding mode, DAZ/FTZ, NaN
; selection and the sticky status flags are the CPU's own, and an unmasked SSE
; exception is raised by the instruction itself with the guest's MXCSR in the
; CONTEXT. These are the only floating-point instructions in the stub
; (tools/stub_mxcsr_audit.py enforces that).
;
; They are written in assembly, not C, because the operand order is
; architecturally visible (ADDSD and MULSD return the FIRST operand's payload
; when both are NaN; MAXSD/MINSD return the SECOND for NaNs and equal zeros)
; and a compiler is free to commute, fold or contract a C expression.
;
; Leaf routines: no frame, RSP never moves, only volatile registers. A fault
; inside one therefore unwinds as a leaf (return address at [RSP]) into the
; interpreter's frame, where the bridge handler presents the guest fault.

OPTION CASEMAP:NONE

PUBLIC dvm_fp64_addsd
PUBLIC dvm_fp64_subsd
PUBLIC dvm_fp64_mulsd
PUBLIC dvm_fp64_divsd
PUBLIC dvm_fp64_maxsd
PUBLIC dvm_fp64_minsd
PUBLIC dvm_fp64_sqrtsd
PUBLIC dvm_fp64_comisd
PUBLIC dvm_fp64_ucomisd
PUBLIC dvm_fp64_cvtsi2sd
PUBLIC dvm_fp64_cvttsd2si32
PUBLIC dvm_fp64_cvttsd2si64
PUBLIC dvm_fp64_cvtss2sd
PUBLIC dvm_fp64_cvtsd2ss

.code

DVM_FP64_BINARY MACRO name, instruction
name PROC
    movq        xmm0, rcx
    movq        xmm1, rdx
    instruction xmm0, xmm1
    movq        rax, xmm0
    ret
name ENDP
ENDM

; RAX = CF | PF << 2 | ZF << 6, the positions those flags have in EFLAGS.
; SETcc and MOVZX leave the flags alone; PUSHFQ is avoided because it would
; move RSP in a frameless leaf.
DVM_FP64_COMPARE MACRO name, instruction
name PROC
    movq        xmm0, rcx
    movq        xmm1, rdx
    instruction xmm0, xmm1
    setb        al
    setp        cl
    sete        dl
    movzx       eax, al
    movzx       ecx, cl
    movzx       edx, dl
    shl         ecx, 2
    shl         edx, 6
    or          eax, ecx
    or          eax, edx
    ret
name ENDP
ENDM

DVM_FP64_BINARY dvm_fp64_addsd, addsd
DVM_FP64_BINARY dvm_fp64_subsd, subsd
DVM_FP64_BINARY dvm_fp64_mulsd, mulsd
DVM_FP64_BINARY dvm_fp64_divsd, divsd
DVM_FP64_BINARY dvm_fp64_maxsd, maxsd
DVM_FP64_BINARY dvm_fp64_minsd, minsd

DVM_FP64_COMPARE dvm_fp64_comisd, comisd
DVM_FP64_COMPARE dvm_fp64_ucomisd, ucomisd

dvm_fp64_sqrtsd PROC
    movq        xmm1, rcx
    sqrtsd      xmm0, xmm1
    movq        rax, xmm0
    ret
dvm_fp64_sqrtsd ENDP

dvm_fp64_cvtsi2sd PROC
    cvtsi2sd    xmm0, rcx
    movq        rax, xmm0
    ret
dvm_fp64_cvtsi2sd ENDP

; The 32-bit form writes EAX, which zero-extends into RAX.
dvm_fp64_cvttsd2si32 PROC
    movq        xmm0, rcx
    cvttsd2si   eax, xmm0
    ret
dvm_fp64_cvttsd2si32 ENDP

dvm_fp64_cvttsd2si64 PROC
    movq        xmm0, rcx
    cvttsd2si   rax, xmm0
    ret
dvm_fp64_cvttsd2si64 ENDP

; CVTSS2SD reads only the low dword of its source; the widening is exact,
; so only #I (signalling NaN) and #D (denormal input, no DAZ) can be raised.
dvm_fp64_cvtss2sd PROC
    movq        xmm1, rcx
    cvtss2sd    xmm0, xmm1
    movq        rax, xmm0
    ret
dvm_fp64_cvtss2sd ENDP

; CVTSD2SS rounds under the live MXCSR (RC, FTZ, DAZ) and can raise #I, #D,
; #O, #U and #P. MOVD zero-extends the single into RAX.
dvm_fp64_cvtsd2ss PROC
    movq        xmm1, rcx
    cvtsd2ss    xmm0, xmm1
    movd        eax, xmm0
    ret
dvm_fp64_cvtsd2ss ENDP

END
