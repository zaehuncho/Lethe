; Native Win64 call-out for lifted Daedalus functions (opcode `call_import`).
;
;   int daedalus_x64_callout(DaedalusX64Callout *frame)    ; rcx = frame
;
; Called from the interpreter (daedalus_vm.c dvm_x64_callout_service) when a
; lifted function CALLs native code outside its extent. The callee runs on the
; interpreter's stack, below every VM frame, so its own frame can never overlap
; the guest stack reservation the common bridge keeps above the interpreter.
;
; Contract (mirrored by lifter/oracle.py UnicornCallout):
;   * window_bytes (32..4096) are copied from the guest RSP into this frame as
;     the callee's home space + stack arguments, and snapshotted;
;   * XMM0-XMM5, the guest's CF/PF/ZF/SF/OF (other RFLAGS bits stay live) and
;     every guest GPR except RSP are loaded, then the target is CALLed with
;     RSP 16-byte aligned (the callee sees the Win64 entry alignment);
;   * afterwards every GPR except RSP, the full RFLAGS and XMM0-XMM5 are stored
;     back, and every argument-area byte the callee changed is written back to
;     the guest window. Pointer writes into guest memory already landed.
;   * the copies of guest stack data are scrubbed before returning.
;   * MXCSR is never read or written here. The callee runs under the thread's
;     live MXCSR, which is the guest's, and whatever it leaves there -- status
;     flags, or control bits changed by an fesetround-style callee -- is what
;     the guest's later scalar-double instructions compute under, as natively.
;
; Unwinding: this routine's unwind data is a UWOP_PUSH_MACHFRAME whose machine
; frame holds RIP = the original return-site VA and RSP = the guest RSP at the
; CALL. An exception raised by the callee therefore unwinds exactly as if the
; original function were executing natively at that call site (its retained
; RUNTIME_FUNCTION describes the bit-identical guest frame), and the VM frames
; below are abandoned like any other frame that is unwound past. The interpreter
; nonvolatiles saved here are restored only on the normal return path, which
; is the only path that resumes the interpreter.
;
; No relocations: the routine uses only RSP-/register-relative addressing.

PUBLIC daedalus_x64_callout
PUBLIC daedalus_x64_callout_handler
PUBLIC dvm_x64_bsr32
EXTERN dvm_x64_callout_handler_impl:PROC

CALLOUT_WINDOW_BYTES  EQU 4096

F_GPR           EQU 0
F_RFLAGS        EQU 128
F_TARGET        EQU 136
F_RETURN_VA     EQU 144
F_UNWIND_RSP    EQU 152
F_WINDOW        EQU 160
F_XMM           EQU 168

ARITH_FLAGS     EQU 08D5h                 ; CF | PF | ZF | SF | OF

CO_OUT          EQU 0                     ; callee home space + stack arguments
CO_SNAP         EQU CO_OUT + CALLOUT_WINDOW_BYTES
CO_SAVE         EQU CO_SNAP + CALLOUT_WINDOW_BYTES   ; rbx rbp rsi rdi r12-r15
CO_FRAME_PTR    EQU CO_SAVE + 64
CO_TARGET       EQU CO_FRAME_PTR + 8
CO_TMP          EQU CO_TARGET + 8
CO_MACHFRAME    EQU CO_TMP + 8            ; RIP, CS, EFLAGS, RSP, SS
CO_TOTAL        EQU CO_MACHFRAME + 40 + 8 ; == 8 mod 16: aligned CALL below

IF (CO_TOTAL MOD 16) NE 8
    .ERR <daedalus_x64_callout frame breaks Win64 call alignment>
ENDIF

.code

; Language-handler landing pad (called indirectly by the OS dispatcher). On
; the unwind pass the C handler wipes the argument-area copies, the request
; and the abandoned VM (stub/src/daedalus_vm.c).
daedalus_x64_callout_handler PROC
    endbr64
    jmp     dvm_x64_callout_handler_impl
daedalus_x64_callout_handler ENDP

daedalus_x64_callout PROC FRAME:daedalus_x64_callout_handler
    ; Commit the pages this frame spans (ordered, read-only probes), then
    ; write the machine frame and the interpreter nonvolatiles below RSP and
    ; allocate. The unwind codes take effect only after the allocation, so a
    ; stack walk never sees a half-built machine frame.
    test    QWORD PTR [rsp - 1000h], rsp
    test    QWORD PTR [rsp - 2000h], rsp
    test    QWORD PTR [rsp - CO_TOTAL], rsp
    mov     [rsp - CO_TOTAL + CO_FRAME_PTR], rcx
    mov     rax, [rcx + F_TARGET]
    mov     [rsp - CO_TOTAL + CO_TARGET], rax
    mov     rax, [rcx + F_RETURN_VA]
    mov     [rsp - CO_TOTAL + CO_MACHFRAME + 0], rax
    mov     QWORD PTR [rsp - CO_TOTAL + CO_MACHFRAME + 8], 33h
    mov     QWORD PTR [rsp - CO_TOTAL + CO_MACHFRAME + 16], 202h
    mov     rax, [rcx + F_UNWIND_RSP]
    mov     [rsp - CO_TOTAL + CO_MACHFRAME + 24], rax
    mov     QWORD PTR [rsp - CO_TOTAL + CO_MACHFRAME + 32], 2Bh
    sub     rsp, CO_TOTAL
    .pushframe
    .allocstack CO_MACHFRAME
    .endprolog

    mov     [rsp + CO_SAVE + 0], rbx
    mov     [rsp + CO_SAVE + 8], rbp
    mov     [rsp + CO_SAVE + 16], rsi
    mov     [rsp + CO_SAVE + 24], rdi
    mov     [rsp + CO_SAVE + 32], r12
    mov     [rsp + CO_SAVE + 40], r13
    mov     [rsp + CO_SAVE + 48], r14
    mov     [rsp + CO_SAVE + 56], r15

    ; Copy and snapshot the guest argument window.
    mov     rsi, [rcx + F_GPR + 32]
    mov     rdx, [rcx + F_WINDOW]
    xor     r8d, r8d
co_copy:
    cmp     r8, rdx
    jae     co_copy_done
    mov     rax, [rsi + r8]
    mov     [rsp + CO_OUT + r8], rax
    mov     [rsp + CO_SNAP + r8], rax
    add     r8, 8
    jmp     co_copy
co_copy_done:

    movups  xmm0, [rcx + F_XMM + 0]
    movups  xmm1, [rcx + F_XMM + 16]
    movups  xmm2, [rcx + F_XMM + 32]
    movups  xmm3, [rcx + F_XMM + 48]
    movups  xmm4, [rcx + F_XMM + 64]
    movups  xmm5, [rcx + F_XMM + 80]

    ; RFLAGS = live non-arithmetic bits (DF stays clear per Win64) | guest
    ; arithmetic flags. MOV does not touch flags, so they reach the callee.
    pushfq
    pop     rax
    and     rax, NOT ARITH_FLAGS
    mov     rdx, [rcx + F_RFLAGS]
    and     edx, ARITH_FLAGS
    or      rax, rdx
    push    rax
    popfq

    mov     rax, [rcx + F_GPR + 0]
    mov     rdx, [rcx + F_GPR + 16]
    mov     rbx, [rcx + F_GPR + 24]
    mov     rbp, [rcx + F_GPR + 40]
    mov     rsi, [rcx + F_GPR + 48]
    mov     rdi, [rcx + F_GPR + 56]
    mov     r8,  [rcx + F_GPR + 64]
    mov     r9,  [rcx + F_GPR + 72]
    mov     r10, [rcx + F_GPR + 80]
    mov     r11, [rcx + F_GPR + 88]
    mov     r12, [rcx + F_GPR + 96]
    mov     r13, [rcx + F_GPR + 104]
    mov     r14, [rcx + F_GPR + 112]
    mov     r15, [rcx + F_GPR + 120]
    mov     rcx, [rcx + F_GPR + 8]
    call    QWORD PTR [rsp + CO_TARGET]

    mov     [rsp + CO_TMP], rcx
    mov     rcx, [rsp + CO_FRAME_PTR]
    mov     [rcx + F_GPR + 0], rax
    pushfq
    pop     rax
    mov     [rcx + F_RFLAGS], rax
    mov     rax, [rsp + CO_TMP]
    mov     [rcx + F_GPR + 8], rax
    mov     [rcx + F_GPR + 16], rdx
    mov     [rcx + F_GPR + 24], rbx
    mov     [rcx + F_GPR + 40], rbp
    mov     [rcx + F_GPR + 48], rsi
    mov     [rcx + F_GPR + 56], rdi
    mov     [rcx + F_GPR + 64], r8
    mov     [rcx + F_GPR + 72], r9
    mov     [rcx + F_GPR + 80], r10
    mov     [rcx + F_GPR + 88], r11
    mov     [rcx + F_GPR + 96], r12
    mov     [rcx + F_GPR + 104], r13
    mov     [rcx + F_GPR + 112], r14
    mov     [rcx + F_GPR + 120], r15
    movups  [rcx + F_XMM + 0], xmm0
    movups  [rcx + F_XMM + 16], xmm1
    movups  [rcx + F_XMM + 32], xmm2
    movups  [rcx + F_XMM + 48], xmm3
    movups  [rcx + F_XMM + 64], xmm4
    movups  [rcx + F_XMM + 80], xmm5

    ; Write back argument-area bytes the callee changed, then scrub copies.
    mov     rsi, [rcx + F_GPR + 32]
    mov     rdx, [rcx + F_WINDOW]
    xor     r8d, r8d
co_back:
    cmp     r8, rdx
    jae     co_back_done
    mov     al, BYTE PTR [rsp + CO_OUT + r8]
    cmp     al, BYTE PTR [rsp + CO_SNAP + r8]
    je      co_back_next
    mov     BYTE PTR [rsi + r8], al
co_back_next:
    inc     r8
    jmp     co_back
co_back_done:
    xor     eax, eax
    xor     r8d, r8d
co_scrub:
    cmp     r8, rdx
    jae     co_scrub_done
    mov     [rsp + CO_OUT + r8], rax
    mov     [rsp + CO_SNAP + r8], rax
    add     r8, 8
    jmp     co_scrub
co_scrub_done:

    mov     rbx, [rsp + CO_SAVE + 0]
    mov     rbp, [rsp + CO_SAVE + 8]
    mov     rsi, [rsp + CO_SAVE + 16]
    mov     rdi, [rsp + CO_SAVE + 24]
    mov     r12, [rsp + CO_SAVE + 32]
    mov     r13, [rsp + CO_SAVE + 40]
    mov     r14, [rsp + CO_SAVE + 48]
    mov     r15, [rsp + CO_SAVE + 56]
    xor     eax, eax
    add     rsp, CO_TOTAL
    ret
daedalus_x64_callout ENDP

; uint64_t dvm_x64_bsr32(uint64_t destination, uint64_t source)
; The host's BSR r32 with RAX holding the destination first: for a nonzero
; source the 32-bit write zero-extends; for a zero source RAX is whatever this
; CPU leaves (vendors differ on the upper half), which is exactly what the
; guest's own BSR would leave. Leaf: no frame, RSP never moves.
dvm_x64_bsr32 PROC
    mov     rax, rcx
    bsr     eax, edx
    ret
dvm_x64_bsr32 ENDP

IF CO_FRAME_PTR NE 8256
    .ERR <CO_FRAME_PTR must match DVM_X64_CALLOUT_FRAME_PTR_OFFSET>
ENDIF
IF CO_SAVE NE 8192
    .ERR <CO_OUT..CO_SAVE must match DVM_X64_CALLOUT_COPY_BYTES>
ENDIF

END
