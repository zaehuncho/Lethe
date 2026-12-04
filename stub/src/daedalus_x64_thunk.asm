; Common Win64 entry bridge for generated Daedalus function shims.
;
; Generated shim contract (see lifter/win64_thunk.py):
;   pushfq
;   sub  rsp, 32                 ; aligned call + Win64 shadow space
;   call daedalus_x64_enter_common
;   jmp  SHORT resume            ; exact two-byte instruction
;   dq   OFFSET descriptor       ; read through return_address + 2
; resume: status 0 = return (add rsp,40; ret); 1 = fail fast; 2 = tail jump:
;   the bridge left the target VA in the function's own home slot
;   [entry RSP + 8]; the shim tears its frame down and, outside its unwind
;   range, executes `jmp qword ptr [rsp + 8]` with every register and the
;   stack exactly as the original `jmp` would leave them.
;
; At common entry the original target-function RSP is 48 bytes above RSP:
; return-to-shim (8) + shadow (32) + saved RFLAGS (8). The bridge captures all
; GPRs before using a scratch register and stores that original RSP in the VM
; context, so [rsp+40] stack arguments and RSP-relative loads retain x64 entry
; semantics. The API commits its context only after a successful HALT.
;
; Guest stack reservation. The lifted function reads and writes its stack frame
; at the same addresses it would use natively: everything below the original
; entry RSP down to DVM_X64_GUEST_STACK_BYTES is guest-owned while the VM runs
; (lifter/x64_lifter.py proves each selected function stays inside it). The
; shim's 48 bytes are the top of that area; this bridge allocates the rest
; (GUEST_RESERVE) above its own private frame, so the guest can never overwrite
; the bridge context, its saved nonvolatiles, or any interpreter frame. Native
; call-outs (daedalus_x64_callout.asm) run below the interpreter.
;
; Exceptions. This frame's unwind data is
;   UWOP_SAVE_NONVOL x8 (slots U_RBX..U_R15) + UWOP_ALLOC + UWOP_PUSH_MACHFRAME
; over an unwind-visible block that starts as the caller's state: the entry
; nonvolatiles, the caller's return address and the caller's RSP. The VM runs in
; daedalus_x64_run_guarded, a frame below this one whose language handler
; (dvm_x64_bridge_handler_impl) rewrites the block with the guest state -- the
; guest's nonvolatiles, the faulting guest instruction's VA and the guest RSP --
; when an exception is raised inside the interpreter. The dispatcher unwinds
; this frame right after that handler returns, so it continues in the ORIGINAL
; function's frame at the faulting IP: that function's retained unwind data and
; language handler (C++ destructors, GS checks) run exactly as natively. On the
; unwind pass the same handler wipes the abandoned VM. The shim's return slot
; is copied at entry and rewritten before RET (the guest may have reused it).
;
; XMM0-XMM15 are captured into the context because lifted VM code models the
; complete legacy vector register file. Volatile XMM0-XMM5 are restored from
; the final VM context (including native call-out results); nonvolatile
; XMM6-XMM15 are restored from private entry copies as the Win64 ABI requires.
;
; On success, volatile GPRs come from the VM, RAX is the function return, and
; Win64 nonvolatiles are restored from private copies. Physical return RFLAGS
; are ABI-volatile; the VM frame retains them only for lifted semantics. On failure,
; the context is still the original capture, GPRs are restored for a controlled
; bridge exit, and status=1 is written into the shim's first shadow slot. The shim owns the final
; legal epilogue or fail-fast path, keeping normal CET call/return pairing.

EXTERN daedalus_vm_exec_x64_paged:PROC
IFDEF DVM_PLAIN_DESCRIPTOR_TEST_ONLY
EXTERN daedalus_vm_exec_x64:PROC
ENDIF
EXTERN dvm_x64_bridge_handler_impl:PROC
PUBLIC daedalus_x64_enter_common
PUBLIC daedalus_x64_run_guarded
PUBLIC daedalus_x64_bridge_handler

DVM_DESCRIPTOR_VERSION_PLAIN EQU 3
DVM_DESCRIPTOR_VERSION_PAGED EQU 4

DVM_X64_GUEST_STACK_BYTES EQU 4096
SHIM_BYTES          EQU 48
GUEST_RESERVE       EQU DVM_X64_GUEST_STACK_BYTES - SHIM_BYTES

CTX                 EQU 40
CTX_RAX             EQU CTX + 0
CTX_RCX             EQU CTX + 8
CTX_RDX             EQU CTX + 16
CTX_RBX             EQU CTX + 24
CTX_RSP             EQU CTX + 32
CTX_RBP             EQU CTX + 40
CTX_RSI             EQU CTX + 48
CTX_RDI             EQU CTX + 56
CTX_R8              EQU CTX + 64
CTX_R9              EQU CTX + 72
CTX_R10             EQU CTX + 80
CTX_R11             EQU CTX + 88
CTX_R12             EQU CTX + 96
CTX_R13             EQU CTX + 104
CTX_R14             EQU CTX + 112
CTX_R15             EQU CTX + 120
CTX_RFLAGS          EQU CTX + 128
CTX_XMM             EQU CTX + 136       ; XMM0..XMM15, 16 bytes each
CTX_VM_STATE        EQU CTX + 392
CTX_UNWIND_SLOTS    EQU CTX + 400
CTX_TAIL_TARGET     EQU CTX + 408       ; DaedalusX64Context is 416 bytes

SAVE_RBX            EQU CTX + 416
SAVE_RBP            EQU SAVE_RBX + 8
SAVE_RSI            EQU SAVE_RBX + 16
SAVE_RDI            EQU SAVE_RBX + 24
SAVE_R12            EQU SAVE_RBX + 32
SAVE_R13            EQU SAVE_RBX + 40
SAVE_R14            EQU SAVE_RBX + 48
SAVE_R15            EQU SAVE_RBX + 56
SAVE_XMM6           EQU SAVE_RBX + 64   ; private Win64-nonvolatile copies
SAVE_XMM7           EQU SAVE_XMM6 + 16
SAVE_XMM8           EQU SAVE_XMM6 + 32
SAVE_XMM9           EQU SAVE_XMM6 + 48
SAVE_XMM10          EQU SAVE_XMM6 + 64
SAVE_XMM11          EQU SAVE_XMM6 + 80
SAVE_XMM12          EQU SAVE_XMM6 + 96
SAVE_XMM13          EQU SAVE_XMM6 + 112
SAVE_XMM14          EQU SAVE_XMM6 + 128
SAVE_XMM15          EQU SAVE_XMM6 + 144
RET_COPY            EQU SAVE_XMM6 + 160 ; private copy of the return-to-shim
U_RBX               EQU RET_COPY + 8    ; unwind-visible nonvolatile slots
U_RBP               EQU U_RBX + 8
U_RSI               EQU U_RBX + 16
U_RDI               EQU U_RBX + 24
U_R12               EQU U_RBX + 32
U_R13               EQU U_RBX + 40
U_R14               EQU U_RBX + 48
U_R15               EQU U_RBX + 56
MACHFRAME           EQU U_RBX + 64      ; RIP, CS, EFLAGS, RSP, SS
PRIVATE_SIZE        EQU MACHFRAME + 40 + 16
FRAME_SIZE          EQU PRIVATE_SIZE + GUEST_RESERVE

IF (FRAME_SIZE MOD 16) NE 8
    .ERR <daedalus_x64_enter_common frame breaks Win64 call alignment>
ENDIF
IF FRAME_SIZE GE 8192
    .ERR <daedalus_x64_enter_common frame needs more than two stack probes>
ENDIF
IF MACHFRAME NE U_RBX + 64
    .ERR <unwind slots must precede the machine frame (DVM_X64_UNWIND_SLOT_COUNT)>
ENDIF

COMMON_RETURN       EQU FRAME_SIZE
SHIM_STATUS         EQU FRAME_SIZE + 8
SHIM_SAVED_RFLAGS   EQU FRAME_SIZE + 40
ORIGINAL_ENTRY_RSP  EQU FRAME_SIZE + 48
CALLER_HOME_SLOT    EQU FRAME_SIZE + 56 ; the function's own rcx home slot

GUARD_FRAME         EQU 56              ; run_guarded: shadow, arg5, context
GUARD_CONTEXT       EQU 40              ; == DVM_X64_GUARD_CONTEXT_OFFSET

.code

; Exported entry: reached from generated shims via `call daedalus_x64_enter_common`
; which the linker patches as an RVA-relative CALL from the shim .text and from
; GetProcAddress-resolved indirect calls from host code. CET-IBT (forward-edge
; CFI) requires every indirect-call target start with `endbr64` (F3 0F 1E FA).
; The pad is a NOP on pre-Tiger-Lake / pre-Zen-3 silicon.
daedalus_x64_enter_common PROC FRAME
    endbr64
    ; Commit the frame's pages (ordered, read-only probes), then build the
    ; unwind-visible block below RSP before allocating it: the unwind codes
    ; apply only after the allocation and must always find a complete block.
    ; Flags are free here; the shim already saved the caller's RFLAGS.
    test    QWORD PTR [rsp - 1000h], rsp
    test    QWORD PTR [rsp - FRAME_SIZE], rsp
    mov     [rsp - FRAME_SIZE + U_RBX], rbx
    mov     [rsp - FRAME_SIZE + U_RBP], rbp
    mov     [rsp - FRAME_SIZE + U_RSI], rsi
    mov     [rsp - FRAME_SIZE + U_RDI], rdi
    mov     [rsp - FRAME_SIZE + U_R12], r12
    mov     [rsp - FRAME_SIZE + U_R13], r13
    mov     [rsp - FRAME_SIZE + U_R14], r14
    mov     [rsp - FRAME_SIZE + U_R15], r15
    mov     [rsp - FRAME_SIZE + CTX_RAX], rax
    mov     rax, [rsp]
    mov     [rsp - FRAME_SIZE + RET_COPY], rax
    mov     rax, [rsp + 48]
    mov     [rsp - FRAME_SIZE + MACHFRAME + 0], rax
    mov     QWORD PTR [rsp - FRAME_SIZE + MACHFRAME + 8], 33h
    mov     rax, [rsp + 40]
    mov     [rsp - FRAME_SIZE + MACHFRAME + 16], rax
    mov     [rsp - FRAME_SIZE + CTX_RFLAGS], rax
    lea     rax, [rsp + 56]
    mov     [rsp - FRAME_SIZE + MACHFRAME + 24], rax
    mov     QWORD PTR [rsp - FRAME_SIZE + MACHFRAME + 32], 2Bh
    lea     rax, [rsp + 48]
    mov     [rsp - FRAME_SIZE + CTX_RSP], rax
    sub     rsp, FRAME_SIZE
    .pushframe
    .allocstack MACHFRAME
    .savereg rbx, U_RBX
    .savereg rbp, U_RBP
    .savereg rsi, U_RSI
    .savereg rdi, U_RDI
    .savereg r12, U_R12
    .savereg r13, U_R13
    .savereg r14, U_R14
    .savereg r15, U_R15
    .endprolog

    ; Capture the remaining GPRs (untouched so far) and XMM0-XMM15.
    mov     [rsp + CTX_RCX], rcx
    mov     [rsp + CTX_RDX], rdx
    mov     [rsp + CTX_RBX], rbx
    mov     [rsp + CTX_RBP], rbp
    mov     [rsp + CTX_RSI], rsi
    mov     [rsp + CTX_RDI], rdi
    mov     [rsp + CTX_R8], r8
    mov     [rsp + CTX_R9], r9
    mov     [rsp + CTX_R10], r10
    mov     [rsp + CTX_R11], r11
    mov     [rsp + CTX_R12], r12
    mov     [rsp + CTX_R13], r13
    mov     [rsp + CTX_R14], r14
    mov     [rsp + CTX_R15], r15
    movups  [rsp + CTX_XMM + 0], xmm0
    movups  [rsp + CTX_XMM + 16], xmm1
    movups  [rsp + CTX_XMM + 32], xmm2
    movups  [rsp + CTX_XMM + 48], xmm3
    movups  [rsp + CTX_XMM + 64], xmm4
    movups  [rsp + CTX_XMM + 80], xmm5
    movups  [rsp + CTX_XMM + 96], xmm6
    movups  [rsp + CTX_XMM + 112], xmm7
    movups  [rsp + CTX_XMM + 128], xmm8
    movups  [rsp + CTX_XMM + 144], xmm9
    movups  [rsp + CTX_XMM + 160], xmm10
    movups  [rsp + CTX_XMM + 176], xmm11
    movups  [rsp + CTX_XMM + 192], xmm12
    movups  [rsp + CTX_XMM + 208], xmm13
    movups  [rsp + CTX_XMM + 224], xmm14
    movups  [rsp + CTX_XMM + 240], xmm15
    mov     QWORD PTR [rsp + CTX_VM_STATE], 0
    lea     rax, [rsp + U_RBX]
    mov     [rsp + CTX_UNWIND_SLOTS], rax

    ; Private copies guarantee the bridge preserves Win64 nonvolatiles even if
    ; lifted bytecode writes their VM slots.
    mov     [rsp + SAVE_RBX], rbx
    mov     [rsp + SAVE_RBP], rbp
    mov     [rsp + SAVE_RSI], rsi
    mov     [rsp + SAVE_RDI], rdi
    mov     [rsp + SAVE_R12], r12
    mov     [rsp + SAVE_R13], r13
    mov     [rsp + SAVE_R14], r14
    mov     [rsp + SAVE_R15], r15
    movups  [rsp + SAVE_XMM6], xmm6
    movups  [rsp + SAVE_XMM7], xmm7
    movups  [rsp + SAVE_XMM8], xmm8
    movups  [rsp + SAVE_XMM9], xmm9
    movups  [rsp + SAVE_XMM10], xmm10
    movups  [rsp + SAVE_XMM11], xmm11
    movups  [rsp + SAVE_XMM12], xmm12
    movups  [rsp + SAVE_XMM13], xmm13
    movups  [rsp + SAVE_XMM14], xmm14
    movups  [rsp + SAVE_XMM15], xmm15

    ; The exact return address is the two-byte short jump. Its following qword
    ; is the generated function's descriptor pointer.
    lea     rcx, [rsp + CTX]
    mov     rdx, [rsp + RET_COPY]
    mov     rdx, [rdx + 2]
    call    daedalus_x64_run_guarded

dvm_check_result:
    test    eax, eax
    jne     dvm_enter_failed

    mov     DWORD PTR [rsp + SHIM_STATUS], 0
    ; A tail jump: the frame is torn down (guest RSP == entry RSP), so the
    ; target goes into the function's own home slot -- caller-allocated space
    ; the function and its tail callee own, whose contents are undefined at a
    ; callee's entry -- and status 2 tells the shim to `jmp [rsp+8]` once its
    ; frame is gone. Every register is restored exactly as for a return.
    mov     rax, [rsp + CTX_TAIL_TARGET]
    test    rax, rax
    jz      dvm_restore_context
    mov     [rsp + CALLER_HOME_SLOT], rax
    mov     DWORD PTR [rsp + SHIM_STATUS], 2
    jmp     dvm_restore_context

dvm_enter_failed:
    ; daedalus_vm_exec_x64 commits nothing on failure, so CTX still contains
    ; the exact incoming volatile register values and the saved flags stay put.
    mov     DWORD PTR [rsp + SHIM_STATUS], 1

dvm_restore_context:
    ; The guest owned the shim's return slot while it ran; restore it before
    ; RET so the return (and the CET shadow-stack comparison) are exact.
    mov     rax, [rsp + RET_COPY]
    mov     [rsp + COMMON_RETURN], rax

    movups  xmm0, [rsp + CTX_XMM + 0]
    movups  xmm1, [rsp + CTX_XMM + 16]
    movups  xmm2, [rsp + CTX_XMM + 32]
    movups  xmm3, [rsp + CTX_XMM + 48]
    movups  xmm4, [rsp + CTX_XMM + 64]
    movups  xmm5, [rsp + CTX_XMM + 80]

    ; XMM6-XMM15 are Win64-nonvolatile: internal lifted writes stay VM-local
    ; while the ABI boundary restores the caller's entry values.
    movups  xmm6, [rsp + SAVE_XMM6]
    movups  xmm7, [rsp + SAVE_XMM7]
    movups  xmm8, [rsp + SAVE_XMM8]
    movups  xmm9, [rsp + SAVE_XMM9]
    movups  xmm10, [rsp + SAVE_XMM10]
    movups  xmm11, [rsp + SAVE_XMM11]
    movups  xmm12, [rsp + SAVE_XMM12]
    movups  xmm13, [rsp + SAVE_XMM13]
    movups  xmm14, [rsp + SAVE_XMM14]
    movups  xmm15, [rsp + SAVE_XMM15]

    ; VM-produced volatile state is observable on success. On failure these are
    ; the original captured values. RSP is restored structurally below.
    mov     rax, [rsp + CTX_RAX]
    mov     rcx, [rsp + CTX_RCX]
    mov     rdx, [rsp + CTX_RDX]
    mov     r8,  [rsp + CTX_R8]
    mov     r9,  [rsp + CTX_R9]
    mov     r10, [rsp + CTX_R10]

    mov     rbx, [rsp + SAVE_RBX]
    mov     rbp, [rsp + SAVE_RBP]
    mov     rsi, [rsp + SAVE_RSI]
    mov     rdi, [rsp + SAVE_RDI]
    mov     r12, [rsp + SAVE_R12]
    mov     r13, [rsp + SAVE_R13]
    mov     r14, [rsp + SAVE_R14]
    mov     r15, [rsp + SAVE_R15]

    mov     r11, [rsp + CTX_R11]
    add     rsp, FRAME_SIZE
    ret
daedalus_x64_enter_common ENDP

; Language-handler landing pad (called indirectly by the OS dispatcher).
daedalus_x64_bridge_handler PROC
    endbr64
    jmp     dvm_x64_bridge_handler_impl
daedalus_x64_bridge_handler ENDP

; int daedalus_x64_run_guarded(DaedalusX64Context *rcx, const descriptor *rdx)
;
; The frame that owns the language handler for faults raised inside the VM.
; Returns the VM status (0 = success), or 1 for a missing/unknown descriptor.
daedalus_x64_run_guarded PROC FRAME:daedalus_x64_bridge_handler
    sub     rsp, GUARD_FRAME
    .allocstack GUARD_FRAME
    .endprolog
    mov     [rsp + GUARD_CONTEXT], rcx
    mov     r11, rdx
    test    r11, r11
    jz      dvm_guard_failed
    cmp     DWORD PTR [r11], DVM_DESCRIPTOR_VERSION_PAGED
    je      dvm_enter_paged
IFDEF DVM_PLAIN_DESCRIPTOR_TEST_ONLY
    cmp     DWORD PTR [r11], DVM_DESCRIPTOR_VERSION_PLAIN
    jne     dvm_guard_failed

    mov     r8, rcx                  ; context
    mov     edx, DWORD PTR [r11 + 4] ; program_size
    mov     rcx, QWORD PTR [r11 + 8] ; program
    mov     r9, QWORD PTR [r11 + 16] ; loader-relocated image base
    test    r9, r9
    jz      dvm_guard_failed
    call    daedalus_vm_exec_x64
    jmp     dvm_guard_done
ELSE
    jmp     dvm_guard_failed
ENDIF

dvm_enter_paged:
    mov     r9, rcx                  ; context
    mov     edx, DWORD PTR [r11 + 4] ; envelope_size (trusted outer section)
    mov     rcx, QWORD PTR [r11 + 8] ; authenticated page envelope
    lea     r8, [r11 + 16]           ; descriptor-bound expected program_id
    mov     rax, QWORD PTR [r11 + 32] ; fifth arg: loader-relocated image base
    test    rax, rax
    jz      dvm_guard_failed
    mov     QWORD PTR [rsp + 32], rax
    call    daedalus_vm_exec_x64_paged
    jmp     dvm_guard_done

dvm_guard_failed:
    mov     eax, 1

dvm_guard_done:
    mov     QWORD PTR [rsp + GUARD_CONTEXT], 0
    add     rsp, GUARD_FRAME
    ret
daedalus_x64_run_guarded ENDP

END
