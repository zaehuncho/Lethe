; Common Win64 entry bridge for generated Daedalus function shims.
;
; Generated shim contract (see lifter/win64_thunk.py):
;   pushfq
;   sub  rsp, 32                 ; aligned call + Win64 shadow space
;   call daedalus_x64_enter_common
;   jmp  SHORT resume            ; exact two-byte instruction
;   dq   OFFSET descriptor       ; read through return_address + 2
;
; LOCKSTEP ABI: the entry authentication below encodes the byte offsets of the
; five shim bytes before the CALL, the five-byte CALL itself, and the two-byte
; resume jump. lifter/win64_thunk.py owns that layout. Any byte or offset
; change there must be a deliberate joint edit with this file and its tests.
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
; daedalus_x64_enter_common_large is the same bridge (one macro builds both)
; with DVM_X64_GUEST_STACK_BYTES_LARGE reserved, for functions whose prologue
; is a proven `mov eax, N; call __chkstk; sub rsp, rax`; its validator commits
; that frame page by page, since the VM never runs the guest's own probe.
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
; language handler (C++ destructors, GS checks) run exactly as natively. The
; same handler rewrites the exception address and CONTEXT to the guest's, and
; daedalus_x64_continue_handler restores the interpreter if a handler resumes
; the fault. On the unwind pass the handler wipes the abandoned VM. The shim's return slot
; is copied at entry and rewritten before RET (the guest may have reused it).
;
; XMM0-XMM15 are captured into the context because lifted VM code models the
; complete legacy vector register file. Volatile XMM0-XMM5 are restored from
; the final VM context (including native call-out results); nonvolatile
; XMM6-XMM15 are restored from private entry copies as the Win64 ABI requires.
;
; MXCSR is not part of the context and is never read or written by the bridge,
; the interpreter or the call-out: the thread's live MXCSR is the guest's from
; entry to exit. Lifted scalar-double instructions execute the host instruction
; under it (daedalus_fp64.asm), so the caller's rounding mode and exception
; masks apply inside the function and its status flags are visible afterwards.
;
; On success, volatile GPRs come from the VM, RAX is the function return, and
; Win64 nonvolatiles are restored from private copies. Physical return RFLAGS
; are ABI-volatile; the VM frame retains them only for lifted semantics. On failure,
; the context is still the original capture, GPRs are restored for a controlled
; bridge exit, and status=1 is written into the shim's first shadow slot. The shim owns the final
; legal epilogue or fail-fast path, keeping normal CET call/return pairing.

EXTERN daedalus_vm_exec_x64_paged:PROC
IFDEF DVM_BLOCK_RUNTIME
EXTERN daedalus_vm_exec_x64_blocks:PROC
ENDIF
IFDEF DVM_PLAIN_DESCRIPTOR_TEST_ONLY
EXTERN daedalus_vm_exec_x64:PROC
ENDIF
EXTERN dvm_x64_bridge_handler_impl:PROC
EXTERN dvm_x64_continue_handler_impl:PROC
PUBLIC daedalus_x64_enter_common
PUBLIC daedalus_x64_enter_common_large
PUBLIC daedalus_x64_run_guarded
PUBLIC daedalus_x64_bridge_handler
PUBLIC daedalus_x64_continue_handler

DVM_DESCRIPTOR_VERSION_PLAIN EQU 3
DVM_DESCRIPTOR_VERSION_PAGED EQU 4
; 'DVSB' block envelopes share the version-4 descriptor layout; only the seal
; format and the exec entry differ.
DVM_DESCRIPTOR_VERSION_BLOCK EQU 5

DVM_X64_GUEST_STACK_BYTES EQU 4096
DVM_X64_GUEST_STACK_BYTES_LARGE EQU 98304
SHIM_BYTES          EQU 48
GUEST_RESERVE       EQU DVM_X64_GUEST_STACK_BYTES - SHIM_BYTES
GUEST_RESERVE_LARGE EQU DVM_X64_GUEST_STACK_BYTES_LARGE - SHIM_BYTES

; Entry-authentication view of the fixed shim layout owned by
; lifter/win64_thunk.py. CHANGE TOGETHER with THUNK_TEMPLATE there.
; The CALL's return IP is shim+10: one byte of pushfq, four bytes of
; `sub rsp,32`, then the five-byte `call rel32`. These constants are distances
; backward from that return IP:
;   +0   EB xx             two-byte resume jump (descriptor pointer follows at +2)
;   -4   xx xx xx xx       CALL rel32 field
;   -5   E8                CALL opcode
;   -6   20                } pushfq + sub rsp,32, starting at -10:
;   -7   EC                } 9C 48 83 EC 20
;   -8   83                }
;   -9   48                }
;  -10   9C                }
DVM_SHIM_PROLOG_BACK     EQU 10
DVM_SHIM_SUB32_BACK      EQU 9
DVM_SHIM_CALL_OP_BACK    EQU 5
DVM_SHIM_CALL_REL32_BACK EQU 4
DVM_SHIM_SUB32_LE_BYTES  EQU 20EC8348h  ; bytes 48 83 EC 20, little endian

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
FRAME_SIZE_LARGE    EQU PRIVATE_SIZE + GUEST_RESERVE_LARGE

IF (FRAME_SIZE MOD 16) NE 8
    .ERR <daedalus_x64_enter_common frame breaks Win64 call alignment>
ENDIF
IF FRAME_SIZE GE 8192
    .ERR <daedalus_x64_enter_common frame needs more than two stack probes>
ENDIF
IF (FRAME_SIZE_LARGE MOD 16) NE 8
    .ERR <daedalus_x64_enter_common_large frame breaks Win64 call alignment>
ENDIF
IF MACHFRAME NE U_RBX + 64
    .ERR <unwind slots must precede the machine frame (DVM_X64_UNWIND_SLOT_COUNT)>
ENDIF

; Above an entry's frame (frame_size is FRAME_SIZE or FRAME_SIZE_LARGE):
;   [rsp + frame_size]       return to the shim (COMMON_RETURN)
;   [rsp + frame_size + 8]   shim status, its first shadow slot (SHIM_STATUS)
;   [rsp + frame_size + 40]  RFLAGS saved by the shim's pushfq
;   [rsp + frame_size + 48]  the original entry RSP
;   [rsp + frame_size + 56]  the function's own rcx home slot (CALLER_HOME_SLOT)

GUARD_FRAME         EQU 56              ; run_guarded: shadow, arg5, context
GUARD_CONTEXT       EQU 40              ; == DVM_X64_GUARD_CONTEXT_OFFSET

.code

; Internal entry validator, called only by daedalus_x64_enter_common. It uses a
; real unwind-described frame for its scratch saves, so a fault while inspecting
; a fabricated caller does not leave an unrepresented stack adjustment. The
; result is returned in ZF so every target-function register can remain intact
; on acceptance; refusal additionally returns EAX=1 for the direct/thread-start
; caller. RFLAGS is not target state here: a genuine shim already saved it with
; pushfq before its CALL.
; Entry validator for one bridge entry (instantiated below). `entry` is the
; only CALL target it accepts; `probe_bytes` > 0 also commits that many
; bytes of stack below the entry's RSP once the caller is authenticated.
DVM_SHIM_VALIDATOR MACRO validator, entry, probe_bytes
    LOCAL dvm_refused, dvm_probe_next, dvm_probe_last
validator PROC FRAME
    push    rax
    .pushreg rax
    push    rcx
    .pushreg rcx
    push    rdx
    .pushreg rdx
    .endprolog

    ; Three scratch pushes (24) plus this helper's return address (8) put the
    ; caller's original return IP at rsp+32.
    mov     rax, [rsp + 32]

    ; A direct E8 can only originate within signed-rel32 reach. Enforce that
    ; necessary condition before the first callsite dereference so common
    ; thread-start values (notably zero) are refused without a memory fault.
    lea     rdx, entry
    mov     rcx, rax
    sub     rcx, rdx                   ; return_ip - enter_common
    movsxd  rdx, ecx
    cmp     rdx, rcx
    jne     dvm_refused

    ; The return IP must name the two-byte resume jump following the CALL.
    cmp     BYTE PTR [rax], 0EBh
    jne     dvm_refused

    ; Five bytes earlier must be a direct CALL whose rel32 target, computed
    ; forward from the return IP (the CALL's next RIP), is exactly enter_common.
    cmp     BYTE PTR [rax - DVM_SHIM_CALL_OP_BACK], 0E8h
    jne     dvm_refused
    movsxd  rcx, DWORD PTR [rax - DVM_SHIM_CALL_REL32_BACK]
    add     rcx, rax
    lea     rdx, entry
    cmp     rcx, rdx
    jne     dvm_refused

    ; The fixed generated prologue starts ten bytes before the return IP.
    cmp     BYTE PTR [rax - DVM_SHIM_PROLOG_BACK], 9Ch
    jne     dvm_refused
    cmp     DWORD PTR [rax - DVM_SHIM_SUB32_BACK], DVM_SHIM_SUB32_LE_BYTES
    jne     dvm_refused

IF probe_bytes GT 0
    ; Commit the whole bridge frame page by page, in order, before the entry
    ; builds anything below its RSP: the large frame spans many pages and the
    ; stack guard page only moves one page at a time. These are reads below
    ; RSP, as __chkstk does; the guest's own __chkstk call is not executed by
    ; the VM, so this is the probe that covers its frame.
    lea     rcx, [rsp + 32]         ; the entry's RSP at its CALL to us
    lea     rdx, [rcx - probe_bytes]
dvm_probe_next:
    sub     rcx, 1000h
    cmp     rcx, rdx
    jb      dvm_probe_last
    test    QWORD PTR [rcx], rcx
    jmp     dvm_probe_next
dvm_probe_last:
    test    QWORD PTR [rdx], rdx
ENDIF

    pop     rdx
    pop     rcx
    pop     rax
    cmp     rax, rax                ; ZF=1: authenticated; registers unchanged
    ret

dvm_refused:
    pop     rdx
    pop     rcx
    pop     rax
    mov     eax, 1                  ; unknown-descriptor-style failure status
    test    rsp, rsp                ; ZF=0: one uniform refusal result
    ret
validator ENDP
ENDM

; Exported entry: the only legitimate execution path is a generated shim's
; `call daedalus_x64_enter_common`, patched as an RVA-relative CALL in .text.
; The symbol remains export-visible for the builder and tests, so indirect
; threads/probes can land here too -- and are refused below. CET-IBT
; (forward-edge CFI) discipline is deliberately not weakened: the export still
; starts with `endbr64` (F3 0F 1E FA), a NOP on pre-Tiger-Lake / pre-Zen-3
; silicon.
;
; Entry authentication (LOCKSTEP ABI with lifter/win64_thunk.py -- change both
; together) runs before any VM frame state exists. A legitimate entry has this
; exact shape around the return IP:
;   shim+0   9C                pushfq
;   shim+1   48 83 EC 20       sub rsp,32
;   shim+5   E8 xx xx xx xx    call rel32, target exactly this entrypoint
;   shim+10  EB xx             two-byte jump over the inline descriptor pointer
; The rel32 target is self-consistent because the return IP is the CALL's next
; RIP: sign-extend the field, add the return IP, and require equality with this
; entrypoint. These are reads of the generated call site's image .text bytes,
; which are always readable on a genuine path. Scratch validation lives in the
; separate unwind-described helper above, so every target-function register
; reaches the capture below bit-exactly. The shim already saved RFLAGS, so flag
; use across validation is free.
;
; Refusal is uniform: every mismatch reaches the same validator label. The
; exported entry writes failure DWORD 1 into the first callee shadow slot --
; exactly the shim status written for a missing/unknown descriptor -- and the
; validator leaves EAX=1 as run_guarded does, so a raw thread-start caller also
; exits nonzero. No context, guard frame, VM, handler registration, or
; descriptor state is created on this path, so there is no live VM state to
; wipe -- the same fail-closed wipe discipline as a descriptor rejection,
; applied before allocation rather than after it. Distinct refusal codes or
; branch-specific side effects would reveal which check failed; there are none.
;
; Adversarial boundary, deliberately stated: this refuses the RT-8 trivial
; capture channel -- a thread started at this entry, a goto/jump into it, or a
; fabricated return IP that does not describe the generated shim call. The
; reachability check runs before the first callsite dereference; a fabricated
; in-range but unmapped pointer can still fault, which is fail-closed no-VM
; behavior rather than the clean uniform status return. The shape is structural
; provenance, not a secret: a caller that deliberately reproduces the public
; shim bytes can satisfy it, and a tracer that breakpoints the legitimate shim
; call and lets execution continue enters because that execution really did use
; the shim. Stage 4b's environment folding is the control intended to defeat
; debugged execution; this check removes the trivial thread-start capture
; channel only.
; One common bridge entry (instantiated below). Every instance has the same
; layout, unwind codes and exception plumbing; only the guest reservation
; above the private block (frame_size - PRIVATE_SIZE) differs.
DVM_ENTER_COMMON MACRO entry, validator, frame_size
    LOCAL dvm_entry_authenticated, dvm_check_result, dvm_enter_failed
    LOCAL dvm_restore_context
entry PROC FRAME
    endbr64
    ; The validator is a separate frame so the authentication instructions do
    ; not inflate this function's tightly bounded, unwind-described prolog.
    ; It returns ZF=1 with every target register intact for a shim entry; on
    ; refusal it returns ZF=0 and EAX=1. The shadow-slot write mirrors the
    ; shim-visible status of a descriptor rejection. RET here uses the original
    ; caller's return address, so CET call/return pairing is unchanged either way.
    call    validator
    jz      dvm_entry_authenticated
    mov     DWORD PTR [rsp + 8], 1
    ret

dvm_entry_authenticated:
    ; Commit the frame's pages (ordered, read-only probes), then build the
    ; unwind-visible block below RSP before allocating it: the unwind codes
    ; apply only after the allocation and must always find a complete block.
    ; Flags are free here; the shim already saved the caller's RFLAGS.
    test    QWORD PTR [rsp - 1000h], rsp
    test    QWORD PTR [rsp - frame_size], rsp
    mov     [rsp - frame_size + U_RBX], rbx
    mov     [rsp - frame_size + U_RBP], rbp
    mov     [rsp - frame_size + U_RSI], rsi
    mov     [rsp - frame_size + U_RDI], rdi
    mov     [rsp - frame_size + U_R12], r12
    mov     [rsp - frame_size + U_R13], r13
    mov     [rsp - frame_size + U_R14], r14
    mov     [rsp - frame_size + U_R15], r15
    mov     [rsp - frame_size + CTX_RAX], rax
    mov     rax, [rsp]
    mov     [rsp - frame_size + RET_COPY], rax
    mov     rax, [rsp + 48]
    mov     [rsp - frame_size + MACHFRAME + 0], rax
    mov     QWORD PTR [rsp - frame_size + MACHFRAME + 8], 33h
    mov     rax, [rsp + 40]
    mov     [rsp - frame_size + MACHFRAME + 16], rax
    mov     [rsp - frame_size + CTX_RFLAGS], rax
    lea     rax, [rsp + 56]
    mov     [rsp - frame_size + MACHFRAME + 24], rax
    mov     QWORD PTR [rsp - frame_size + MACHFRAME + 32], 2Bh
    lea     rax, [rsp + 48]
    mov     [rsp - frame_size + CTX_RSP], rax
    sub     rsp, frame_size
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

    mov     DWORD PTR [rsp + frame_size + 8], 0
    ; A tail jump: the frame is torn down (guest RSP == entry RSP), so the
    ; target goes into the function's own home slot -- caller-allocated space
    ; the function and its tail callee own, whose contents are undefined at a
    ; callee's entry -- and status 2 tells the shim to `jmp [rsp+8]` once its
    ; frame is gone. Every register is restored exactly as for a return.
    mov     rax, [rsp + CTX_TAIL_TARGET]
    test    rax, rax
    jz      dvm_restore_context
    mov     [rsp + frame_size + 56], rax
    mov     DWORD PTR [rsp + frame_size + 8], 2
    jmp     dvm_restore_context

dvm_enter_failed:
    ; daedalus_vm_exec_x64 commits nothing on failure, so CTX still contains
    ; the exact incoming volatile register values and the saved flags stay put.
    mov     DWORD PTR [rsp + frame_size + 8], 1

dvm_restore_context:
    ; The guest owned the shim's return slot while it ran; restore it before
    ; RET so the return (and the CET shadow-stack comparison) are exact.
    mov     rax, [rsp + RET_COPY]
    mov     [rsp + frame_size], rax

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
    add     rsp, frame_size
    ret
entry ENDP
ENDM

; The default entry: every selected function whose proven guest stack fits
; DVM_X64_GUEST_STACK_BYTES. Two read probes cover its frame.
DVM_SHIM_VALIDATOR dvm_validate_shim_entry, daedalus_x64_enter_common, 0
DVM_ENTER_COMMON daedalus_x64_enter_common, dvm_validate_shim_entry, FRAME_SIZE

; The large entry: functions whose prologue is the proven MSVC stack-probe
; idiom (`mov eax, N; call __chkstk; sub rsp, rax`) and whose guest stack
; fits DVM_X64_GUEST_STACK_BYTES_LARGE (lifter/x64_lifter.py
; GUEST_STACK_BYTES_LARGE). Its validator commits the frame page by page.
DVM_SHIM_VALIDATOR dvm_validate_shim_entry_large, daedalus_x64_enter_common_large, FRAME_SIZE_LARGE
DVM_ENTER_COMMON daedalus_x64_enter_common_large, dvm_validate_shim_entry_large, FRAME_SIZE_LARGE

; Language-handler landing pad (called indirectly by the OS dispatcher).
daedalus_x64_bridge_handler PROC
    endbr64
    jmp     dvm_x64_bridge_handler_impl
daedalus_x64_bridge_handler ENDP

; Vectored continue handler landing pad (registered by daedalus_vm.c on the
; first guest fault it presents; called indirectly by NTDLL).
daedalus_x64_continue_handler PROC
    endbr64
    jmp     dvm_x64_continue_handler_impl
daedalus_x64_continue_handler ENDP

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
IFDEF DVM_BLOCK_RUNTIME
    cmp     DWORD PTR [r11], DVM_DESCRIPTOR_VERSION_BLOCK
    je      dvm_enter_blocks
ENDIF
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

IFDEF DVM_BLOCK_RUNTIME
dvm_enter_blocks:
    mov     r9, rcx                  ; context
    mov     edx, DWORD PTR [r11 + 4] ; envelope_size (trusted outer section)
    mov     rcx, QWORD PTR [r11 + 8] ; authenticated 'DVSB' block envelope
    lea     r8, [r11 + 16]           ; descriptor-bound expected program_id
    mov     rax, QWORD PTR [r11 + 32] ; fifth arg: loader-relocated image base
    test    rax, rax
    jz      dvm_guard_failed
    mov     QWORD PTR [rsp + 32], rax
    call    daedalus_vm_exec_x64_blocks
    jmp     dvm_guard_done
ENDIF

dvm_guard_failed:
    mov     eax, 1

dvm_guard_done:
    mov     QWORD PTR [rsp + GUARD_CONTEXT], 0
    add     rsp, GUARD_FRAME
    ret
daedalus_x64_run_guarded ENDP

END
