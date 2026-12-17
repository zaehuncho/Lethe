; cet_wrappers.asm -- CET-IBT (forward-edge CFI) landing pads for the three
; stub C callbacks whose addresses escape to the Windows loader/kernel.
;
; MSVC x64 removed inline __asm and does not expose an _endbr64() intrinsic in
; its public headers (checked against 14.44.35207 -- no match in intrin.h or
; immintrin.h). The three indirect-call targets below therefore live in MASM:
; the ASM shim carries the required endbr64 (F3 0F 1E FA) at offset +0 and
; tail-jumps straight into the real C implementation, preserving the x64
; calling convention and the shadow-stack-safe CALL/RET pairing.
;
; Called by:
;   * Windows loader via the IMAGE_TLS_DIRECTORY64 callback array
;       (tls_anchor.c::s_orion_tls_callbacks[0])
;   * NTDLL VEH dispatch
;       (memguard.c calls AddVectoredExceptionHandler(1, memguard_veh))
;   * CreateThread
;       (antidebug.c calls CreateThread(..., antidbg_hwbp_probe_thread, ...))
;
; All three shims use `jmp` (not `call`) so the real return address stays the one
; the OS pushed; the C impl's own ret restores the caller directly and the
; CET-SS return-edge policy is honoured. ENDBR64 is a NOP on pre-Tiger-Lake /
; pre-Zen-3 silicon, so the pad costs nothing on older hardware.
;
; See docs/MITIGATION_PRESERVATION.md §1 for the preservation contract.

EXTERN lethe_stub_tls_callback_impl:PROC
EXTERN memguard_veh_impl:PROC
EXTERN antidbg_hwbp_probe_thread_impl:PROC

PUBLIC lethe_stub_tls_callback
PUBLIC memguard_veh
PUBLIC antidbg_hwbp_probe_thread

; Match entry_thunks.asm's section-alignment contribution so the shim's RVA
; starts at a 16-byte boundary (CFG table flag bits live in the low nibble).
_TEXT SEGMENT ALIGN(16) 'CODE'

ALIGN 16
lethe_stub_tls_callback PROC
    endbr64
    jmp lethe_stub_tls_callback_impl
lethe_stub_tls_callback ENDP

ALIGN 16
memguard_veh PROC
    endbr64
    jmp memguard_veh_impl
memguard_veh ENDP

ALIGN 16
antidbg_hwbp_probe_thread PROC
    endbr64
    jmp antidbg_hwbp_probe_thread_impl
antidbg_hwbp_probe_thread ENDP

_TEXT ENDS

END
