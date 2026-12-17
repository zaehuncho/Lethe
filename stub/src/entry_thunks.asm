; CFG function-table RVAs encode four flag bits in their low nibble.  The
; packer therefore needs the exported loader entry points to be 16-byte aligned.
; Keep tiny assembly thunks at exact aligned addresses and tail-jump to the C
; implementations without changing the x64 calling convention or return edge.

EXTERN StubExeEntryImpl:PROC
EXTERN StubDllMainImpl:PROC

PUBLIC StubExeEntry
PUBLIC StubDllMain

; The default MASM .code segment has byte contribution alignment when the
; linker merges it with C objects.  Give this contribution an explicit section
; alignment so its first exported thunk remains CFG-addressable after linking.
_TEXT SEGMENT ALIGN(16) 'CODE'

; Both thunks are exported and resolved by GetProcAddress -> the caller
; reaches them through an indirect call. CET-IBT (forward-edge CFI) requires
; every indirect-call target start with an `endbr64` landing pad (F3 0F 1E FA);
; without it a CET-IBT-strict process would take #CP and die. The ENDBR64 is
; a NOP on pre-Tiger-Lake / pre-Zen-3 CPUs, so the pad costs nothing on older
; hardware. See packer/pe_analyze.py SUPPORTED_EXTENDED_DLL_CHARACTERISTICS and
; docs/MITIGATION_PRESERVATION.md §1.
ALIGN 16
StubExeEntry PROC
    endbr64
    jmp StubExeEntryImpl
StubExeEntry ENDP

ALIGN 16
StubDllMain PROC
    endbr64
    jmp StubDllMainImpl
StubDllMain ENDP

_TEXT ENDS

END
