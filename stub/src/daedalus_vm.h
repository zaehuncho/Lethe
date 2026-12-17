/*
 * daedalus_vm.h -- Daedalus VM (DVM): a tiny stack-based bytecode interpreter for
 * the Lethe PE packer stub.
 *
 * The VM virtualizes the stub's most sensitive crypto paths (runtime key
 * derivation, shard XOR fold, key scattering). A reverse engineer stepping
 * through the packed binary sees this one generic dispatch loop plus an opaque
 * bytecode blob instead of a readable x64 crypto routine.
 *
 * ISA summary:
 *   - Stack machine, 64-bit values, little-endian instruction encoding.
 *   - Program format:
 *       u16 data_size            embedded read-only constant data
 *       u8  data[data_size]      (encrypted strings, labels, scratch seeds, ...)
 *       u8  code[]               bytecode, executed until HALT
 *
 * Freestanding / no-CRT: the interpreter (daedalus_vm.c) is implemented with byte
 * loops and the stub's own crypto helpers only.
 *
 * NOTE: this header is deliberately self-contained -- just <stdint.h> plus the
 * ISA. It must NOT include pack_info.h; crypto.h already pulls that in, and
 * daedalus_vm.c includes crypto.h, so re-including it here would be redundant.
 */
#pragma once

#include <stdint.h>

#ifdef DVM_PAGED_RUNTIME
#include "bytecode_pages.h"
#endif

#ifdef DVM_BLOCK_RUNTIME
#include "bytecode_blocks.h"
#endif

#ifdef DVM_ROLLING
#include "daedalus_rolling.h"   /* VvmRolling (history-keyed decode context) */
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ---- VM limits ---------------------------------------------------------- */

#define DVM_STACK_SIZE  64
#define DVM_LOCAL_SIZE  1024
#define DVM_RET_STACK_SIZE 32

/* Dispatch watchdog for the stub's own programs: a run under
 * DVM_CONTEXT_STUB (daedalus_vm_exec) that executes more than DVM_MAX_STEPS
 * instructions (a self-loop, a corrupted jump, a decode that never reaches
 * HALT) fails closed, in every build configuration. The stub's programs are
 * short straight-line routines (derive_key runs about 50 instructions), so
 * the budget leaves four orders of magnitude of headroom.
 *
 * Lifted functions (DVM_CONTEXT_X64, daedalus_vm_exec_x64*) have no step
 * budget: they run exactly as long as the native function would, and a
 * legitimate guest loop may run for any length of time. A lifted function
 * that never returns hangs, as the original would.
 *
 * Mirrors daedalus_ref.RefVM.run(max_steps=1_000_000); max_steps=None models
 * the lifted context. */
#define DVM_MAX_STEPS 1000000u

/* A HALT operand is the program's int status (0 = success by convention).
 * One outside 0..DVM_HALT_STATUS_MAX cannot be returned as an int without
 * truncation, so it is a VM fault (-1) instead: (int) of 2^32 would read as
 * success, and 0xFFFFFFFF would be indistinguishable from a fault.
 * Mirrors daedalus_ref.halt_status. */
#define DVM_HALT_STATUS_MAX 0x7FFFFFFFu

/* Execution contexts. Each entry point runs its bytecode under its own
 * allowlist of canonical opcodes (dvm_opcode_allowed in daedalus_vm.c); an
 * opcode outside it is a VM fault before anything executes.
 *
 *   DVM_CONTEXT_X64   lifted functions (daedalus_vm_exec_x64*): what
 *                     lifter/x64_lifter.py emits -- the base ISA without the
 *                     n_* natives and n_call_ptr (0x20..0x2B), plus the
 *                     128-bit XMM ops, call_import and the atomic,
 *                     scalar-double and integer blocks. No step budget.
 *   DVM_CONTEXT_STUB  the stub's own .vasm programs (daedalus_vm_exec): the
 *                     base ISA 0x00..0x37, natives and n_call_ptr included,
 *                     none of the lifter-only blocks. DVM_MAX_STEPS budget.
 *
 * Decoy cases (canonical DVM_DECOY_CANONICAL_FIRST..LAST, shuffled builds
 * only) are semantic no-ops and stay legal in both. The zero value -- a
 * freshly wiped VM -- is the lifted context, so the narrower native surface
 * is the default and only daedalus_vm_exec opts into the natives.
 * daedalus_ref.OPCODE_ALLOWLISTS mirrors both lists. */
#define DVM_CONTEXT_X64  0
#define DVM_CONTEXT_STUB 1

/* Canonical IDs of the shuffle layer's decoy cases
 * (daedalus/shuffle_opcodes.py DECOY_CANONICAL_BASE, 17 slots). */
#define DVM_DECOY_CANONICAL_FIRST 0x80
#define DVM_DECOY_CANONICAL_LAST  0x90

/* x64-lifter runtime frame. Keep this register order and local layout in sync
 * with lifter/x64_lifter.py (GPR_NAMES / REG_OFF / CF..PF). The frame API is
 * deliberately separate from the legacy args[] API: lifted target functions
 * read and write machine state through locals, not PUSH_ARG. */
#define DVM_X64_GPR_COUNT       16
#define DVM_X64_RAX             0
#define DVM_X64_RCX             1
#define DVM_X64_RDX             2
#define DVM_X64_RBX             3
#define DVM_X64_RSP             4
#define DVM_X64_RBP             5
#define DVM_X64_RSI             6
#define DVM_X64_RDI             7
#define DVM_X64_R8              8
#define DVM_X64_R9              9
#define DVM_X64_R10            10
#define DVM_X64_R11            11
#define DVM_X64_R12            12
#define DVM_X64_R13            13
#define DVM_X64_R14            14
#define DVM_X64_R15            15

#define DVM_X64_LOCAL_CF       128
#define DVM_X64_LOCAL_ZF       136
#define DVM_X64_LOCAL_SF       144
#define DVM_X64_LOCAL_OF       152
#define DVM_X64_LOCAL_PF       232
#define DVM_X64_LOCAL_CALL_DEPTH 240
#define DVM_X64_LOCAL_CALL_RET_BASE 248
#define DVM_X64_LOCAL_IMAGE_BASE 504
/* RVA of the guest instruction whose memory access may fault (published by
 * the lifted code before that access; 0 = none yet) and the GS base (TEB). */
#define DVM_X64_LOCAL_GUEST_RIP 512
#define DVM_X64_LOCAL_GS_BASE  520
/* VA a top-level tail jump leaves to (0 = ordinary return); exported into
 * DaedalusX64Context.tail_target for the entry shim to jump to. */
#define DVM_X64_LOCAL_TAIL_TARGET 528
/* Sixteen legacy XMM registers as two little-endian qwords each. Placed after
 * the Cut 12/13 native-frame locals so no existing offset moves. */
#define DVM_X64_XMM_COUNT       16u
#define DVM_X64_XMM_LANES       2u
#define DVM_X64_XMM_QWORDS      32u
#define DVM_X64_XMM_VOLATILE_COUNT 6u
#define DVM_X64_XMM_VOLATILE_QWORDS 12u
#define DVM_X64_LOCAL_XMM_BASE  536
#define DVM_X64_XMM_STRIDE      16
#define DVM_X64_LOCALS_REQUIRED 792

#define DVM_X64_RFLAGS_CF (UINT64_C(1) << 0)
#define DVM_X64_RFLAGS_PF (UINT64_C(1) << 2)
#define DVM_X64_RFLAGS_ZF (UINT64_C(1) << 6)
#define DVM_X64_RFLAGS_SF (UINT64_C(1) << 7)
#define DVM_X64_RFLAGS_OF (UINT64_C(1) << 11)
#define DVM_X64_RFLAGS_MASK \
    (DVM_X64_RFLAGS_CF | DVM_X64_RFLAGS_PF | DVM_X64_RFLAGS_ZF | \
     DVM_X64_RFLAGS_SF | DVM_X64_RFLAGS_OF)

#if DVM_X64_LOCALS_REQUIRED > DVM_LOCAL_SIZE
#error "x64 lifter frame no longer fits in Daedalus locals"
#endif

/* Nonzero HALT statuses of a lifted x64 program (lifter/x64_lifter.py HALT_*).
 * ABORT makes the entry shim fail fast. The other two are a guest #DE, which
 * the runtime raises as Windows does for the native instruction, at the guest
 * instruction published in DVM_X64_LOCAL_GUEST_RIP. */
#define DVM_X64_HALT_ABORT            1
#define DVM_X64_HALT_DIVIDE_BY_ZERO   2
#define DVM_X64_HALT_INTEGER_OVERFLOW 3

/* Native call-outs (lifter `call_import`, stub/src/daedalus_x64_callout.asm).
 *
 * DVM_X64_GUEST_STACK_BYTES is the stack below a virtualized function's entry
 * RSP that the common bridge keeps free of its own state; the lifter proves
 * every selected function stays inside it (lifter/x64_lifter.py
 * GUEST_STACK_BYTES). A call-out copies at most that much of the guest frame
 * as the callee's home space + stack arguments. All sixteen XMM registers are
 * captured in the context for lifted VM-local state; only volatile XMM0-XMM5
 * are carried into and back from native callees, exactly like the Win64 ABI. */
#define DVM_X64_GUEST_STACK_BYTES 4096u
/* The large entry (daedalus_x64_enter_common_large) reserves this much for a
 * function whose prologue is the proven MSVC `__chkstk` idiom; its validator
 * commits the whole frame page by page before the entry builds it. The VM
 * never runs the guest's __chkstk call (lifter/x64_lifter.py
 * GUEST_STACK_BYTES_LARGE). A call-out still copies at most
 * DVM_X64_CALLOUT_WINDOW_QWORDS of the guest frame: Win64 callees address only
 * their home space and stack arguments. */
#define DVM_X64_GUEST_STACK_BYTES_LARGE 98304u
#define DVM_X64_CALLOUT_WINDOW_QWORDS 512u

typedef struct DaedalusX64Context {
    uint64_t gpr[DVM_X64_GPR_COUNT];
    uint64_t rflags;
    uint64_t xmm[DVM_X64_XMM_QWORDS];   /* XMM0..XMM15, low qword first */
    /* Exception plumbing (stub/src/daedalus_x64_thunk.asm). vm_state points at
     * the running DaedalusVM while daedalus_vm_exec_x64* executes, else 0.
     * unwind_slots, set by the common bridge, points at its unwind-visible
     * block: 8 nonvolatile slots (rbx rbp rsi rdi r12 r13 r14 r15) followed by
     * a machine frame (RIP CS EFLAGS RSP SS). On a fault inside the VM,
     * dvm_x64_bridge_handler_impl fills it with the guest state so the
     * unwinder continues in the original function frame at the faulting IP. */
    uint64_t vm_state;
    uint64_t unwind_slots;
    /* Out: nonzero when the function left through a tail jump; the common
     * bridge stores it in the caller's home slot and the entry shim jumps. */
    uint64_t tail_target;
} DaedalusX64Context;

#define DVM_X64_UNWIND_SLOT_COUNT 13u      /* 8 nonvolatiles + 5-qword machine frame */

/* One native call-out request/result. Layout is fixed for the MASM routine. */
typedef struct DaedalusX64Callout {
    uint64_t gpr[DVM_X64_GPR_COUNT];   /* +0   in/out; gpr[RSP] is never written */
    uint64_t rflags;                   /* +128 in: arithmetic flags; out: RFLAGS */
    uint64_t target;                   /* +136 callee VA                        */
    uint64_t return_va;                /* +144 original return-site VA (unwind) */
    uint64_t unwind_rsp;               /* +152 guest RSP at the CALL (unwind)   */
    uint64_t window_bytes;             /* +160 guest argument window, 32..4096  */
    uint64_t xmm[DVM_X64_XMM_VOLATILE_QWORDS]; /* +168 in/out XMM0..XMM5     */
    uint64_t vm_state;                 /* +264 owning DaedalusVM (unwind wipe)  */
} DaedalusX64Callout;

#define DVM_X64_CALLOUT_SIZE 272u
/* Offsets inside the MASM frames read by the language handlers. */
#define DVM_X64_CALLOUT_FRAME_PTR_OFFSET 8256u   /* callout: CO_FRAME_PTR    */
#define DVM_X64_CALLOUT_COPY_BYTES       8192u   /* callout: CO_OUT..CO_SAVE */
#define DVM_X64_GUARD_CONTEXT_OFFSET     40u     /* run_guarded: context ptr */

/* Language handlers named by the MASM unwind data (C implementations behind
 * endbr64 landing pads in the .asm files). Return EXCEPTION_DISPOSITION. */
struct _EXCEPTION_RECORD;
struct _CONTEXT;
int dvm_x64_bridge_handler_impl(struct _EXCEPTION_RECORD *record,
                                void *establisher_frame,
                                struct _CONTEXT *context, void *dispatcher);
int dvm_x64_callout_handler_impl(struct _EXCEPTION_RECORD *record,
                                 void *establisher_frame,
                                 struct _CONTEXT *context, void *dispatcher);

/* Vectored continue handler (behind the daedalus_x64_continue_handler pad in
 * daedalus_x64_thunk.asm), registered on the first guest fault. Takes
 * EXCEPTION_POINTERS*, returns a vectored-handler disposition. */
struct _EXCEPTION_POINTERS;
long dvm_x64_continue_handler_impl(struct _EXCEPTION_POINTERS *pointers);

/* Removes that continue handler. Packed-DLL detach calls it before the stub's
 * code goes away; it is a no-op when no guest fault was ever presented. */
void daedalus_x64_fault_shutdown(void);

/* Runs one call-out on the current (interpreter) stack. Returns 0. A harness
 * that links daedalus_vm.c without the MASM routine resolves this name to a
 * fail-closed fallback (daedalus_x64_callout_unavailable, returns -1). */
int daedalus_x64_callout(DaedalusX64Callout *frame);

/* Versions 3/4 include a separately relocated image base. Older descriptors
 * are rejected by the common bridge instead of running with stale CALL VAs. */
#define DVM_X64_DESCRIPTOR_VERSION 3u
#define DVM_X64_DESCRIPTOR_SIZE    24u
#define DVM_X64_PAGED_DESCRIPTOR_VERSION 4u
#define DVM_X64_PAGED_DESCRIPTOR_SIZE    40u
/* Version 5 ('DVSB' block envelopes) shares the version-4 descriptor layout:
 * the seal format differs, the wire ABI does not. */
#define DVM_X64_BLOCK_DESCRIPTOR_VERSION 5u
#define DVM_X64_BLOCK_DESCRIPTOR_SIZE    40u
#define DVM_X64_CONTEXT_SIZE       416u

typedef struct DaedalusX64Descriptor {
    uint32_t version;
    uint32_t program_size;
    const uint8_t *program;
    const uint8_t *image_base;
} DaedalusX64Descriptor;

typedef struct DaedalusX64PagedDescriptor {
    uint32_t version;
    uint32_t envelope_size;
    const uint8_t *envelope;
    uint8_t program_id[16];
    const uint8_t *image_base;
} DaedalusX64PagedDescriptor;

/* Identical wire layout to the paged descriptor (40 bytes); a distinct type
 * name keeps the ABI intent legible at the descriptor-construction sites. */
typedef DaedalusX64PagedDescriptor DaedalusX64BlockDescriptor;

typedef char DaedalusX64ContextSizeGuard[
    sizeof(DaedalusX64Context) == DVM_X64_CONTEXT_SIZE ? 1 : -1];
typedef char DaedalusX64DescriptorSizeGuard[
    sizeof(DaedalusX64Descriptor) == DVM_X64_DESCRIPTOR_SIZE ? 1 : -1];
typedef char DaedalusX64PagedDescriptorSizeGuard[
    sizeof(DaedalusX64PagedDescriptor) == DVM_X64_PAGED_DESCRIPTOR_SIZE ? 1 : -1];
typedef char DaedalusX64BlockDescriptorSizeGuard[
    sizeof(DaedalusX64BlockDescriptor) == DVM_X64_BLOCK_DESCRIPTOR_SIZE ? 1 : -1];
typedef char DaedalusX64CalloutSizeGuard[
    sizeof(DaedalusX64Callout) == DVM_X64_CALLOUT_SIZE ? 1 : -1];

/* ---- opcodes ------------------------------------------------------------ */

typedef enum VvmOpcode {
    /* stack manipulation */
    DVM_HALT        = 0x00, /* pop TOS -> return value; stop                 */
    DVM_NOP         = 0x01,
    DVM_PUSH_IMM8   = 0x02, /* 1 byte follows  (zero-extended to u64)        */
    DVM_PUSH_IMM32  = 0x03, /* 4 LE bytes follow (zero-extended)             */
    DVM_PUSH_IMM64  = 0x04, /* 8 LE bytes follow                             */
    DVM_POP         = 0x05, /* discard TOS                                   */
    DVM_DUP         = 0x06, /* duplicate TOS                                 */
    DVM_SWAP        = 0x07, /* swap top two                                  */

    /* arithmetic: pop b = TOS, pop a, push (a OP b) */
    DVM_ADD         = 0x08,
    DVM_SUB         = 0x09,
    DVM_XOR         = 0x0A,
    DVM_AND         = 0x0B,
    DVM_OR          = 0x0C,
    DVM_SHL         = 0x0D,
    DVM_SHR         = 0x0E,
    DVM_MUL         = 0x0F, /* pop b, pop a, push a*b unsigned wrapping       */

    /* memory */
    DVM_LOAD8       = 0x10, /* pop addr -> push *(uint8_t  *)addr (zero-ext) */
    DVM_LOAD32      = 0x11, /* pop addr -> push *(uint32_t *)addr (zero-ext) */
    DVM_LOAD64      = 0x12, /* pop addr -> push *(uint64_t *)addr            */
    DVM_STORE8      = 0x13, /* pop val, pop addr -> *(uint8_t  *)addr = val  */
    DVM_STORE32     = 0x14, /* pop val, pop addr -> *(uint32_t *)addr = val  */
    DVM_STORE64     = 0x15, /* pop val, pop addr -> *(uint64_t *)addr = val  */

    /* comparison: pop b, pop a */
    DVM_CMP_EQ      = 0x16, /* push (a == b ? 1 : 0)                         */
    DVM_CMP_LT      = 0x17, /* push (a <  b ? 1 : 0)  (unsigned)             */

    /* control flow */
    DVM_JMP         = 0x18, /* 4 LE bytes: absolute code offset              */
    DVM_JZ          = 0x19, /* pop cond; 4 LE bytes: jump if cond == 0       */
    DVM_JNZ         = 0x1A, /* pop cond; 4 LE bytes: jump if cond != 0       */
    DVM_CALL        = 0x1B, /* 4 LE bytes: push pc+5 onto ret stack, jump    */

    /* data access */
    DVM_PUSH_ARG    = 0x1C, /* 1 byte: push args[index]                      */
    DVM_LOCAL_ADDR  = 0x1D, /* 2 LE bytes: push &locals[offset]              */
    DVM_DATA_ADDR   = 0x1E, /* 2 LE bytes: push &data[offset]                */
    DVM_RET         = 0x1F, /* pop return stack, jump to saved address       */

    /*
     * Native crypto operations (domain-specific).
     *
     * Arguments are pushed LEFT-TO-RIGHT (the first argument is pushed first,
     * the last argument ends up as TOS). The VM pops them in reverse and calls
     * the underlying function with the original argument order. "-> push" means
     * the op leaves a return value on the stack; "void" pushes nothing.
     */
    DVM_N_SHA256      = 0x20, /* (data,len,out)                        -> 0/1 */
    DVM_N_HKDF        = 0x21, /* (ikm,ikm_len,salt,salt_len,info,
                                  info_len,out,out_len)                -> 0/1 */
    DVM_N_XOR_BUF     = 0x22, /* (dst,src_a,src_b,len)  void; d[i]=a[i]^b[i]  */
    DVM_N_GETENV      = 0x23, /* (name,buf,bufsize)     -> DWORD chars written*/
    DVM_N_SETENV_NULL = 0x24, /* (name)                 void; setenv(name,0)  */
    DVM_N_HEX_DECODE  = 0x25, /* (hex,hex_len,out)      void; hex -> bytes    */
    DVM_N_ZERO_MEM    = 0x26, /* (ptr,len)              void; volatile zero   */
    DVM_N_SCATTER_INIT= 0x27, /* (key32)                -> 0/1                */
    DVM_N_COPY_MEM    = 0x28, /* (dst,src,len)          void; byte copy       */
    DVM_N_XOR_REPEAT  = 0x29, /* (dst,src,repeat_len,total_len)
                                  void; d[i]^=src[i % repeat_len]             */
    DVM_N_XOR_CONST   = 0x2A, /* (buf,len,byte_val)     void; b[i]^=byte_val  */

    /* v2 opcodes --------------------------------------------------------- */
    DVM_N_CALL_PTR  = 0x2B, /* pop func_ptr, pop argc, pop args; trampoline  */
    DVM_DIV         = 0x2C, /* pop b, pop a, push a/b unsigned (b==0->halt)  */
    DVM_MOD         = 0x2D, /* pop b, pop a, push a%b unsigned (b==0->halt)  */
    DVM_NEG         = 0x2E, /* pop a, push twos-complement negate            */
    DVM_NOT         = 0x2F, /* pop a, push bitwise NOT (~a)                  */
    DVM_CMP_GT      = 0x30, /* pop b, pop a, push (a >  b) unsigned          */
    DVM_CMP_GE      = 0x31, /* pop b, pop a, push (a >= b) unsigned          */
    DVM_CMP_NE      = 0x32, /* pop b, pop a, push (a != b)                   */
    DVM_PUSH_IMM16  = 0x33, /* 2 LE bytes follow (zero-extended to u64)      */
    DVM_LOAD16      = 0x34, /* pop addr -> push *(uint16_t *)addr (zero-ext) */
    DVM_STORE16     = 0x35, /* pop val, pop addr -> *(uint16_t *)addr = val  */
    DVM_ROT3        = 0x36, /* rotate top 3: [c b a] -> [a c b] (top=b)     */
    DVM_PICK        = 0x37, /* 1 byte n: copy stack[sp-1-n] to top (0=DUP)  */
    DVM_STORE128    = 0x38, /* pop hi,lo,addr -> one unaligned 16-byte store */
    DVM_LOAD128A    = 0x39, /* aligned addr -> replace with low, push high     */
    DVM_STORE128A   = 0x3A, /* pop hi,lo,aligned addr -> one aligned store    */

    /*
     * Tier-2 exception/unwind opcodes -- RESERVED, NOT DISPATCHED.
     *
     * Space reserved per lifter/EXCEPTION_FRAME_DESIGN.md SS8 (P0 rollout
     * gate: "Reserve opcode space ... no interpreter logic yet"). The spec
     * names 0x90-0x99 as an example; that collides with the per-build
     * shuffle layer's decoy canonical-ID band (DECOY_CANONICAL_BASE=0x80
     * plus 17 decoy slots = 0x80..0x90 inclusive, see
     * daedalus/shuffle_opcodes.py) -- 0x90 is already a decoy canonical ID
     * there, so a real opcode must not claim it. 0xA0-0xA9 is the next free
     * range and is what both daedalus_asm.py's OPCODES and
     * shuffle_opcodes.py's CANONICAL_OPCODES actually use.
     *
     * Nothing emits these opcodes and the reference VM does not model them,
     * so no build dispatches them: a wire byte in this range falls through
     * to `default:` (unknown opcode -> -1) and is in no context's allowlist.
     * The scaffolding handlers in daedalus_vm.c compile only with
     * DVM_TIER2_FAULT_OPS defined, which no build configuration sets. The
     * shuffle map keeps their slots so the opcode-mapping hashes stay put.
     * The Python-side model lives in lifter/exception_frame.py.
     */
    DVM_FAULT_RAISE            = 0xA0, /* SS3.2 row 1: raise(code: u32)     */
    DVM_FAULT_RAISE_RECORD     = 0xA1, /* SS3.2 row 2: raise(record: local) */
    DVM_FAULT_BEGIN_TRY        = 0xA2, /* SS3.2 row 3: begin_try(scope: u16)*/
    DVM_FAULT_END_TRY          = 0xA3, /* SS3.2 row 4: end_try(scope: u16)  */
    DVM_FAULT_HANDLER_DISPATCH = 0xA4, /* SS3.2 row 5: dispatch(table:local)*/
    DVM_FAULT_CONTINUE         = 0xA5, /* SS3.2 row 6: resume after handle  */
    DVM_FAULT_RETHROW          = 0xA6, /* SS3.2 row 7: re-raise current    */
    DVM_CLEANUP_PUSH           = 0xA7, /* SS3.2 row 8: push(fn: u16) (P1+P2)*/
    DVM_CLEANUP_POP            = 0xA8, /* SS3.2 row 9: pop+run (P1+P2)      */
    DVM_CLEANUP_POP_QUIET      = 0xA9, /* SS3.2 row 10: pop, no run (P1+P2) */

    /*
     * Indirect-call / IAT opcodes -- RESERVED, NOT DISPATCHED.
     *
     * Space reserved per lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md SS8 (P0
     * rollout gate: "Opcode reservation + ImportDescriptor ABI"). The spec
     * names 0x2B/0x2C as the example pair; both are already defined with
     * operand shapes incompatible with the u16 import_index: 0x2B is
     * DVM_N_CALL_PTR (operand kind 'none', pops ptr+argc from stack) and
     * 0x2C is DVM_DIV. Repurposing them would break the existing wire-format
     * round-trip. 0xB0-0xB1 is the next free range above the 0xA0-0xA9
     * exception block (lifter/EXCEPTION_FRAME_DESIGN.md SS8), clear of
     * 0x00-0x3A (real opcodes), 0x80-0x90 (decoys), and 0xFF (trap).
     *
     * These values are not referenced by any `case` in daedalus_vm.c's
     * dispatch switch in this pass -- a wire byte in this range still falls
     * through to the existing `default:` (unknown opcode -> -1), identical
     * to pre-scaffolding behavior. The Python-side dispatch-table stub that
     * raises NotImplementedError lives in lifter/import_dispatch.py.
     */
    /* DVM_CALL_IMPORT is now dispatched (native x64 call-out; the u16 operand
     * is the guest argument window in qwords, see dvm_x64_callout_service);
     * DVM_JMP_IMPORT is still reserved and faults like any unknown opcode. */
    DVM_CALL_IMPORT            = 0xB0, /* native call-out: window_qwords: u16      */
    DVM_JMP_IMPORT             = 0xB1, /* SS3.2 tail-call via IAT slot:   import_index: u16 */

    /*
     * Atomic read-modify-write opcodes -- DISPATCHED.
     *
     * 0xB2-0xB9 continues the 0xB0-0xB1 carve-block precedent: the next free
     * range, clear of 0x00-0x3A (real opcodes), 0x80-0x90 (decoys), and 0xFF
     * (trap). These carry real dispatch cases in daedalus_vm.c built on the
     * MSVC interlocked intrinsics: pop val, pop addr; DVM_XADD*w does
     * *addr += val atomically at width w and pushes the OLD zero-extended
     * value, DVM_XCHG*w swaps atomically and pushes the OLD value. They are
     * the VM backend for LOCK-prefixed x64 RMW forms (lock add/sub/inc/dec,
     * lock xadd) and memory XCHG lifted by lifter/x64_lifter.py.
     */
    DVM_XADD8                  = 0xB2, /* pop val, addr; lock += on u8,  push old */
    DVM_XADD16                 = 0xB3, /* pop val, addr; lock += on u16, push old */
    DVM_XADD32                 = 0xB4, /* pop val, addr; lock += on u32, push old */
    DVM_XADD64                 = 0xB5, /* pop val, addr; lock += on u64, push old */
    DVM_XCHG8                  = 0xB6, /* pop val, addr; lock swap on u8,  push old */
    DVM_XCHG16                 = 0xB7, /* pop val, addr; lock swap on u16, push old */
    DVM_XCHG32                 = 0xB8, /* pop val, addr; lock swap on u32, push old */
    DVM_XCHG64                 = 0xB9, /* pop val, addr; lock swap on u64, push old */

    /*
     * SSE2 scalar-double opcodes -- DISPATCHED.
     *
     * 0xC0-0xCD is the next free block. Operands and results are 64-bit
     * patterns on the operand stack in x86 operand order: `a` (deeper) is the
     * instruction's destination, `b` (top) its source. Each opcode executes
     * the host CPU's own instruction in a MASM leaf (daedalus_fp64.asm) under
     * the thread's live MXCSR, which is the guest's: the interpreter never
     * reads or writes MXCSR, so rounding mode, DAZ/FTZ, NaN selection and the
     * sticky status flags are exactly the CPU's. The operands are read in
     * place and replaced only after the instruction returns, so an unmasked
     * SSE exception is raised with the operand stack and every guest register
     * local still holding pre-instruction state.
     */
    DVM_F64ADD                 = 0xC0, /* pop b, a; push a + b            (addsd)   */
    DVM_F64SUB                 = 0xC1, /* pop b, a; push a - b            (subsd)   */
    DVM_F64MUL                 = 0xC2, /* pop b, a; push a * b            (mulsd)   */
    DVM_F64DIV                 = 0xC3, /* pop b, a; push a / b            (divsd)   */
    DVM_F64MAX                 = 0xC4, /* pop b, a; push MAXSD(a, b)                */
    DVM_F64MIN                 = 0xC5, /* pop b, a; push MINSD(a, b)                */
    DVM_F64SQRT                = 0xC6, /* pop b; push sqrt(b)             (sqrtsd)  */
    DVM_F64COMI                = 0xC7, /* pop b, a; push CF|PF<<2|ZF<<6   (comisd)  */
    DVM_F64UCOMI               = 0xC8, /* pop b, a; push CF|PF<<2|ZF<<6   (ucomisd) */
    DVM_I64TOF64               = 0xC9, /* pop int64; push double    (cvtsi2sd r64)  */
    DVM_F64TOI32T              = 0xCA, /* pop double; push u32      (cvttsd2si r32) */
    DVM_F64TOI64T              = 0xCB, /* pop double; push int64    (cvttsd2si r64) */
    DVM_F32TOF64               = 0xCC, /* pop f32 (low dword); push double (cvtss2sd) */
    DVM_F64TOF32               = 0xCD, /* pop double; push f32 zero-extended (cvtsd2ss) */

    /*
     * Integer opcodes for x64 instructions with no short bytecode form --
     * DISPATCHED.
     *
     * 0xD0-0xDD is the next free block. Zero inline operands. Exact contracts
     * (daedalus/daedalus_intops.py is the reference model):
     *
     *   UDIV128/SDIV128  [hi, lo, d] -> [q, r, ok]: the 128/64 division of
     *                    64-bit DIV/IDIV. ok = 0 (q = r = 0) when the quotient
     *                    does not fit; the host DIV/IDIV never runs then, so
     *                    the interpreter itself cannot raise #DE. d = 0 is a
     *                    VM fault (the lifter raises the guest #DE first).
     *   LZCNT64          [x] -> [leading zeros of x, 64 for 0].
     *   CMPXCHG*w        [addr, exp, new] -> [old]: one bus-locked
     *                    compare-and-exchange at width w. Operands are read in
     *                    place, so a faulting access commits nothing.
     *   CPUID            [leaf, subleaf] -> [eax, ebx, ecx, edx]: the host
     *                    CPU's CPUID on the guest's own thread.
     *   REP_STOS*w       [dest_cell, count_cell, value] -> []: `rep stos` with
     *                    DF = 0 over two 64-bit cells (the guest RDI and RCX
     *                    locals), both written after every element so a fault
     *                    part-way presents the CPU's progress.
     *   XGETBV           [xcr] -> [eax, edx]: the host's XGETBV. A #GP/#UD it
     *                    raises is presented at the guest instruction.
     *   BSR32            [dst, src] -> [r]: the host's `bsr r32, r32` with the
     *                    register holding dst first (a zero source leaves what
     *                    this CPU leaves; vendors differ on the upper half).
     *
     * Opcodes outside 0x00..0x3A have no dvm_fetch_length entry and are
     * fetched with the full window, which is always safe (paged runtime).
     */
    DVM_UDIV128                = 0xD0, /* pop d, lo, hi; push q, r, ok    (div r64)   */
    DVM_SDIV128                = 0xD1, /* pop d, lo, hi; push q, r, ok    (idiv r64)  */
    DVM_LZCNT64                = 0xD2, /* pop x; push lzcnt(x)                        */
    DVM_CMPXCHG8               = 0xD3, /* pop new, exp, addr; lock cmpxchg u8; push old  */
    DVM_CMPXCHG16              = 0xD4, /* pop new, exp, addr; lock cmpxchg u16; push old */
    DVM_CMPXCHG32              = 0xD5, /* pop new, exp, addr; lock cmpxchg u32; push old */
    DVM_CMPXCHG64              = 0xD6, /* pop new, exp, addr; lock cmpxchg u64; push old */
    DVM_CPUID                  = 0xD7, /* pop subleaf, leaf; push eax, ebx, ecx, edx  */
    DVM_REP_STOS8              = 0xD8, /* pop value, count_cell, dest_cell; rep stosb */
    DVM_REP_STOS16             = 0xD9, /* pop value, count_cell, dest_cell; rep stosw */
    DVM_REP_STOS32             = 0xDA, /* pop value, count_cell, dest_cell; rep stosd */
    DVM_REP_STOS64             = 0xDB, /* pop value, count_cell, dest_cell; rep stosq */
    DVM_XGETBV                 = 0xDC, /* pop xcr; push eax, edx                      */
    DVM_BSR32                  = 0xDD  /* pop src, dst; push host bsr r32 result      */
} VvmOpcode;

/* ---- VM state ----------------------------------------------------------- */

/*
 * Tier-1 (cleanup) and Tier-2 (full fault) state below is used only by the
 * DVM_TIER2_FAULT_OPS scaffolding handlers (not compiled in any build).
 * The Python-side mirror lives at lifter/exception_frame.py:VmFaultState.
 *
 * DVM_CLEANUP_MAX rationale: MSVC _C_EH_MAX_NESTING ceiling is 65535;
 * consumer corpus peaks at ~8 nested __try/catch bodies, 32 gives ~4x
 * empirical headroom at 64 bytes of state (uint16_t * 32 = one cache-line
 * pair). Matches lifter/exception_frame.py:VM_CLEANUP_MAX. The C-side
 * cleanup_stack is wiped alongside `locals` on VM exit.
 *
 * DVM_SCOPE_STACK_MAX follows the same rationale -- real-world __try
 * nesting peaks at ~6-8, 32 gives 4x headroom. Separate from cleanup_stack
 * because the two stacks have different lifecycles (destructor-equivalents
 * vs. active try-scope IDs for handler lookup). Matches
 * lifter/exception_frame.py:VM_SCOPE_STACK_MAX.
 */
#define DVM_CLEANUP_MAX     32u
#define DVM_SCOPE_STACK_MAX 32u

/* Handler-table walker sentinel: a (code, entry) pair of (0, 0) ends the
 * table. Matches the lifter emitter convention; keep in sync with
 * tests/test_lifter_exceptions.py expectations. */
#define DVM_HANDLER_TABLE_SENTINEL 0u

/* Wildcard handler code: matches any pending fault. Mirrors
 * lifter/exception_frame.py:HANDLER_ANY and SS3.2's "0xFFFFFFFF for any"
 * convention. */
#define DVM_HANDLER_ANY 0xFFFFFFFFu

/*
 * DaedalusVM's physical layout is generated per build by daedalus/vm_layout.py
 * ('state-layout/v1').  The interpreter reaches every member by name, so the
 * generated body below is transparent to C; the generated MASM spine consumes
 * the same emitted offsets through typedef guards in daedalus_vm.c.
 *
 * Shuffle-off and one-file native harnesses use the checked-in canonical
 * layout generated from the canonical harness seed.  Builds that emit a
 * per-seed layout define DVM_GENERATED_VM_LAYOUT and put the generated
 * directory on the include path.  The generated paged-runtime section still
 * carries the literal declaration `uint8_t fetch_window[9];` -- the
 * nine-byte maximum instruction window pinned by test_daedalus_fetch_length.
 */
#if defined(DVM_GENERATED_VM_LAYOUT)
#include "daedalus_vm_layout.h"
#else
#include "daedalus_vm_layout_canonical.h"
#endif

/* ---- public API --------------------------------------------------------- */

/*
 * Execute a Daedalus VM program.
 *
 *   program      pointer to [u16 data_size][data][code] blob
 *   program_size total blob length in bytes
 *   args         up to 8 caller arguments (may be NULL if arg_count <= 0)
 *   arg_count    number of arguments supplied (values past 8 are ignored)
 *
 * Runs under DVM_CONTEXT_STUB: the stub-program opcode allowlist and the
 * DVM_MAX_STEPS budget.
 *
 * Returns the HALT status, 0..DVM_HALT_STATUS_MAX (0 = success, by
 * convention), or -1 on any VM error (stack under/overflow, out-of-range
 * jump, unknown or disallowed opcode, malformed header, a HALT operand outside
 * the status range, more than DVM_MAX_STEPS instructions).
 * The locals and operand stack are volatile-zeroed before returning.
 */
int daedalus_vm_exec(const uint8_t *program, uint32_t program_size,
                   const uint64_t *args, int arg_count);

/* Execute a program emitted by lifter/x64_lifter.py against a captured x64
 * register frame. GPRs and CF/PF/ZF/SF/OF are imported into the lifter's fixed
 * local slots before dispatch and committed back only after a successful HALT.
 * Other RFLAGS bits are preserved. A generated Win64 entry thunk will capture
 * the real caller frame and invoke this boundary; until then callers may build
 * a frame explicitly for leaf-function integration and native testing.
 *
 * image_base must be the loader-relocated base of the source module; it is
 * imported into a reserved local for ASLR-correct internal CALL return slots.
 * Runs under DVM_CONTEXT_X64: the lifted-code opcode allowlist (no n_*
 * natives, no n_call_ptr) and no step budget.
 * Lifted programs conventionally HALT with 0. Returns that HALT status, or -1
 * on malformed bytecode / VM failure. On failure, *context is unchanged. */
int daedalus_vm_exec_x64(const uint8_t *program, uint32_t program_size,
                         DaedalusX64Context *context,
                         const uint8_t *image_base);

/* Execute an authenticated page envelope. The expected identity comes from
 * the outer-section-authenticated descriptor and must match the envelope.
 * Same DVM_CONTEXT_X64 allowlist and (absent) step budget as
 * daedalus_vm_exec_x64. */
int daedalus_vm_exec_x64_paged(const uint8_t *envelope,
                               uint32_t envelope_size,
                               const uint8_t expected_program_id[16],
                               DaedalusX64Context *context,
                               const uint8_t *image_base);

#ifdef DVM_BLOCK_RUNTIME
/* Execute an authenticated 'DVSB' block envelope: one basic block resident
 * and decrypted at a time, faulted in as control flow crosses a boundary.
 * Identity and allowlist contract are as in daedalus_vm_exec_x64_paged; a
 * block-envelope plaintext is exactly the code region (the format carries no
 * [u16 data][code] container). */
int daedalus_vm_exec_x64_blocks(const uint8_t *envelope,
                                uint32_t envelope_size,
                                const uint8_t expected_program_id[16],
                                DaedalusX64Context *context,
                                const uint8_t *image_base);
#endif

#ifdef __cplusplus
}
#endif
