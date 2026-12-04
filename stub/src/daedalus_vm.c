/*
 * daedalus_vm.c -- Daedalus VM (DVM) interpreter for the Lethe stub.
 *
 * A stack-based bytecode machine used for the stub's crypto-critical paths and
 * selected target-application functions emitted by the x64 lifter. The dispatch
 * loop is intentionally generic: all domain knowledge lives in the (encrypted)
 * bytecode a builder emits, not in readable x64 here.
 *
 * Freestanding / no-CRT context (mirrors crypto.c / key_scatter.c):
 *   - No memcpy/memset/malloc/printf. Copies and zeroing are byte loops.
 *   - Sensitive wipes use `volatile uint8_t *` so the compiler cannot elide
 *     them (dead-store elimination).
 *   - All VM state is stack-allocated (about 5 KiB with authenticated paging).
 *   - The VM trusts its own bytecode for pointer/length values: memory ops
 *     just cast and dereference. Only structural invariants (stack depth, code
 *     bounds, jump targets, div-by-zero) are checked; on violation exec fails.
 */

#include "daedalus_vm.h"
#include "crypto.h"       /* crypto_sha256, crypto_hkdf_sha256 (pulls pack_info.h) */
#include "key_scatter.h"  /* key_scatter_init                                      */

#ifdef DVM_SHUFFLED
#include "daedalus_opcodes_shuffled.h"
#else
/* Identity (unshuffled) opcode mapping hash: shuffle_opcodes.opcode_mapping_sha256
 * over the canonical table with wire == canonical for every entry. Matches
 * lifter/virtualization_plan.py OpcodeTable.canonical().sha256. */
#define DVM_OPCODE_MAPPING_SHA256 \
    "8f1bd1fb5520a2f7b14a53bbcae332efd735919ce9751b2912d0a6003aefe51d"
#define DVM_HANDLER_VARIANT_SHA256 \
    "41b31ad73ed541bd478cc97567fdee815d4154666608703b7e1ac2ebcc8b873d"
#define DVM_HANDLER_VARIANT_ADD    0
#define DVM_HANDLER_VARIANT_SUB    0
#define DVM_HANDLER_VARIANT_XOR    0
#define DVM_HANDLER_VARIANT_AND    0
#define DVM_HANDLER_VARIANT_OR     0
#define DVM_HANDLER_VARIANT_NEG    0
#define DVM_HANDLER_VARIANT_CMP_EQ 0
#define DVM_HANDLER_VARIANT_CMP_NE 0
#endif

__declspec(dllexport) const char daedalus_opcode_mapping_sha256[] =
    DVM_OPCODE_MAPPING_SHA256;
__declspec(dllexport) const char daedalus_handler_variant_sha256[] =
    DVM_HANDLER_VARIANT_SHA256;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>      /* GetEnvironmentVariableA, SetEnvironmentVariableA      */
#include <intrin.h>       /* _InterlockedExchangeAdd{,8,16,64}, _InterlockedExchange{,8,16,64} */

/* Forward-declare the MASM trampoline for N_CALL_PTR (daedalus_trampoline.asm). */
extern uint64_t daedalus_trampoline_call(void *func, int argc, const uint64_t *argv);

/* One-instruction MASM boundaries for DVM_STORE128/LOAD128A/STORE128A.
 * Small unit harnesses that link this file without the MASM helper resolve
 * portable fallbacks so the interpreter links; production lethe_stub_x64 and
 * the XMM-native proofs link the real single-instruction boundaries. The
 * fallbacks are intentionally only link fillers for harnesses that never
 * execute 128-bit opcodes: they cannot reproduce cross-page store atomicity
 * or the exact aligned-SSE fault vector. */
extern void dvm_store128_unaligned(void *destination, uint64_t low, uint64_t high);
extern void dvm_load128_aligned(const void *source, uint64_t *low, uint64_t *high);
extern void dvm_store128_aligned(void *destination, uint64_t low, uint64_t high);
void dvm_store128_unaligned_fallback(void *destination, uint64_t low, uint64_t high)
{
    uint64_t *out = (uint64_t *)destination;
    out[0] = low;
    out[1] = high;
}
void dvm_load128_aligned_fallback(const void *source, uint64_t *low, uint64_t *high)
{
    const uint64_t *in = (const uint64_t *)source;
    if (((uintptr_t)source & 15u) != 0)
        *((volatile uint64_t *)(uintptr_t)0) = 0;
    *low = in[0];
    *high = in[1];
}
void dvm_store128_aligned_fallback(void *destination, uint64_t low, uint64_t high)
{
    uint64_t *out = (uint64_t *)destination;
    if (((uintptr_t)destination & 15u) != 0)
        *((volatile uint64_t *)(uintptr_t)0) = 0;
    out[0] = low;
    out[1] = high;
}
#pragma comment(linker, "/alternatename:dvm_store128_unaligned=dvm_store128_unaligned_fallback")
#pragma comment(linker, "/alternatename:dvm_load128_aligned=dvm_load128_aligned_fallback")
#pragma comment(linker, "/alternatename:dvm_store128_aligned=dvm_store128_aligned_fallback")

/* Native x64 call-out (daedalus_x64_callout.asm). Unit-test harnesses that link
 * this file without the MASM routine resolve the name to a fail-closed
 * fallback through the MSVC /alternatename directive, so DVM_CALL_IMPORT there
 * faults instead of failing the link. The stub DLL links the real routine. */
int daedalus_x64_callout_unavailable(DaedalusX64Callout *frame)
{
    (void)frame;
    return -1;
}
#pragma comment(linker, "/alternatename:daedalus_x64_callout=daedalus_x64_callout_unavailable")

/* ---- tiny local helpers (no CRT) ---------------------------------------- */

/* Push v onto the operand stack. Returns 0 on success, 1 on overflow. */
static __forceinline int dvm_push(DaedalusVM *vm, uint64_t v)
{
    if (vm->sp >= DVM_STACK_SIZE)
        return 1;
    vm->stack[vm->sp++] = v;
    return 0;
}

/* Pop TOS into *out. Returns 0 on success, 1 on underflow. */
static __forceinline int dvm_pop(DaedalusVM *vm, uint64_t *out)
{
    if (vm->sp <= 0)
        return 1;
    *out = vm->stack[--vm->sp];
    return 0;
}

/* 1 if the instruction at pc has `total_len` bytes (opcode + operands) in
 * range; 0 if reading its operands would run past the end of code. */
static __forceinline int dvm_have(const DaedalusVM *vm, uint32_t total_len)
{
    return ((uint64_t)vm->pc + total_len) <= (uint64_t)vm->code_size;
}

static __forceinline uint16_t dvm_rd_u16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static __forceinline uint32_t dvm_rd_u32(const uint8_t *p)
{
    return  (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static __forceinline uint64_t dvm_rd_u64(const uint8_t *p)
{
    return (uint64_t)dvm_rd_u32(p) | ((uint64_t)dvm_rd_u32(p + 4) << 32);
}

#ifdef DVM_PAGED_RUNTIME
static int dvm_identity_equal(const uint8_t left[16], const uint8_t right[16])
{
    uint8_t difference = 0;
    uint32_t i;
    for (i = 0; i < 16; ++i)
        difference |= (uint8_t)(left[i] ^ right[i]);
    return difference == 0;
}

static int dvm_paged_read(DaedalusVM *vm, uint32_t offset,
                          uint8_t *out, uint32_t size)
{
    DvmPageCache *cache = &vm->page_cache;
    uint32_t page_index;
    uint32_t within_page;
    uint32_t i;
    uint8_t master_key[DVM_PAGE_MASTER_KEY_SIZE];
    DvmPageStatus status;

    if (size == 0)
        return 0;
    if ((uint64_t)offset + size > cache->view.plaintext_size)
        return 1;
    page_index = offset / cache->view.page_size;
    within_page = offset % cache->view.page_size;
    if (cache->cached_index == page_index &&
        (uint64_t)within_page + size <= cache->cached_size) {
        for (i = 0; i < size; ++i)
            out[i] = cache->page[within_page + i];
        return 0;
    }
    if (key_scatter_get(master_key) != 0) {
        orion_secure_wipe(master_key, sizeof(master_key));
        return 1;
    }
    status = dvm_page_cache_read(cache, master_key, offset, out, size);
    orion_secure_wipe(master_key, sizeof(master_key));
    return status == DVM_PAGE_OK ? 0 : 1;
}

/* Authenticate + decrypt one page into the (single-entry) cache. The master
 * key is reconstructed from key_scatter only for this miss and wiped after. */
static int dvm_paged_open(DaedalusVM *vm, uint32_t page_index)
{
    uint8_t master_key[DVM_PAGE_MASTER_KEY_SIZE];
    const uint8_t *page = NULL;
    uint32_t size = 0;
    DvmPageStatus status;

    if (key_scatter_get(master_key) != 0) {
        orion_secure_wipe(master_key, sizeof(master_key));
        return 1;
    }
    status = dvm_page_cache_open(&vm->page_cache, master_key, page_index,
                                 &page, &size);
    orion_secure_wipe(master_key, sizeof(master_key));
    return status == DVM_PAGE_OK ? 0 : 1;
}

/* Total encoded length (opcode + inline operands) of a canonical opcode, used
 * only to decide whether an instruction near the end of a page really crosses
 * into the next page. Opcodes outside the contiguous 0x00..0x3A base ISA return
 * the full fetch window, i.e. exactly the pre-existing conservative behaviour,
 * so future ISA additions stay correct without touching this table.
 * tests/test_daedalus_fetch_length.py pins every entry against
 * daedalus_asm.OPCODES. */
#define DVM_FETCH_WINDOW 9u
static __forceinline uint32_t dvm_fetch_length(uint8_t op)
{
    switch (op) {
    case DVM_PUSH_IMM8: case DVM_PUSH_ARG: case DVM_PICK:
        return 2u;
    case DVM_LOCAL_ADDR: case DVM_DATA_ADDR: case DVM_PUSH_IMM16:
        return 3u;
    case DVM_PUSH_IMM32: case DVM_JMP: case DVM_JZ: case DVM_JNZ: case DVM_CALL:
        return 5u;
    case DVM_PUSH_IMM64:
        return 9u;
    default:
        return op <= DVM_STORE128A ? 1u : DVM_FETCH_WINDOW;
    }
}

/* Plaintext of the instruction at plaintext `offset` (`size` = fetch window,
 * clipped at the program end). An instruction inside one page is read in place
 * from the authenticated cache page -- no second plaintext copy and no per-
 * instruction wipe. Only an instruction whose bytes really span two pages is
 * assembled in vm->fetch_window (wiped after dispatch). Returns NULL on any
 * range or authentication failure. */
static const uint8_t *dvm_paged_fetch(DaedalusVM *vm, uint32_t offset,
                                      uint32_t size)
{
    DvmPageCache *cache = &vm->page_cache;
    uint32_t page_size = cache->view.page_size;     /* validated power of two */
    uint32_t within = offset & (page_size - 1u);
    uint32_t start = offset - within;

    if (size == 0 || (uint64_t)offset + size > cache->view.plaintext_size)
        return NULL;
    /* cached_index < 4096 and page_size <= 4096, so the product cannot wrap;
     * the division only runs on a miss. */
    if ((cache->cached_index == DVM_PAGE_NO_CACHE ||
         cache->cached_index * page_size != start) &&
        dvm_paged_open(vm, start / page_size) != 0)
        return NULL;
    if (within >= cache->cached_size)
        return NULL;
    if (within + size > page_size) {
        uint8_t op = cache->page[within];
#ifdef DVM_SHUFFLED
        op = DVM_OPCODE_UNMAP[op];
#endif
        if (dvm_fetch_length(op) < size)
            size = dvm_fetch_length(op);
    }
    if ((uint64_t)within + size <= cache->cached_size)
        return cache->page + within;
    orion_secure_wipe(vm->fetch_window, sizeof(vm->fetch_window));
    if (dvm_paged_read(vm, offset, vm->fetch_window, size) != 0)
        return NULL;
    return vm->fetch_window;
}
#endif

/* Per-build handler-body variants. All arithmetic is uint64_t, so wraparound
 * is defined and every formula is bit-exact. Volatile intermediates keep the
 * optimizer from collapsing the diversified forms back into one instruction
 * sequence at /O2. The generated header records and hashes every selection. */
static __forceinline uint64_t dvm_sem_add(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_ADD == 0
    return a + b;
#else
    volatile uint64_t neg_b = (~b) + 1u;
    return a - neg_b;
#endif
}

static __forceinline uint64_t dvm_sem_sub(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_SUB == 0
    return a - b;
#else
    volatile uint64_t neg_b = (~b) + 1u;
    return a + neg_b;
#endif
}

static __forceinline uint64_t dvm_sem_xor(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_XOR == 0
    return a ^ b;
#else
    volatile uint64_t either = a | b;
    volatile uint64_t both = a & b;
    return either & ~both;
#endif
}

static __forceinline uint64_t dvm_sem_and(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_AND == 0
    return a & b;
#else
    volatile uint64_t not_a = ~a;
    volatile uint64_t not_b = ~b;
    return ~(not_a | not_b);
#endif
}

static __forceinline uint64_t dvm_sem_or(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_OR == 0
    return a | b;
#else
    volatile uint64_t not_a = ~a;
    volatile uint64_t not_b = ~b;
    return ~(not_a & not_b);
#endif
}

static __forceinline uint64_t dvm_sem_neg(uint64_t a)
{
#if DVM_HANDLER_VARIANT_NEG == 0
    return ~a + 1u;
#else
    return UINT64_C(0) - a;
#endif
}

static __forceinline uint64_t dvm_sem_cmp_eq(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_CMP_EQ == 0
    return (uint64_t)(a == b ? 1u : 0u);
#else
    volatile uint64_t difference = a ^ b;
    return (uint64_t)(difference == 0 ? 1u : 0u);
#endif
}

static __forceinline uint64_t dvm_sem_cmp_ne(uint64_t a, uint64_t b)
{
#if DVM_HANDLER_VARIANT_CMP_NE == 0
    return (uint64_t)(a != b ? 1u : 0u);
#else
    volatile uint64_t difference = a ^ b;
    return (uint64_t)(difference != 0 ? 1u : 0u);
#endif
}

/* ---- x64 native call-out (DVM_CALL_IMPORT) ------------------------------ */

static void dvm_x64_local_write(DaedalusVM *vm, uint32_t off, uint64_t value);
static uint64_t dvm_x64_local_read(const DaedalusVM *vm, uint32_t off);

/* Mirrors daedalus_ref.py RefVM 'call_import' + lifter/oracle.py
 * UnicornCallout. Guest GPRs, CF/PF/ZF/SF/OF and volatile XMM0-XMM5 go to the callee
 * from the authoritative VM-local XMM state; every GPR except RSP, the
 * callee's arithmetic flags and XMM0-XMM5 come back into those locals.
 * The MASM routine copies `window_qwords` qwords from the guest RSP as the
 * callee's home space + stack arguments and writes back only bytes the callee
 * changed there. Returns 0, or -1 (VM fault) on a malformed request. */
static int dvm_x64_callout_service(DaedalusVM *vm, uint64_t target,
                                   uint64_t return_va, uint32_t window_qwords)
{
    static const struct { uint32_t local; uint64_t bit; } flag_map[5] = {
        { DVM_X64_LOCAL_CF, DVM_X64_RFLAGS_CF },
        { DVM_X64_LOCAL_PF, DVM_X64_RFLAGS_PF },
        { DVM_X64_LOCAL_ZF, DVM_X64_RFLAGS_ZF },
        { DVM_X64_LOCAL_SF, DVM_X64_RFLAGS_SF },
        { DVM_X64_LOCAL_OF, DVM_X64_RFLAGS_OF },
    };
    DaedalusX64Callout frame;
    volatile uint8_t *scrub;
    uint32_t i, b;
    int rc;

    if (!vm->x64_callouts || target == 0 || return_va == 0)
        return -1;
    if (window_qwords < 4u || window_qwords > DVM_X64_CALLOUT_WINDOW_QWORDS)
        return -1;
    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        frame.gpr[i] = dvm_rd_u64(&vm->locals[i * 8u]);
    frame.rflags = 0;
    for (i = 0; i < 5u; i++)
        if (vm->locals[flag_map[i].local] & 1u)
            frame.rflags |= flag_map[i].bit;
    frame.target = target;
    frame.return_va = return_va;
    frame.unwind_rsp = frame.gpr[DVM_X64_RSP];
    frame.window_bytes = (uint64_t)window_qwords * 8u;
    for (i = 0; i < DVM_X64_XMM_VOLATILE_QWORDS; i++) {
        uint32_t off = DVM_X64_LOCAL_XMM_BASE +
            (i / 2u) * DVM_X64_XMM_STRIDE + (i & 1u) * 8u;
        frame.xmm[i] = dvm_x64_local_read(vm, off);
    }
    frame.vm_state = (uint64_t)(uintptr_t)vm;

    rc = daedalus_x64_callout(&frame);

    if (rc == 0) {
        for (i = 0; i < DVM_X64_GPR_COUNT; i++) {
            if (i == DVM_X64_RSP)
                continue;
            for (b = 0; b < 8u; b++)
                vm->locals[i * 8u + b] = (uint8_t)(frame.gpr[i] >> (b * 8u));
        }
        for (i = 0; i < 5u; i++) {
            for (b = 0; b < 8u; b++)
                vm->locals[flag_map[i].local + b] = 0;
            vm->locals[flag_map[i].local] =
                (uint8_t)((frame.rflags & flag_map[i].bit) ? 1u : 0u);
        }
        for (i = 0; i < DVM_X64_XMM_VOLATILE_QWORDS; i++) {
            uint32_t off = DVM_X64_LOCAL_XMM_BASE +
                (i / 2u) * DVM_X64_XMM_STRIDE + (i & 1u) * 8u;
            dvm_x64_local_write(vm, off, frame.xmm[i]);
        }
    }
    scrub = (volatile uint8_t *)&frame;
    for (i = 0; i < (uint32_t)sizeof(frame); i++)
        scrub[i] = 0;
    return rc == 0 ? 0 : -1;
}

/* ---- interpreter -------------------------------------------------------- */

static int dvm_run(DaedalusVM *vm)
{
#ifdef DVM_ROLLING_V2
    /* Per-run dispatch watchdog (hardened build). A local counter -> no
     * DaedalusVM layout change. Fail closed on a self-loop / runaway. */
    uint32_t dvm_steps = 0;
#endif
    while (1) {
        uint8_t op;
        const uint8_t *ip = NULL;
                                /* plaintext of the CURRENT instruction      */
#ifdef DVM_ROLLING
        uint8_t dvm_win[DVM_ROLL_MAX_INSTR];
#endif

#ifdef DVM_ROLLING_V2
        if (++dvm_steps > DVM_MAX_STEPS)
            return -1;    /* watchdog: caller (daedalus_vm_exec) wipes state */
#endif

        if (vm->pc >= vm->code_size)
            return -1;                       /* ran past code without HALT   */

#ifdef DVM_PAGED_RUNTIME
        if (vm->paged) {
            uint32_t remaining = vm->code_size - vm->pc;
            uint32_t fetch_size = remaining < sizeof(vm->fetch_window) ?
                                  remaining : (uint32_t)sizeof(vm->fetch_window);
            ip = dvm_paged_fetch(vm, 2u + vm->pc, fetch_size);
            if (ip == NULL)
                return -1;
        }
#endif
#ifdef DVM_ROLLING
        if (vm->rolling) {
            uint32_t dvm_ilen;
            /* Reconstruct just this instruction from the history-keyed
             * ciphertext; a mid-block start, byte flip or wrong seed faults. */
#ifdef DVM_ROLLING_V2
            int dvm_frc;
            if (vm->roll.v2)   /* 'VS': whole-program chained decode */
                dvm_frc = dvm_rolling_fetch_v2(&vm->roll, vm->pc,
                                               dvm_win, &dvm_ilen);
            else               /* 'VR': v1 per-block decode */
                dvm_frc = dvm_rolling_fetch(&vm->roll, vm->pc,
                                            dvm_win, &dvm_ilen);
            if (dvm_frc != 0)
                return -1;
#else
            if (dvm_rolling_fetch(&vm->roll, vm->pc, dvm_win, &dvm_ilen) != 0)
                return -1;
#endif
            ip = dvm_win;
        }
#endif
        if (ip == NULL) {
            if (vm->code == NULL)
                return -1;
            ip = vm->code + vm->pc;
        }
        op = ip[0];
#ifdef DVM_SHUFFLED
        op = DVM_OPCODE_UNMAP[op];
#endif

        switch (op) {

        /* ---- stack manipulation --------------------------------------- */
        case DVM_HALT: {
            uint64_t v;
            if (dvm_pop(vm, &v)) return -1;
#ifdef DVM_ROLLING
            /* wipe the last decoded instruction's plaintext window on the way
             * out (the normal exit) so no instruction plaintext lingers. */
            {
                volatile uint8_t *z = (volatile uint8_t *)dvm_win;
                int wi;
                for (wi = 0; wi < DVM_ROLL_MAX_INSTR; wi++) z[wi] = 0;
            }
#endif
            return (int)v;
        }
        case DVM_NOP:
            vm->pc += 1;
            break;
        case DVM_PUSH_IMM8:
            if (!dvm_have(vm, 2)) return -1;
            if (dvm_push(vm, (uint64_t)ip[1])) return -1;
            vm->pc += 2;
            break;
        case DVM_PUSH_IMM32:
            if (!dvm_have(vm, 5)) return -1;
            if (dvm_push(vm, (uint64_t)dvm_rd_u32(ip + 1)))
                return -1;
            vm->pc += 5;
            break;
        case DVM_PUSH_IMM64:
            if (!dvm_have(vm, 9)) return -1;
            if (dvm_push(vm, dvm_rd_u64(ip + 1))) return -1;
            vm->pc += 9;
            break;
        case DVM_POP: {
            uint64_t t;
            if (dvm_pop(vm, &t)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_DUP: {
            uint64_t t;
            if (dvm_pop(vm, &t)) return -1;
            if (dvm_push(vm, t)) return -1;
            if (dvm_push(vm, t)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_SWAP: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, b) || dvm_push(vm, a)) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- arithmetic ----------------------------------------------- */
        case DVM_ADD: case DVM_SUB: case DVM_XOR: case DVM_AND:
        case DVM_OR:  case DVM_SHL: case DVM_SHR: case DVM_MUL: {
            uint64_t a, b, r;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            switch (op) {
            case DVM_ADD: r = dvm_sem_add(a, b); break;
            case DVM_SUB: r = dvm_sem_sub(a, b); break;
            case DVM_XOR: r = dvm_sem_xor(a, b); break;
            case DVM_AND: r = dvm_sem_and(a, b); break;
            case DVM_OR:  r = dvm_sem_or(a, b);  break;
            /* Mask the shift count to 6 bits: shifting a uint64_t by >= 64 is
             * C undefined behavior, and the reference oracle (daedalus_ref.py)
             * masks with (b & 63) -- match it so C and Python never diverge. */
            case DVM_SHL: r = a << (b & 63); break;
            case DVM_SHR: r = a >> (b & 63); break;
            default:      r = a * b;  break;    /* DVM_MUL */
            }
            if (dvm_push(vm, r)) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- memory --------------------------------------------------- */
        case DVM_LOAD8: {
            uint64_t addr;
            if (dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)*(const uint8_t *)(uintptr_t)addr))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_LOAD32: {
            uint64_t addr;
            if (dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)*(const uint32_t *)(uintptr_t)addr))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_LOAD64: {
            uint64_t addr;
            if (dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, *(const uint64_t *)(uintptr_t)addr)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_STORE8: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            *(uint8_t *)(uintptr_t)addr = (uint8_t)val;
            vm->pc += 1;
            break;
        }
        case DVM_STORE32: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            *(uint32_t *)(uintptr_t)addr = (uint32_t)val;
            vm->pc += 1;
            break;
        }
        case DVM_STORE64: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            *(uint64_t *)(uintptr_t)addr = val;
            vm->pc += 1;
            break;
        }
        case DVM_STORE128: {
            uint64_t addr, low, high;
            if (dvm_pop(vm, &high) || dvm_pop(vm, &low) || dvm_pop(vm, &addr))
                return -1;
            dvm_store128_unaligned((void *)(uintptr_t)addr, low, high);
            vm->pc += 1;
            break;
        }
        case DVM_LOAD128A: {
            uint64_t addr, low, high;
            if (vm->sp <= 0 || vm->sp >= DVM_STACK_SIZE)
                return -1;
            addr = vm->stack[vm->sp - 1];
            dvm_load128_aligned((const void *)(uintptr_t)addr, &low, &high);
            /* Commit stack state only after the aligned read succeeds. */
            vm->stack[vm->sp - 1] = low;
            vm->stack[vm->sp] = high;
            vm->sp += 1;
            vm->pc += 1;
            break;
        }
        case DVM_STORE128A: {
            uint64_t addr, low, high;
            if (vm->sp < 3)
                return -1;
            addr = vm->stack[vm->sp - 3];
            low = vm->stack[vm->sp - 2];
            high = vm->stack[vm->sp - 1];
            dvm_store128_aligned((void *)(uintptr_t)addr, low, high);
            /* Preserve the operand stack when the aligned store faults. */
            vm->sp -= 3;
            vm->pc += 1;
            break;
        }

        /* ---- atomic read-modify-write --------------------------------- */
        /* pop val, pop addr; the interlocked intrinsic performs the RMW as
         * one bus-locked operation and returns the OLD memory value, which is
         * pushed zero-extended at the access width (matching load{width}).
         * MSVC spells the 32-bit intrinsics without a width suffix. */
        case DVM_XADD8: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint8_t)_InterlockedExchangeAdd8(
                    (volatile char *)(uintptr_t)addr, (char)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XADD16: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint16_t)_InterlockedExchangeAdd16(
                    (volatile short *)(uintptr_t)addr, (short)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XADD32: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint32_t)_InterlockedExchangeAdd(
                    (volatile long *)(uintptr_t)addr, (long)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XADD64: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)_InterlockedExchangeAdd64(
                    (volatile long long *)(uintptr_t)addr, (long long)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XCHG8: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint8_t)_InterlockedExchange8(
                    (volatile char *)(uintptr_t)addr, (char)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XCHG16: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint16_t)_InterlockedExchange16(
                    (volatile short *)(uintptr_t)addr, (short)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XCHG32: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)(uint32_t)_InterlockedExchange(
                    (volatile long *)(uintptr_t)addr, (long)val)))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_XCHG64: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)_InterlockedExchange64(
                    (volatile long long *)(uintptr_t)addr, (long long)val)))
                return -1;
            vm->pc += 1;
            break;
        }

        /* ---- comparison ----------------------------------------------- */
        case DVM_CMP_EQ: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, dvm_sem_cmp_eq(a, b))) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_CMP_LT: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, (uint64_t)(a < b ? 1u : 0u))) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- control flow --------------------------------------------- */
        case DVM_JMP: {
            uint32_t target;
            if (!dvm_have(vm, 5)) return -1;
            target = dvm_rd_u32(ip + 1);
            if (target >= vm->code_size) return -1;
            vm->pc = target;
            break;
        }
        case DVM_JZ: {
            uint64_t cond;
            uint32_t target;
            if (!dvm_have(vm, 5)) return -1;
            if (dvm_pop(vm, &cond)) return -1;
            target = dvm_rd_u32(ip + 1);
            if (target >= vm->code_size) return -1;
            if (cond == 0) vm->pc = target;
            else           vm->pc += 5;
            break;
        }
        case DVM_JNZ: {
            uint64_t cond;
            uint32_t target;
            if (!dvm_have(vm, 5)) return -1;
            if (dvm_pop(vm, &cond)) return -1;
            target = dvm_rd_u32(ip + 1);
            if (target >= vm->code_size) return -1;
            if (cond != 0) vm->pc = target;
            else           vm->pc += 5;
            break;
        }

        /* ---- data access ---------------------------------------------- */
        case DVM_PUSH_ARG: {
            uint8_t idx;
            if (!dvm_have(vm, 2)) return -1;
            idx = ip[1];
            if (idx >= 8 || (int)idx >= vm->arg_count) return -1;
            if (dvm_push(vm, vm->args[idx])) return -1;
            vm->pc += 2;
            break;
        }
        case DVM_LOCAL_ADDR: {
            uint16_t off;
            if (!dvm_have(vm, 3)) return -1;
            off = dvm_rd_u16(ip + 1);
            if (off >= DVM_LOCAL_SIZE) return -1;
            if (dvm_push(vm, (uint64_t)(uintptr_t)&vm->locals[off])) return -1;
            vm->pc += 3;
            break;
        }
        case DVM_DATA_ADDR: {
            uint16_t off;
            if (!dvm_have(vm, 3)) return -1;
            off = dvm_rd_u16(ip + 1);
            if (off >= vm->data_size) return -1;
            if (dvm_push(vm, (uint64_t)(uintptr_t)&vm->data[off])) return -1;
            vm->pc += 3;
            break;
        }

        /* ---- native crypto operations --------------------------------- */
        case DVM_N_SHA256: {
            uint64_t data, len, out;
            int r;
            if (dvm_pop(vm, &out) || dvm_pop(vm, &len) || dvm_pop(vm, &data))
                return -1;
            r = crypto_sha256((const void *)(uintptr_t)data, (size_t)len,
                              (uint8_t *)(uintptr_t)out);
            if (dvm_push(vm, (uint64_t)r)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_N_HKDF: {
            uint64_t ikm, ikm_len, salt, salt_len, info, info_len, out, out_len;
            int r;
            if (dvm_pop(vm, &out_len) || dvm_pop(vm, &out) ||
                dvm_pop(vm, &info_len) || dvm_pop(vm, &info) ||
                dvm_pop(vm, &salt_len) || dvm_pop(vm, &salt) ||
                dvm_pop(vm, &ikm_len) || dvm_pop(vm, &ikm))
                return -1;
            r = crypto_hkdf_sha256(
                    (const uint8_t *)(uintptr_t)ikm,  (size_t)ikm_len,
                    (const uint8_t *)(uintptr_t)salt, (size_t)salt_len,
                    (const uint8_t *)(uintptr_t)info, (size_t)info_len,
                    (uint8_t *)(uintptr_t)out,        (size_t)out_len);
            if (dvm_push(vm, (uint64_t)r)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_N_XOR_BUF: {
            uint64_t dst, src_a, src_b, len, i;
            uint8_t *d;
            const uint8_t *a, *b;
            if (dvm_pop(vm, &len) || dvm_pop(vm, &src_b) ||
                dvm_pop(vm, &src_a) || dvm_pop(vm, &dst))
                return -1;
            d = (uint8_t *)(uintptr_t)dst;
            a = (const uint8_t *)(uintptr_t)src_a;
            b = (const uint8_t *)(uintptr_t)src_b;
            for (i = 0; i < len; i++)
                d[i] = (uint8_t)(a[i] ^ b[i]);
            vm->pc += 1;
            break;
        }
        case DVM_N_GETENV: {
            uint64_t name, buf, bufsize;
            DWORD written;
            if (dvm_pop(vm, &bufsize) || dvm_pop(vm, &buf) || dvm_pop(vm, &name))
                return -1;
            written = GetEnvironmentVariableA((LPCSTR)(uintptr_t)name,
                                              (LPSTR)(uintptr_t)buf,
                                              (DWORD)bufsize);
            if (dvm_push(vm, (uint64_t)written)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_N_SETENV_NULL: {
            uint64_t name;
            if (dvm_pop(vm, &name)) return -1;
            SetEnvironmentVariableA((LPCSTR)(uintptr_t)name, NULL);
            vm->pc += 1;
            break;
        }
        case DVM_N_HEX_DECODE: {
            uint64_t hex, hex_len, out, i;
            const uint8_t *h;
            uint8_t *o;
            if (dvm_pop(vm, &out) || dvm_pop(vm, &hex_len) || dvm_pop(vm, &hex))
                return -1;
            h = (const uint8_t *)(uintptr_t)hex;
            o = (uint8_t *)(uintptr_t)out;
            for (i = 0; i < hex_len / 2; i++) {
                uint8_t hi = h[2 * i];
                uint8_t lo = h[2 * i + 1];
                hi = (uint8_t)((hi >= 'a') ? hi - 'a' + 10 :
                               (hi >= 'A') ? hi - 'A' + 10 : hi - '0');
                lo = (uint8_t)((lo >= 'a') ? lo - 'a' + 10 :
                               (lo >= 'A') ? lo - 'A' + 10 : lo - '0');
                o[i] = (uint8_t)((hi << 4) | lo);
            }
            vm->pc += 1;
            break;
        }
        case DVM_N_ZERO_MEM: {
            uint64_t ptr, len, i;
            volatile uint8_t *p;
            if (dvm_pop(vm, &len) || dvm_pop(vm, &ptr)) return -1;
            p = (volatile uint8_t *)(uintptr_t)ptr;
            for (i = 0; i < len; i++)
                p[i] = 0;
            vm->pc += 1;
            break;
        }
        case DVM_N_SCATTER_INIT: {
            uint64_t key;
            int r;
            if (dvm_pop(vm, &key)) return -1;
            r = key_scatter_init((uint8_t *)(uintptr_t)key);
            if (dvm_push(vm, (uint64_t)r)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_N_COPY_MEM: {
            uint64_t dst, src, len, i;
            uint8_t *d;
            const uint8_t *s;
            if (dvm_pop(vm, &len) || dvm_pop(vm, &src) || dvm_pop(vm, &dst))
                return -1;
            d = (uint8_t *)(uintptr_t)dst;
            s = (const uint8_t *)(uintptr_t)src;
            for (i = 0; i < len; i++)
                d[i] = s[i];
            vm->pc += 1;
            break;
        }
        case DVM_N_XOR_REPEAT: {
            uint64_t dst, src, repeat_len, total_len, i;
            uint8_t *d;
            const uint8_t *s;
            if (dvm_pop(vm, &total_len) || dvm_pop(vm, &repeat_len) ||
                dvm_pop(vm, &src) || dvm_pop(vm, &dst))
                return -1;
            if (repeat_len == 0) return -1;         /* guard % by zero */
            d = (uint8_t *)(uintptr_t)dst;
            s = (const uint8_t *)(uintptr_t)src;
            for (i = 0; i < total_len; i++)
                d[i] = (uint8_t)(d[i] ^ s[i % repeat_len]);
            vm->pc += 1;
            break;
        }
        case DVM_N_XOR_CONST: {
            uint64_t buf, len, byte_val, i;
            uint8_t *b;
            uint8_t bv;
            if (dvm_pop(vm, &byte_val) || dvm_pop(vm, &len) || dvm_pop(vm, &buf))
                return -1;
            b  = (uint8_t *)(uintptr_t)buf;
            bv = (uint8_t)byte_val;
            for (i = 0; i < len; i++)
                b[i] = (uint8_t)(b[i] ^ bv);
            vm->pc += 1;
            break;
        }

        /* ---- v2: CALL / RET (separate return stack) ---------------------- */
        case DVM_CALL: {
            uint32_t target;
            if (!dvm_have(vm, 5)) return -1;
            target = dvm_rd_u32(ip + 1);
            if (target >= vm->code_size) return -1;
            if (vm->rsp >= DVM_RET_STACK_SIZE) return -1;   /* overflow */
            vm->ret_stack[vm->rsp++] = vm->pc + 5;
            vm->pc = target;
            break;
        }
        case DVM_RET: {
            if (vm->rsp <= 0) return -1;                    /* underflow */
            vm->pc = vm->ret_stack[--vm->rsp];
            break;
        }

        /* ---- v2: native call via trampoline ------------------------------ */
        case DVM_N_CALL_PTR: {
            uint64_t func_ptr, ac, argv_local[8], result;
            int argc, i;
            if (dvm_pop(vm, &func_ptr)) return -1;
            if (dvm_pop(vm, &ac)) return -1;
            argc = (int)ac;
            if (argc < 0 || argc > 8) return -1;
            for (i = argc - 1; i >= 0; i--) {
                if (dvm_pop(vm, &argv_local[i])) return -1;
            }
            result = daedalus_trampoline_call((void *)(uintptr_t)func_ptr,
                                            argc, argv_local);
            if (dvm_push(vm, result)) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- v2: div / mod (with zero check) ----------------------------- */
        case DVM_DIV: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (b == 0) return -1;
            if (dvm_push(vm, a / b)) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_MOD: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (b == 0) return -1;
            if (dvm_push(vm, a % b)) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- v2: unary ops ----------------------------------------------- */
        case DVM_NEG: {
            uint64_t a;
            if (dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, dvm_sem_neg(a))) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_NOT: {
            uint64_t a;
            if (dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, ~a)) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- v2: additional comparisons ---------------------------------- */
        case DVM_CMP_GT: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, (uint64_t)(a > b ? 1u : 0u))) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_CMP_GE: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, (uint64_t)(a >= b ? 1u : 0u))) return -1;
            vm->pc += 1;
            break;
        }
        case DVM_CMP_NE: {
            uint64_t a, b;
            if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
            if (dvm_push(vm, dvm_sem_cmp_ne(a, b))) return -1;
            vm->pc += 1;
            break;
        }

        /* ---- v2: PUSH_IMM16 --------------------------------------------- */
        case DVM_PUSH_IMM16:
            if (!dvm_have(vm, 3)) return -1;
            if (dvm_push(vm, (uint64_t)dvm_rd_u16(ip + 1)))
                return -1;
            vm->pc += 3;
            break;

        /* ---- v2: 16-bit memory ------------------------------------------- */
        case DVM_LOAD16: {
            uint64_t addr;
            if (dvm_pop(vm, &addr)) return -1;
            if (dvm_push(vm, (uint64_t)*(const uint16_t *)(uintptr_t)addr))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_STORE16: {
            uint64_t addr, val;
            if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
            *(uint16_t *)(uintptr_t)addr = (uint16_t)val;
            vm->pc += 1;
            break;
        }

        /* ---- v2: ROT3 / PICK -------------------------------------------- */
        case DVM_ROT3: {
            uint64_t a, b, c;
            if (dvm_pop(vm, &a) || dvm_pop(vm, &b) || dvm_pop(vm, &c))
                return -1;
            if (dvm_push(vm, a) || dvm_push(vm, c) || dvm_push(vm, b))
                return -1;
            vm->pc += 1;
            break;
        }
        case DVM_PICK: {
            uint8_t n;
            int idx;
            if (!dvm_have(vm, 2)) return -1;
            n = ip[1];
            idx = vm->sp - 1 - (int)n;
            if (idx < 0) return -1;
            if (dvm_push(vm, vm->stack[idx])) return -1;
            vm->pc += 2;
            break;
        }

        /* ---- Tier-2 exception-frame fault opcodes (SS3.2) --------------- */
        /* Mirrors lifter/exception_frame.py:fault_raise / fault_raise_record /
         * fault_begin_try / fault_end_try / fault_handler_dispatch /
         * fault_continue / fault_rethrow. Semantics kept narrow: state
         * mutation + observable side-effect counters (fault_raise_count,
         * fault_continue_count). The actual PC transfer on a handler-match
         * happens inside fault_handler_dispatch; on a miss the opcode falls
         * through to allow the lifter's follow-on propagate pattern. */
        case DVM_FAULT_RAISE: {
            uint32_t exception_code;
            if ((uint32_t)vm->pc + 5u > vm->code_size) return -1;
            exception_code = dvm_rd_u32(ip + 1);
            if (exception_code == 0u) return -1;    /* 0 collides with sentinel */
            vm->pending_fault_code = exception_code;
            vm->pending_fault_record_offset = 0u;
            vm->fault_raise_count++;
            vm->pc += 5;
            break;
        }
        case DVM_FAULT_RAISE_RECORD: {
            uint16_t local_off;
            uint32_t code_from_record;
            if ((uint32_t)vm->pc + 3u > vm->code_size) return -1;
            local_off = dvm_rd_u16(ip + 1);
            /* The local slot carries the byte offset into vm->locals where
             * the captured EXCEPTION_RECORD lives. First u32 at that offset
             * is the ExceptionCode field (matches native EXCEPTION_RECORD
             * layout). */
            if ((uint32_t)local_off + 4u > DVM_LOCAL_SIZE) return -1;
            code_from_record = dvm_rd_u32(&vm->locals[local_off]);
            if (code_from_record == 0u) return -1;  /* record must have a code */
            vm->pending_fault_code = code_from_record;
            vm->pending_fault_record_offset = (uint64_t)local_off;
            vm->fault_raise_count++;
            vm->pc += 3;
            break;
        }
        case DVM_FAULT_BEGIN_TRY: {
            uint16_t scope_id;
            if ((uint32_t)vm->pc + 3u > vm->code_size) return -1;
            scope_id = dvm_rd_u16(ip + 1);
            if (vm->scope_stack_depth >= DVM_SCOPE_STACK_MAX)
                return -1;                           /* scope-stack overflow */
            vm->scope_stack[vm->scope_stack_depth++] = vm->active_scope_id;
            vm->active_scope_id = scope_id;
            vm->pc += 3;
            break;
        }
        case DVM_FAULT_END_TRY: {
            uint16_t scope_id;
            if ((uint32_t)vm->pc + 3u > vm->code_size) return -1;
            scope_id = dvm_rd_u16(ip + 1);
            if (vm->scope_stack_depth == 0u)
                return -1;                           /* scope-stack underflow */
            if (vm->active_scope_id != scope_id)
                return -1;                           /* misbalanced begin/end */
            vm->scope_stack_depth--;
            vm->active_scope_id = vm->scope_stack[vm->scope_stack_depth];
            vm->scope_stack[vm->scope_stack_depth] = 0u;
            vm->pc += 3;
            break;
        }
        case DVM_FAULT_HANDLER_DISPATCH: {
            uint16_t local_off;
            uint32_t table_off;
            uint32_t walk;
            uint32_t code;
            uint32_t entry;
            if ((uint32_t)vm->pc + 3u > vm->code_size) return -1;
            local_off = dvm_rd_u16(ip + 1);
            /* The operand is a local offset holding a u32 byte offset into
             * vm->locals where the handler table begins. Each table entry is
             * (u32 code, u32 entry); a (0, 0) pair ends the table. If no
             * fault is pending the opcode is a no-op (safe to emit
             * defensively per SS4.2 fast-path check). */
            if ((uint32_t)local_off + 4u > DVM_LOCAL_SIZE) return -1;
            table_off = dvm_rd_u32(&vm->locals[local_off]);
            vm->handler_table_offset = table_off;
            if (vm->pending_fault_code == 0u &&
                vm->pending_fault_record_offset == 0u) {
                /* No fault pending -> no-op; advance past the opcode. */
                vm->pc += 3;
                break;
            }
            walk = table_off;
            for (;;) {
                if (walk + 8u > DVM_LOCAL_SIZE) return -1;
                code = dvm_rd_u32(&vm->locals[walk]);
                entry = dvm_rd_u32(&vm->locals[walk + 4]);
                if (code == DVM_HANDLER_TABLE_SENTINEL &&
                    entry == DVM_HANDLER_TABLE_SENTINEL) {
                    /* No match: advance PC; lifter emitter follows up with
                     * fault_rethrow or the native-propagate asm shim. */
                    vm->pc += 3;
                    goto fault_dispatch_done;
                }
                if (code == DVM_HANDLER_ANY ||
                    code == vm->pending_fault_code) {
                    /* Match: PC transfers to the handler's VM entry. The
                     * pending fault is preserved so the handler can inspect
                     * pending_fault_code / pending_fault_record_offset. */
                    if (entry >= vm->code_size) return -1;
                    vm->pc = entry;
                    goto fault_dispatch_done;
                }
                walk += 8u;
            }
fault_dispatch_done:
            break;
        }
        case DVM_FAULT_CONTINUE: {
            if (vm->pending_fault_code == 0u &&
                vm->pending_fault_record_offset == 0u)
                return -1;                           /* no fault to continue */
            vm->pending_fault_code = 0u;
            vm->pending_fault_record_offset = 0u;
            vm->fault_continue_count++;
            vm->pc += 1;
            break;
        }
        case DVM_FAULT_RETHROW: {
            if (vm->pending_fault_code == 0u &&
                vm->pending_fault_record_offset == 0u)
                return -1;                           /* no fault to rethrow */
            if (vm->scope_stack_depth == 0u)
                return -1;                           /* nothing outer */
            /* Preserve the pending fault; unwind one scope. The interpreter
             * is expected to re-emit fault_handler_dispatch against the new
             * active_scope_id's table on the next opcode. */
            vm->scope_stack_depth--;
            vm->active_scope_id = vm->scope_stack[vm->scope_stack_depth];
            vm->scope_stack[vm->scope_stack_depth] = 0u;
            vm->fault_raise_count++;  /* rethrow is another raise event */
            vm->pc += 1;
            break;
        }

        /* ---- Tier-1 exception-frame cleanup opcodes (SS3.1) ------------- */
        /* Mirrors lifter/exception_frame.py:cleanup_push / cleanup_pop /
         * cleanup_pop_quiet. Semantics kept narrow: state manipulation +
         * an observable side-effect counter for DVM_CLEANUP_POP. The real
         * destructor invocation lives in the Tier-1 asm shim per SS3.1
         * point 3; this layer tracks what the shim needs to replay. */
        case DVM_CLEANUP_PUSH: {
            uint16_t scope_id;
            if ((uint32_t)vm->pc + 3u > vm->code_size) return -1;
            scope_id = (uint16_t)dvm_rd_u16(ip + 1);
            if (vm->cleanup_stack_depth >= DVM_CLEANUP_MAX)
                return -1;                       /* cleanup-stack overflow */
            vm->cleanup_stack[vm->cleanup_stack_depth++] = scope_id;
            vm->pc += 3;
            break;
        }
        case DVM_CLEANUP_POP: {
            if (vm->cleanup_stack_depth == 0u)
                return -1;                       /* cleanup-stack underflow */
            vm->cleanup_stack_depth--;
            vm->cleanup_stack[vm->cleanup_stack_depth] = 0u;
            /* Observable side effect: cleanup_pop_count is the handle a
             * probe / asm shim consults to know a destructor equivalent
             * fired. cleanup_pop_quiet does NOT touch this counter. */
            vm->cleanup_pop_count++;
            vm->pc += 1;
            break;
        }
        case DVM_CLEANUP_POP_QUIET: {
            if (vm->cleanup_stack_depth == 0u)
                return -1;                       /* cleanup-stack underflow */
            vm->cleanup_stack_depth--;
            vm->cleanup_stack[vm->cleanup_stack_depth] = 0u;
            /* No cleanup_pop_count increment: used during exception
             * propagation, where the asm shim replays destructors itself. */
            vm->pc += 1;
            break;
        }

        /* ---- native x64 call-out (lifter `call_import`) ------------------ */
        /* u16 operand: guest argument window in qwords. Pops the return-site
         * VA (TOS) then the target VA. Only valid under daedalus_vm_exec_x64*. */
        case DVM_CALL_IMPORT: {
            uint64_t target, return_va;
            uint16_t window_qwords;
            if (!dvm_have(vm, 3)) return -1;
            window_qwords = dvm_rd_u16(ip + 1);
            if (dvm_pop(vm, &return_va) || dvm_pop(vm, &target)) return -1;
            if (dvm_x64_callout_service(vm, target, return_va, window_qwords) != 0)
                return -1;
            vm->pc += 3;
            break;
        }

#ifdef DVM_SHUFFLED
        DVM_DECOY_CASES
#endif

        default:
            return -1;                       /* unknown / trap opcode */
        }
#ifdef DVM_PAGED_RUNTIME
        /* Only a cross-page instruction is copied out of the cache page. */
        if (vm->paged && ip == vm->fetch_window)
            orion_secure_wipe(vm->fetch_window, sizeof(vm->fetch_window));
#endif
    }
}

/* ---- shared execution setup -------------------------------------------- */

static void dvm_state_wipe(DaedalusVM *vm)
{
    /* SecureZeroMemory (inline rep stosb on x64, the same primitive as
     * orion_secure_wipe, but with no link dependency on crypto.c): the same
     * non-elidable wipe of the whole VM state, including the cached plaintext
     * page, as the former volatile byte loop, at a fraction of its cost. */
    SecureZeroMemory(vm, sizeof(*vm));
}

static int dvm_prepare(DaedalusVM *vm,
                       const uint8_t *program, uint32_t program_size,
                       const uint64_t *args, int arg_count)
{
    int i;

    dvm_state_wipe(vm);
    if (!program || program_size < 2u)
        return -1;

#ifdef DVM_ROLLING
    if (program_size >= (uint32_t)(2 + DVM_ROLL_SEED_LEN + 2)
        && program[0] == (uint8_t)DVM_ROLL_MAGIC0
        && (program[1] == (uint8_t)DVM_ROLL_MAGIC1
#ifdef DVM_ROLLING_V2
            || program[1] == (uint8_t)DVM_ROLL_MAGIC1_V2   /* 'VS' */
#endif
           )) {
        uint32_t off = 2;
        const uint8_t *seed = program + off;
        uint16_t data_size;
        uint16_t leader_count;
        const uint8_t *leaders;

        off += DVM_ROLL_SEED_LEN;
        data_size = dvm_rd_u16(program + off);
        off += 2;
        if ((uint64_t)off + data_size + 2u > (uint64_t)program_size)
            return -1;
        vm->data = program + off;
        vm->data_size = data_size;
        off += data_size;
        leader_count = dvm_rd_u16(program + off);
        off += 2;
        if ((uint64_t)off + (uint64_t)leader_count * 4u
                > (uint64_t)program_size)
            return -1;
        leaders = program + off;
        off += (uint32_t)leader_count * 4u;
        vm->code = program + off;
        vm->code_size = program_size - off;
        vm->rolling = 1;
#ifdef DVM_ROLLING_V2
        if (program[1] == (uint8_t)DVM_ROLL_MAGIC1_V2) {
            /* v2 'VS' container: embedded programs decode with a zero whiten
             * (this container is internal to the stub build, not an ABI). */
            uint8_t zero_whiten[DVM_ROLL_SEED_LEN];
            int wi;
            for (wi = 0; wi < DVM_ROLL_SEED_LEN; wi++) zero_whiten[wi] = 0;
            if (dvm_rolling_init_v2(&vm->roll, vm->code, vm->code_size,
                                    seed, zero_whiten,
                                    leaders, leader_count) != 0)
                return -1;                    /* over cap / malformed -> fail */
        } else
#endif
        dvm_rolling_init(&vm->roll, vm->code, vm->code_size,
                         seed, leaders, leader_count);
    } else
#endif
    {
        vm->data_size = dvm_rd_u16(program);
        if ((uint64_t)2u + vm->data_size > (uint64_t)program_size)
            return -1;
        vm->data = program + 2;
        vm->code = program + 2 + vm->data_size;
        vm->code_size = program_size - 2u - vm->data_size;
#ifdef DVM_ROLLING
        vm->rolling = 0;
#endif
    }

    if (args && arg_count > 0) {
        int count = (arg_count > 8) ? 8 : arg_count;
        for (i = 0; i < count; i++)
            vm->args[i] = args[i];
        vm->arg_count = count;
    }
    return 0;
}

#ifdef DVM_PAGED_RUNTIME
static int dvm_prepare_paged(DaedalusVM *vm,
                             const uint8_t *envelope,
                             uint32_t envelope_size,
                             const uint8_t expected_program_id[16])
{
    uint8_t master_key[DVM_PAGE_MASTER_KEY_SIZE];
    uint8_t program_header[2];
    DvmPageStatus status;

    dvm_state_wipe(vm);
    if (!envelope || !expected_program_id || envelope_size < DVM_PAGE_HEADER_SIZE)
        return -1;
    if (key_scatter_get(master_key) != 0) {
        orion_secure_wipe(master_key, sizeof(master_key));
        return -1;
    }
    status = dvm_page_cache_init(
        &vm->page_cache, envelope, envelope_size, master_key);
    orion_secure_wipe(master_key, sizeof(master_key));
    if (status != DVM_PAGE_OK)
        return -1;
    if (!dvm_identity_equal(
            vm->page_cache.view.program_id, expected_program_id)) {
        dvm_page_cache_wipe(&vm->page_cache);
        return -1;
    }
    if (vm->page_cache.view.plaintext_size <= sizeof(program_header) ||
        dvm_paged_read(vm, 0, program_header, sizeof(program_header)) != 0 ||
        dvm_rd_u16(program_header) != 0) {
        orion_secure_wipe(program_header, sizeof(program_header));
        dvm_page_cache_wipe(&vm->page_cache);
        return -1;
    }
    orion_secure_wipe(program_header, sizeof(program_header));
    vm->code = NULL;
    vm->code_size = vm->page_cache.view.plaintext_size - 2u;
    vm->data = NULL;
    vm->data_size = 0;
    vm->paged = 1;
#ifdef DVM_ROLLING
    vm->rolling = 0;
#endif
    return 0;
}
#endif

/* ---- public API --------------------------------------------------------- */

int daedalus_vm_exec(const uint8_t *program, uint32_t program_size,
                     const uint64_t *args, int arg_count)
{
    DaedalusVM vm;
    int rc;

    if (dvm_prepare(&vm, program, program_size, args, arg_count) != 0) {
        dvm_state_wipe(&vm);
        return -1;
    }
    rc = dvm_run(&vm);
    dvm_state_wipe(&vm);
    return rc;
}

/* ---- x64 lifter execution boundary ------------------------------------- */

static void dvm_x64_local_write(DaedalusVM *vm, uint32_t off, uint64_t value)
{
    uint32_t i;
    for (i = 0; i < 8; i++)
        vm->locals[off + i] = (uint8_t)(value >> (i * 8));
}

static uint64_t dvm_x64_local_read(const DaedalusVM *vm, uint32_t off)
{
    uint64_t value = 0;
    uint32_t i;
    for (i = 0; i < 8; i++)
        value |= (uint64_t)vm->locals[off + i] << (i * 8);
    return value;
}

static void dvm_x64_import(DaedalusVM *vm,
                           const DaedalusX64Context *context,
                           const uint8_t *image_base)
{
    uint32_t i;
    const uint64_t flags = context->rflags;

    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        dvm_x64_local_write(vm, i * 8u, context->gpr[i]);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_CF,
                        (flags & DVM_X64_RFLAGS_CF) ? 1u : 0u);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_PF,
                        (flags & DVM_X64_RFLAGS_PF) ? 1u : 0u);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_ZF,
                        (flags & DVM_X64_RFLAGS_ZF) ? 1u : 0u);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_SF,
                        (flags & DVM_X64_RFLAGS_SF) ? 1u : 0u);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_OF,
                        (flags & DVM_X64_RFLAGS_OF) ? 1u : 0u);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_IMAGE_BASE,
                        (uint64_t)(uintptr_t)image_base);
    dvm_x64_local_write(vm, DVM_X64_LOCAL_GUEST_RIP, 0);
    /* Windows x64 user mode: the GS segment base is the thread's TEB. */
    dvm_x64_local_write(vm, DVM_X64_LOCAL_GS_BASE,
                        (uint64_t)(uintptr_t)NtCurrentTeb());
    dvm_x64_local_write(vm, DVM_X64_LOCAL_TAIL_TARGET, 0);
    for (i = 0; i < DVM_X64_XMM_QWORDS; i++) {
        uint32_t off = DVM_X64_LOCAL_XMM_BASE +
            (i / 2u) * DVM_X64_XMM_STRIDE + (i & 1u) * 8u;
        dvm_x64_local_write(vm, off, context->xmm[i]);
    }
    vm->x64_callouts = 1;
    vm->x64_context = (uint64_t)(uintptr_t)context;
}

/* ---- exception plumbing -------------------------------------------------- */

static void dvm_x64_wipe_bytes(void *base, uint64_t size)
{
    volatile uint8_t *z = (volatile uint8_t *)base;
    uint64_t n;
    for (n = 0; n < size; n++)
        z[n] = 0;
}

/* Abandon a VM whose frames are being unwound past (an exception or longjmp
 * leaves the virtualized function): nothing can resume it, so its decrypted
 * bytecode page, operand stack, guest register locals and the guest copy in
 * the bridge context must not stay behind in dead stack memory. */
static void dvm_x64_abandon(DaedalusVM *vm)
{
    DaedalusX64Context *context;
    if (!vm)
        return;
    context = (DaedalusX64Context *)(uintptr_t)vm->x64_context;
    if (context) {
        dvm_x64_wipe_bytes(context->gpr, sizeof(context->gpr));
        dvm_x64_wipe_bytes(context->xmm, sizeof(context->xmm));
        context->rflags = 0;
        context->vm_state = 0;
    }
    dvm_state_wipe(vm);
}

/* Language handler of daedalus_x64_run_guarded (the frame directly below the
 * common bridge). Every exception that reaches it was raised inside the
 * interpreter -- in practice a guest memory access -- because exceptions from
 * native callees unwind through the call-out's machine frame instead.
 *
 * First pass: if guest code has run, publish the guest state into the
 * bridge's unwind-visible block (nonvolatile slots + machine frame). The
 * dispatcher unwinds the bridge frame right after this handler returns, so the
 * next frame it sees is the original function at the faulting IP with the
 * guest's RSP and nonvolatiles: its own unwind data and language handler
 * (C++ destructors, GS check) apply exactly as for the native function. Before
 * any guest instruction ran the block keeps its entry state (the caller).
 * Unwind pass: wipe the abandoned VM. A first-pass filter that continues
 * execution resumes the interpreter at the faulting access, i.e. retries the
 * guest instruction, as the CPU would. */
int dvm_x64_bridge_handler_impl(struct _EXCEPTION_RECORD *record,
                                void *establisher_frame,
                                struct _CONTEXT *context, void *dispatcher)
{
    static const uint32_t nonvolatile[8] = {
        DVM_X64_RBX, DVM_X64_RBP, DVM_X64_RSI, DVM_X64_RDI,
        DVM_X64_R12, DVM_X64_R13, DVM_X64_R14, DVM_X64_R15,
    };
    DaedalusX64Context *x64;
    DaedalusVM *vm;
    uint64_t *slots;
    uint64_t rip_rva;
    uint32_t i;

    (void)context;
    (void)dispatcher;
    if (!record || !establisher_frame)
        return ExceptionContinueSearch;
    x64 = *(DaedalusX64Context **)((uint8_t *)establisher_frame +
                                   DVM_X64_GUARD_CONTEXT_OFFSET);
    if (!x64)
        return ExceptionContinueSearch;
    vm = (DaedalusVM *)(uintptr_t)x64->vm_state;
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        dvm_x64_abandon(vm);
        return ExceptionContinueSearch;
    }
    slots = (uint64_t *)(uintptr_t)x64->unwind_slots;
    if (!vm || !slots)
        return ExceptionContinueSearch;
    rip_rva = dvm_x64_local_read(vm, DVM_X64_LOCAL_GUEST_RIP);
    if (rip_rva == 0)
        return ExceptionContinueSearch;
    for (i = 0; i < 8u; i++)
        slots[i] = dvm_x64_local_read(vm, nonvolatile[i] * 8u);
    slots[8] = dvm_x64_local_read(vm, DVM_X64_LOCAL_IMAGE_BASE) + rip_rva;
    slots[11] = dvm_x64_local_read(vm, DVM_X64_RSP * 8u);
    return ExceptionContinueSearch;
}

/* Language handler of daedalus_x64_callout. Its machine frame sends the
 * unwinder from a native callee straight to the original function frame, so
 * the interpreter and bridge frames are never visited: on the unwind pass this
 * handler wipes the copied argument area, the call-out request and the whole
 * abandoned VM. */
int dvm_x64_callout_handler_impl(struct _EXCEPTION_RECORD *record,
                                 void *establisher_frame,
                                 struct _CONTEXT *context, void *dispatcher)
{
    DaedalusX64Callout *frame;

    (void)context;
    (void)dispatcher;
    if (!record || !establisher_frame ||
            !(record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)))
        return ExceptionContinueSearch;
    dvm_x64_wipe_bytes(establisher_frame, DVM_X64_CALLOUT_COPY_BYTES);
    frame = *(DaedalusX64Callout **)((uint8_t *)establisher_frame +
                                     DVM_X64_CALLOUT_FRAME_PTR_OFFSET);
    if (frame) {
        DaedalusVM *vm = (DaedalusVM *)(uintptr_t)frame->vm_state;
        dvm_x64_wipe_bytes(frame, sizeof(*frame));
        dvm_x64_abandon(vm);
    }
    return ExceptionContinueSearch;
}

static void dvm_x64_export(const DaedalusVM *vm,
                           DaedalusX64Context *context)
{
    uint32_t i;
    uint64_t flags = context->rflags & ~DVM_X64_RFLAGS_MASK;

    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        context->gpr[i] = dvm_x64_local_read(vm, i * 8u);
    if (dvm_x64_local_read(vm, DVM_X64_LOCAL_CF) & 1u)
        flags |= DVM_X64_RFLAGS_CF;
    if (dvm_x64_local_read(vm, DVM_X64_LOCAL_PF) & 1u)
        flags |= DVM_X64_RFLAGS_PF;
    if (dvm_x64_local_read(vm, DVM_X64_LOCAL_ZF) & 1u)
        flags |= DVM_X64_RFLAGS_ZF;
    if (dvm_x64_local_read(vm, DVM_X64_LOCAL_SF) & 1u)
        flags |= DVM_X64_RFLAGS_SF;
    if (dvm_x64_local_read(vm, DVM_X64_LOCAL_OF) & 1u)
        flags |= DVM_X64_RFLAGS_OF;
    context->rflags = flags;
    for (i = 0; i < DVM_X64_XMM_QWORDS; i++) {
        uint32_t off = DVM_X64_LOCAL_XMM_BASE +
            (i / 2u) * DVM_X64_XMM_STRIDE + (i & 1u) * 8u;
        context->xmm[i] = dvm_x64_local_read(vm, off);
    }
    context->tail_target = dvm_x64_local_read(vm, DVM_X64_LOCAL_TAIL_TARGET);
}

int daedalus_vm_exec_x64(const uint8_t *program, uint32_t program_size,
                         DaedalusX64Context *context,
                         const uint8_t *image_base)
{
    DaedalusVM vm;
    uint64_t saved_vm_state;
    int rc;

    if (!context || !image_base)
        return -1;
    if (dvm_prepare(&vm, program, program_size, NULL, 0) != 0) {
        dvm_state_wipe(&vm);
        return -1;
    }

    dvm_x64_import(&vm, context, image_base);
    /* Published only while the VM runs (the bridge's exception handler reads
       it); restored afterwards so a failed run leaves the context untouched. */
    saved_vm_state = context->vm_state;
    context->vm_state = (uint64_t)(uintptr_t)&vm;
    rc = dvm_run(&vm);
    context->vm_state = saved_vm_state;
    if (rc == 0)
        dvm_x64_export(&vm, context);
    dvm_state_wipe(&vm);
    return rc;
}

#ifdef DVM_PAGED_RUNTIME
int daedalus_vm_exec_x64_paged(const uint8_t *envelope,
                               uint32_t envelope_size,
                               const uint8_t expected_program_id[16],
                               DaedalusX64Context *context,
                               const uint8_t *image_base)
{
    DaedalusVM vm;
    uint64_t saved_vm_state;
    int rc;

    if (!context || !image_base)
        return -1;
    if (dvm_prepare_paged(
            &vm, envelope, envelope_size, expected_program_id) != 0) {
        dvm_state_wipe(&vm);
        return -1;
    }
    dvm_x64_import(&vm, context, image_base);
    /* Published only while the VM runs (the bridge's exception handler reads
       it); restored afterwards so a failed run leaves the context untouched. */
    saved_vm_state = context->vm_state;
    context->vm_state = (uint64_t)(uintptr_t)&vm;
    rc = dvm_run(&vm);
    context->vm_state = saved_vm_state;
    if (rc == 0)
        dvm_x64_export(&vm, context);
    dvm_state_wipe(&vm);
    return rc;
}
#endif
