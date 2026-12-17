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
 *   - All VM state is stack-allocated (about 5 KiB with authenticated paging;
 *     ~104 KiB when the block-window runtime, DVM_BLOCK_RUNTIME, carries one
 *     resident basic block inline).
 *   - The VM trusts its own bytecode for pointer/length values: memory ops
 *     just cast and dereference. Only structural invariants (stack depth, code
 *     bounds, jump targets, div-by-zero, the HALT status range) are checked;
 *     on violation exec fails. On top of that each entry point has its own
 *     opcode allowlist (lifted code never reaches the raw-memory natives or
 *     n_call_ptr) and the stub's own programs a dispatch step budget; see
 *     DVM_CONTEXT_* and DVM_MAX_STEPS in daedalus_vm.h. Every bound that adds
 *     to an offset is computed in 64 bits so no u32 sum can wrap past it.
 */

#include "daedalus_vm.h"
#include "daedalus_vm_ops.h" /* the extracted dvm_op_* handlers (non-static)   */
#include "crypto.h"       /* crypto_sha256, crypto_hkdf_sha256 (pulls pack_info.h) */
#include "key_scatter.h"  /* key_scatter_init                                      */
#include "antidebug.h"    /* antidbg_env_word (VM-entry environment measurement) */
#include "tamperguard.h"  /* tamperguard_suspicion_add (low-signal scoring)      */

#ifdef DVM_SHUFFLED
#include "daedalus_opcodes_shuffled.h"
#else
/* Identity (unshuffled) opcode mapping hash: shuffle_opcodes.opcode_mapping_sha256
 * over the canonical table with wire == canonical for every entry. Matches
 * lifter/virtualization_plan.py OpcodeTable.canonical().sha256. */
#define DVM_OPCODE_MAPPING_SHA256 \
    "e70934b079bf14397370a0adf591bf1a2d3e7f77d33c8a64c0f35b4d4ef9145b"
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

/* Canonical-map harnesses still execute a generated spine: the operand wire
 * masks they decode derive deterministically from the same master seed the
 * fragment layout used (generate_fragments.py --opmasks-header). Shuffled
 * builds already carry DVM_OPMASK_* inside daedalus_opcodes_shuffled.h. */
#if defined(DVM_SPINE) && !defined(DVM_SHUFFLED)
#include "daedalus_opmasks.h"
#endif

/* Per-build operand wire masks (docs/VM_REDESIGN.md, Decision 4 -- operand
 * encoding). Shuffled builds inherit nonzero masks from
 * daedalus_opcodes_shuffled.h; canonical-map spine harnesses inherit
 * deterministic nonzero masks from the generated daedalus_opmasks.h.
 * Anything else (the assorted single-file test harnesses with no generated
 * header) compiles the shuffle genuinely off: all-zero identity masks. */
#ifndef DVM_OPMASK_LABEL32
#define DVM_OPMASK_LABEL32 0u
#endif
#ifndef DVM_OPMASK_IMM8
#define DVM_OPMASK_IMM8 0u
#endif
#ifndef DVM_OPMASK_IMM16
#define DVM_OPMASK_IMM16 0u
#endif
#ifndef DVM_OPMASK_IMM32
#define DVM_OPMASK_IMM32 0u
#endif
#ifndef DVM_OPMASK_IMM64
#define DVM_OPMASK_IMM64 0ull
#endif

/* Per-build operand-stack value encoding (docs/VM_REDESIGN.md, Decision 4 --
 * encoded guest values). Same generation story as the operand masks:
 * shuffled builds carry DVM_VMASK64/DVM_VROT inside
 * daedalus_opcodes_shuffled.h, canonical-map spine harnesses inside
 * daedalus_opmasks.h, and anything else (the assorted single-file harnesses
 * with no generated header) compiles the identity encoding. */
#ifndef DVM_VMASK64
#define DVM_VMASK64 0ull
#endif
#ifndef DVM_VROT
#define DVM_VROT 0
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
#include <intrin.h>       /* _InterlockedExchangeAdd{,8,16,64}, _InterlockedExchange{,8,16,64},
                             _InterlockedCompareExchange{,8,16,64}, __cpuidex,
                             _BitScanReverse64                                  */
#include <immintrin.h>    /* _udiv128, _xgetbv                                   */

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

/* One-instruction MASM boundaries for the SSE2 scalar-double opcodes
 * (daedalus_fp64.asm): a = x86 destination operand, b = source, both 64-bit
 * patterns; unary routines read only their first argument. Each executes the
 * host instruction under the thread's live MXCSR.
 *
 * There is deliberately no C implementation. A `double` expression would let
 * the compiler commute or fold the operation (operand order decides which NaN
 * comes back) and would put floating-point code in the interpreter. Harnesses
 * that link this file without the MASM helpers resolve every name to one
 * fail-fast routine instead, so an f64 opcode there terminates the process
 * rather than computing something approximate. */
extern uint64_t dvm_fp64_addsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_subsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_mulsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_divsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_maxsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_minsd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_comisd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_ucomisd(uint64_t a, uint64_t b);
extern uint64_t dvm_fp64_sqrtsd(uint64_t b);
extern uint64_t dvm_fp64_cvtsi2sd(uint64_t b);
extern uint64_t dvm_fp64_cvttsd2si32(uint64_t b);
extern uint64_t dvm_fp64_cvttsd2si64(uint64_t b);
extern uint64_t dvm_fp64_cvtss2sd(uint64_t b);
extern uint64_t dvm_fp64_cvtsd2ss(uint64_t b);
__declspec(noreturn) void dvm_fp64_unavailable(void)
{
    /* Never returns, so standing in for the uint64_t routines is sound. */
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}
#pragma comment(linker, "/alternatename:dvm_fp64_addsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_subsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_mulsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_divsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_maxsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_minsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_comisd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_ucomisd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_sqrtsd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_cvtsi2sd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_cvttsd2si32=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_cvttsd2si64=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_cvtss2sd=dvm_fp64_unavailable")
#pragma comment(linker, "/alternatename:dvm_fp64_cvtsd2ss=dvm_fp64_unavailable")
/* BSR r32 with a caller-chosen prior destination (daedalus_x64_callout.asm):
 * a zero source leaves what the host CPU leaves, which C cannot express.
 * Harnesses that link this file without the MASM routine resolve it to the
 * same never-returning fallback as the scalar-double leaves. */
extern uint64_t dvm_x64_bsr32(uint64_t destination, uint64_t source);
#pragma comment(linker, "/alternatename:dvm_x64_bsr32=dvm_fp64_unavailable")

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

/* endbr64 landing pad of the vectored continue handler (daedalus_x64_thunk.asm).
 * Harnesses linking this file without the MASM routine register the C body. */
extern LONG NTAPI daedalus_x64_continue_handler(PEXCEPTION_POINTERS pointers);
#pragma comment(linker, "/alternatename:daedalus_x64_continue_handler=dvm_x64_continue_handler_impl")

/* Environment measurement and suspicion scoring (docs/VM_REDESIGN.md,
 * Decision 5). The production stub links the real modules; unit harnesses
 * that link this file without antidebug.c/tamperguard.c resolve the
 * fallbacks, so their measurement is the constant clean-environment zero --
 * exactly what their sealed test vectors are keyed for. A harness that links
 * the real antidebug.c (the environment key-folding proof) overrides the
 * fallback with the genuine measurement. */
uint64_t dvm_env_word_unavailable(void)
{
    return 0;
}
#pragma comment(linker, "/alternatename:antidbg_env_word=dvm_env_word_unavailable")

uint32_t dvm_suspicion_add_unavailable(uint32_t weight)
{
    (void)weight;
    return 0;
}
#pragma comment(linker, "/alternatename:tamperguard_suspicion_add=dvm_suspicion_add_unavailable")

/* A nonzero environment measurement is low-confidence evidence in the
 * worker's ordinary scoring domain: weight one per VM entry, the same weight
 * the syscall-shape and lateness channels use -- one event can be noise,
 * repeated accumulation is instrumentation. The keys are the enforcement;
 * this feed exists so the monitor's escalation also sees it. */
#define DVM_ENV_SUSPICION_WEIGHT 1u

/* ---- tiny local helpers (no CRT) ---------------------------------------- */

/* Operand-stack value encoding (Decision 4 -- encoded guest values):
 * encode(v) = rotl64(v, DVM_VROT) ^ DVM_VMASK64 and the inverse. Every slot
 * resident in vm->stack[] is stored encoded, so a memory scan of the VM sees
 * no plaintext operand -- during the stub's own derive_key program the key
 * intermediates included. The rotation exists so a plaintext bit never stays
 * at its own position (a pure XOR leaves byte-aligned structure visible).
 * dvm_push applies the encode and dvm_pop removes it -- the only two funnel
 * points. Handlers that read or rewrite a slot in place (the f64 ops,
 * udiv128/sdiv128, lzcnt64, cmpxchg, cpuid, xgetbv, rep_stos,
 * load128a/store128a and pick) decode on read and re-encode on write through
 * the same pair, so the fault-commit semantics of every opcode are
 * unchanged. With DVM_VMASK64 == 0 and DVM_VROT == 0 both fold to the
 * identity (a genuinely shuffle-off build). */
static __forceinline uint64_t dvm_venc(uint64_t v)
{
    return _rotl64(v, DVM_VROT) ^ DVM_VMASK64;
}

static __forceinline uint64_t dvm_vdec(uint64_t slot)
{
    return _rotr64(slot ^ DVM_VMASK64, DVM_VROT);
}

/* Push v onto the operand stack. Returns 0 on success, 1 on overflow. */
static __forceinline int dvm_push(DaedalusVM *vm, uint64_t v)
{
    if (vm->sp >= DVM_STACK_SIZE)
        return 1;
    vm->stack[vm->sp++] = dvm_venc(v);
    return 0;
}

/* Pop TOS into *out. Returns 0 on success, 1 on underflow. */
static __forceinline int dvm_pop(DaedalusVM *vm, uint64_t *out)
{
    if (vm->sp <= 0)
        return 1;
    *out = dvm_vdec(vm->stack[--vm->sp]);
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

/* Operand wire decode (Decision 4 operand encoding): XOR is self-inverse,
 * bijective per width, so these helpers undo the assembler-side encode.
 * Each inline operand is decoded exactly once at its single consumption
 * point -- before any range check, push, or arithmetic use. When the build
 * carries no masks they fold to identity copies of the reads above. */
static __forceinline uint8_t dvm_dec_u8(uint8_t raw)
{
    return (uint8_t)(raw ^ (uint8_t)DVM_OPMASK_IMM8);
}

static __forceinline uint16_t dvm_dec_u16(uint16_t raw)
{
    return (uint16_t)(raw ^ (uint16_t)DVM_OPMASK_IMM16);
}

static __forceinline uint32_t dvm_dec_u32(uint32_t raw)
{
    return raw ^ DVM_OPMASK_IMM32;
}

static __forceinline uint64_t dvm_dec_u64(uint64_t raw)
{
    return raw ^ DVM_OPMASK_IMM64;
}

static __forceinline uint32_t dvm_dec_label32(uint32_t raw)
{
    return raw ^ DVM_OPMASK_LABEL32;
}

static __forceinline void dvm_wr_u64(uint8_t *p, uint64_t v)
{
    uint32_t i;
    for (i = 0; i < 8u; i++)
        p[i] = (uint8_t)(v >> (i * 8u));
}

#if defined(DVM_PAGED_RUNTIME) || defined(DVM_BLOCK_RUNTIME)
static int dvm_identity_equal(const uint8_t left[16], const uint8_t right[16])
{
    uint8_t difference = 0;
    uint32_t i;
    for (i = 0; i < 16; ++i)
        difference |= (uint8_t)(left[i] ^ right[i]);
    return difference == 0;
}
#endif

#ifdef DVM_PAGED_RUNTIME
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

#endif /* DVM_PAGED_RUNTIME */

#if defined(DVM_PAGED_RUNTIME) || defined(DVM_BLOCK_RUNTIME)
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
#endif

#ifdef DVM_PAGED_RUNTIME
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
    if ((uint64_t)within + size > page_size) {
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
#endif /* DVM_PAGED_RUNTIME */

#ifdef DVM_BLOCK_RUNTIME
/* Plaintext of the instruction at code offset `pc` (`size` = fetch window,
 * clipped at the program end).  The whole resident block is already
 * authenticated plaintext, so the instruction is read in place from the
 * block window -- no copy and no per-instruction wipe.  Unlike the paged
 * runtime there is no span assembly: a block boundary is a hard structural
 * edge, so an instruction whose bytes would cross into the next block is a
 * VM fault rather than a slow-path read.
 *
 * On a miss the enclosing block is faulted in (one AES-GCM open), the master
 * key lives only for that miss, and two stage-1 attestations fire exactly
 * once per newly resident block:
 *
 *   - the tape register folds (rotl64(tape ^ index, 7) + GOLDEN).  Nothing
 *     consumes it yet; it is the stage-4 key plumbing, accumulated per-run.
 *   - the precomputed chain table entry for the opened index is rechecked.
 *     chain[i] is derived from the ciphertexts at prepare time, so the check
 *     is path-independent: entering block i by jump, fall-through, call, or
 *     forced pc all expect the same chain[i].  A mismatched or tampered
 *     table fails closed.
 *
 * Returns NULL on any range, authentication, or chain failure. */
static const uint8_t *dvm_block_fetch(DaedalusVM *vm, uint32_t pc,
                                      uint32_t size)
{
    DvmBlockCache *cache = &vm->block_cache;
    uint32_t index;
    uint32_t within;
    uint32_t block_size;
    uint32_t span;
    uint32_t need;
    uint8_t op;
    uint8_t master_key[DVM_BLOCK_MASTER_KEY_SIZE];

    if (size == 0 || (uint64_t)pc + size > cache->view.plaintext_size)
        return NULL;
    if (cache->current_index == DVM_BLOCK_NO_BLOCK ||
        pc < cache->current_code_offset ||
        pc - cache->current_code_offset >= cache->current_size) {
        /* Miss: fault in the block that covers pc. */
        if (key_scatter_get(master_key) != 0) {
            orion_secure_wipe(master_key, sizeof(master_key));
            return NULL;
        }
        if (dvm_block_cache_open(cache, master_key, pc, &block_size) ==
                NULL) {
            orion_secure_wipe(master_key, sizeof(master_key));
            return NULL;
        }
        orion_secure_wipe(master_key, sizeof(master_key));
        index = cache->current_index;
        /* One chain-link attestation per newly resident block: the fold of
         * the precomputed chain input plus THIS block's current ciphertext
         * bytes must reproduce the next precomputed link.  Path-independent
         * (entering block i by jump, fall-through, call, or forced pc all
         * verify the same link i); a ciphertext or chain-table byte patched
         * after prepare faults the first entry of the corrupted link. */
        if (dvm_block_chain_verify(cache, index) != 0)
            return NULL;
        vm->tape = dvm_block_tape_fold(vm->tape, index);
    }
    within = pc - cache->current_code_offset;
    span = cache->current_size - within;    /* nonzero: pc is covered above */
    op = cache->window[within];
#ifdef DVM_SHUFFLED
    op = DVM_OPCODE_UNMAP[op];
#endif
    /* Opcodes outside the contiguous 0x00..0x3A base ISA are all zero-operand
     * except DVM_CALL_IMPORT (opcode + u16 window). Anything else in that
     * range either faults at the allowlist before its operands are read or
     * never dispatches, so one byte is a sufficient and conservative length
     * for the span check. */
    need = op <= DVM_STORE128A ? dvm_fetch_length(op)
         : op == DVM_CALL_IMPORT ? 3u : 1u;
    if (need > span)
        return NULL;
    return cache->window + within;
}
#endif /* DVM_BLOCK_RUNTIME */

/* ---- threaded-dispatch spine (generated daedalus_fragments.asm) --------- */

/* The generated MASM fragments dereference vm fields through EQU constants
 * emitted by the same vm_layout calculation that emitted this DaedalusVM
 * body. Every such field lives in the generated unconditional core, ahead of
 * the configuration-gated cache sections, so the same offsets hold whether
 * paging, block envelopes or rolling are compiled in. These asserts pin the
 * generated header's C contract (DVM_VM_*_OFFSET) to offsetof reality; the
 * generated .asm uses the same values. */
#include <stddef.h>
typedef char DvmSpineOffsetGuard_Pc[
    offsetof(DaedalusVM, pc) == DVM_VM_PC_OFFSET ? 1 : -1];
typedef char DvmSpineOffsetGuard_Window[
    offsetof(DaedalusVM, spine_window) == DVM_VM_SPINE_WINDOW_OFFSET ? 1 : -1];
typedef char DvmSpineOffsetGuard_Table[
    offsetof(DaedalusVM, spine_table) == DVM_VM_SPINE_TABLE_OFFSET ? 1 : -1];
typedef char DvmSpineOffsetGuard_Base[
    offsetof(DaedalusVM, spine_base) == DVM_VM_SPINE_BASE_OFFSET ? 1 : -1];
typedef char DvmSpineOffsetGuard_End[
    offsetof(DaedalusVM, spine_end) == DVM_VM_SPINE_END_OFFSET ? 1 : -1];

#ifdef DVM_SPINE
/* Exports of the generated spine. DVM_SPINE is defined only in builds that
 * also assemble daedalus_fragments.asm (the stub when DVM_SHUFFLE_OPCODES is
 * on, and the native test harnesses against their canonical-map variant). */
extern const uint64_t DVM_SPINE_TABLE_STUB[256];
extern const uint64_t DVM_SPINE_TABLE_X64[256];
extern int dvm_spine_enter(DaedalusVM *vm);

/* Slow path the MASM tails call when vm->pc leaves the resident window.
 *
 * Block mode faults the covering block in through the same path the legacy
 * loop's fetch used -- one AES-GCM open on a cache miss, the per-entry
 * chain-link verify, the per-run tape fold -- and republishes the three
 * window fields from the freshly resident block. Flat mode's window is the
 * whole code region, initialized once at spine entry, so a flat miss means
 * pc ran outside the program: a fault. Returns 0 with residency guaranteed
 * (the tail restarts against the refreshed window) or nonzero to fault. */
int dvm_spine_step_in(DaedalusVM *vm)
{
#ifdef DVM_BLOCK_RUNTIME
    if (vm->blocks) {
        DvmBlockCache *cache = &vm->block_cache;
        const uint8_t *ip;
        uint32_t remaining;
        uint32_t fetch_size;

        if (vm->pc >= cache->view.plaintext_size)
            return -1;                      /* outside the program          */
        remaining = cache->view.plaintext_size - vm->pc;
        fetch_size = remaining < DVM_FETCH_WINDOW ? remaining
                                                  : DVM_FETCH_WINDOW;
        /* dvm_block_fetch owns the miss path: cache hit is a no-op window
         * stay, cache miss opens the covering block, verifies its chain
         * link and folds the tape -- exactly once per newly resident block,
         * as the stage-1 loop did. */
        ip = dvm_block_fetch(vm, vm->pc, fetch_size);
        if (ip == NULL)
            return -1;
        vm->spine_window = cache->window;
        vm->spine_base = cache->current_code_offset;
        vm->spine_end = cache->current_code_offset + cache->current_size;
        return 0;
    }
#endif
    (void)vm;
    return -1;
}

/* Flat stub-context dispatch via the spine: the whole code region is the
 * resident window, so the tail's bounds check only ever misses when pc runs
 * outside the program (dvm_spine_step_in faults it). Rolling containers keep
 * the legacy loop -- their per-instruction history-keyed decode does not fit
 * the resident-window model. */
static int dvm_spine_flat_stub(DaedalusVM *vm)
{
    if (vm->code == NULL)
        return -1;
    vm->spine_window = vm->code;
    vm->spine_table = DVM_SPINE_TABLE_STUB;
    vm->spine_base = 0;
    vm->spine_end = vm->code_size;
    return dvm_spine_enter(vm);
}

#ifdef DVM_BLOCK_RUNTIME
/* 'DVSB' block-envelope dispatch via the spine: nothing is resident yet, so
 * an empty window sends the first dispatch through the STEP_IN slow path,
 * which faults the covering block in. */
static int dvm_spine_blocks(DaedalusVM *vm)
{
    vm->spine_window = vm->block_cache.window;
    vm->spine_table = DVM_SPINE_TABLE_X64;
    vm->spine_base = 0;
    vm->spine_end = 0;
    return dvm_spine_enter(vm);
}
#endif
#endif /* DVM_SPINE */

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

/* ---- 128/64-bit division (DVM_UDIV128 / DVM_SDIV128) -------------------- */

/* Returns 1 with the quotient and remainder, or 0 (both zero) when the
 * quotient does not fit in 64 bits. The host DIV runs only once its quotient
 * is known to fit (high < divisor), so it can never raise #DE inside the
 * interpreter. The caller has rejected a zero divisor. */
static uint64_t dvm_udiv128(uint64_t hi, uint64_t lo, uint64_t divisor,
                            uint64_t *quotient, uint64_t *remainder)
{
    if (hi >= divisor) {
        *quotient = 0;
        *remainder = 0;
        return 0;
    }
    *quotient = _udiv128(hi, lo, divisor, remainder);
    return 1;
}

/* Signed: truncation toward zero, remainder with the dividend's sign, as
 * IDIV. Works on magnitudes; |dividend| is the 128-bit two's-complement
 * negation, so -2^127 has magnitude 2^127 and always overflows. */
static uint64_t dvm_sdiv128(uint64_t hi, uint64_t lo, uint64_t divisor,
                            uint64_t *quotient, uint64_t *remainder)
{
    const uint64_t dividend_negative = hi >> 63;
    const uint64_t divisor_negative = divisor >> 63;
    uint64_t magnitude_hi = hi, magnitude_lo = lo;
    uint64_t magnitude_divisor = divisor_negative ? dvm_sem_neg(divisor) : divisor;
    uint64_t q, r;

    if (dividend_negative) {
        magnitude_lo = dvm_sem_neg(lo);
        magnitude_hi = ~hi + (lo == 0 ? 1u : 0u);
    }
    if (dvm_udiv128(magnitude_hi, magnitude_lo, magnitude_divisor, &q, &r) == 0)
        return 0;
    if (dividend_negative != divisor_negative) {
        if (q > UINT64_C(0x8000000000000000))
            goto overflow;
        q = dvm_sem_neg(q);
    } else if (q > UINT64_C(0x7FFFFFFFFFFFFFFF)) {
        goto overflow;
    }
    *quotient = q;
    *remainder = dividend_negative ? dvm_sem_neg(r) : r;
    return 1;
overflow:
    *quotient = 0;
    *remainder = 0;
    return 0;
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

/* ---- per-context opcode allowlists -------------------------------------- */

/* 1 iff canonical opcode `op` may execute in `context` (contexts and their
 * lists: daedalus_vm.h, DVM_CONTEXT_*). Checked before dispatch, so a
 * disallowed opcode faults before it touches any state. The lifted context
 * never gets the raw-memory natives or n_call_ptr: lifter/x64_lifter.py emits
 * none of them (native calls go through call_import). Mirrored by
 * daedalus_ref.OPCODE_ALLOWLISTS; tests/test_daedalus_vm_robustness.py pins
 * the two together. */
static __forceinline int dvm_opcode_allowed(int context, uint8_t op)
{
    if (op <= DVM_RET)                               /* 0x00..0x1F core ISA */
        return 1;
    if (op >= DVM_DECOY_CANONICAL_FIRST && op <= DVM_DECOY_CANONICAL_LAST)
        return 1;                                    /* decoy no-ops        */
    if (context == DVM_CONTEXT_STUB)                 /* natives + v2 ops    */
        return op <= DVM_PICK;
#ifdef DVM_TIER2_FAULT_OPS
    /* Development scaffolding only (see the handlers): never in a build. */
    if (op >= DVM_FAULT_RAISE && op <= DVM_CLEANUP_POP_QUIET)
        return 1;
#endif
    return (op >= DVM_DIV && op <= DVM_STORE128A) ||
           op == DVM_CALL_IMPORT ||
           (op >= DVM_XADD8 && op <= DVM_XCHG64) ||
           (op >= DVM_F64ADD && op <= DVM_F64TOF32) ||
           (op >= DVM_UDIV128 && op <= DVM_BSR32);
}

/* ---- per-opcode semantic handlers ------------------------------------- */

/* Uniform contract: 0 means the opcode completed and dispatch continues;
 * -1 is the VM fault already used by the switch bodies. HALT is the one
 * termination opcode, so it preserves the pre-existing direct-return
 * mechanism and yields the validated HALT status (or -1) instead. The
 * bodies otherwise retain their original pc arithmetic, stack commit
 * ordering, fault ordering, and operand reads. ip is explicitly discarded
 * by handlers with no inline operands so /W4 stays clean. */

/* ---- stack manipulation */

int dvm_op_HALT(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t v;
    (void)ip;
    if (dvm_pop(vm, &v)) return -1;
#ifdef DVM_ROLLING
    /* wipe the last decoded instruction's plaintext window on the way
     * out (the normal exit) so no instruction plaintext lingers. */
    if (vm->rolling) {
        volatile uint8_t *z = (volatile uint8_t *)ip;
        int wi;
        for (wi = 0; wi < DVM_ROLL_MAX_INSTR; wi++) z[wi] = 0;
    }
#endif
    /* The status must survive the int return unchanged; anything
     * outside 0..DVM_HALT_STATUS_MAX is a fault, never a truncation
     * (2^32 must not read as 0, 0xFFFFFFFF must not read as -1). */
    if (v > (uint64_t)DVM_HALT_STATUS_MAX) return -1;
    return (int)v;
}

int dvm_op_NOP(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    vm->pc += 1;
    return 0;
}

int dvm_op_PUSH_IMM8(DaedalusVM *vm, const uint8_t *ip)
{
    if (!dvm_have(vm, 2)) return -1;
    if (dvm_push(vm, (uint64_t)dvm_dec_u8(ip[1]))) return -1;
    vm->pc += 2;
    return 0;
}

int dvm_op_PUSH_IMM32(DaedalusVM *vm, const uint8_t *ip)
{
    if (!dvm_have(vm, 5)) return -1;
    if (dvm_push(vm, (uint64_t)dvm_dec_u32(dvm_rd_u32(ip + 1))))
        return -1;
    vm->pc += 5;
    return 0;
}

int dvm_op_PUSH_IMM64(DaedalusVM *vm, const uint8_t *ip)
{
    if (!dvm_have(vm, 9)) return -1;
    if (dvm_push(vm, dvm_dec_u64(dvm_rd_u64(ip + 1)))) return -1;
    vm->pc += 9;
    return 0;
}

int dvm_op_POP(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t t;
    if (dvm_pop(vm, &t)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_DUP(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t t;
    if (dvm_pop(vm, &t)) return -1;
    if (dvm_push(vm, t)) return -1;
    if (dvm_push(vm, t)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_SWAP(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, b) || dvm_push(vm, a)) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- arithmetic */

int dvm_op_ADD(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = dvm_sem_add(a, b);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_SUB(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = dvm_sem_sub(a, b);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XOR(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = dvm_sem_xor(a, b);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_AND(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = dvm_sem_and(a, b);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_OR(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = dvm_sem_or(a, b);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_SHL(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    /* Mask the shift count to 6 bits: shifting a uint64_t by >= 64 is
     * C undefined behavior, and the reference oracle (daedalus_ref.py)
     * masks with (b & 63) -- match it so C and Python never diverge. */
    r = a << (b & 63);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_SHR(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    /* Mask the shift count to 6 bits: shifting a uint64_t by >= 64 is
     * C undefined behavior, and the reference oracle (daedalus_ref.py)
     * masks with (b & 63) -- match it so C and Python never diverge. */
    r = a >> (b & 63);
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_MUL(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    r = a * b;
    if (dvm_push(vm, r)) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- memory */

int dvm_op_LOAD8(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr;
    if (dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)*(const uint8_t *)(uintptr_t)addr))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_LOAD32(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr;
    if (dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)*(const uint32_t *)(uintptr_t)addr))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_LOAD64(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr;
    if (dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, *(const uint64_t *)(uintptr_t)addr)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE8(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    *(uint8_t *)(uintptr_t)addr = (uint8_t)val;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE32(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    *(uint32_t *)(uintptr_t)addr = (uint32_t)val;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE64(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    *(uint64_t *)(uintptr_t)addr = val;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE128(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, low, high;
    if (dvm_pop(vm, &high) || dvm_pop(vm, &low) || dvm_pop(vm, &addr))
        return -1;
    dvm_store128_unaligned((void *)(uintptr_t)addr, low, high);
    vm->pc += 1;
    return 0;
}

int dvm_op_LOAD128A(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, low, high;
    if (vm->sp <= 0 || vm->sp >= DVM_STACK_SIZE)
        return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 1]);
    dvm_load128_aligned((const void *)(uintptr_t)addr, &low, &high);
    /* Commit stack state only after the aligned read succeeds. */
    vm->stack[vm->sp - 1] = dvm_venc(low);
    vm->stack[vm->sp] = dvm_venc(high);
    vm->sp += 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE128A(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, low, high;
    if (vm->sp < 3)
        return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 3]);
    low = dvm_vdec(vm->stack[vm->sp - 2]);
    high = dvm_vdec(vm->stack[vm->sp - 1]);
    dvm_store128_aligned((void *)(uintptr_t)addr, low, high);
    /* Preserve the operand stack when the aligned store faults. */
    vm->sp -= 3;
    vm->pc += 1;
    return 0;
}


/* ---- atomic read-modify-write */

int dvm_op_XADD8(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint8_t)_InterlockedExchangeAdd8(
            (volatile char *)(uintptr_t)addr, (char)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XADD16(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint16_t)_InterlockedExchangeAdd16(
            (volatile short *)(uintptr_t)addr, (short)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XADD32(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint32_t)_InterlockedExchangeAdd(
            (volatile long *)(uintptr_t)addr, (long)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XADD64(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)_InterlockedExchangeAdd64(
            (volatile long long *)(uintptr_t)addr, (long long)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XCHG8(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint8_t)_InterlockedExchange8(
            (volatile char *)(uintptr_t)addr, (char)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XCHG16(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint16_t)_InterlockedExchange16(
            (volatile short *)(uintptr_t)addr, (short)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XCHG32(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)(uint32_t)_InterlockedExchange(
            (volatile long *)(uintptr_t)addr, (long)val)))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XCHG64(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)_InterlockedExchange64(
            (volatile long long *)(uintptr_t)addr, (long long)val)))
        return -1;
    vm->pc += 1;
    return 0;
}


/* ---- SSE2 scalar double */

int dvm_op_F64ADD(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_addsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64SUB(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_subsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64MUL(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_mulsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64DIV(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_divsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64MAX(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_maxsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64MIN(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_minsd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64COMI(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_comisd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64UCOMI(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t a, b, r;
    (void)ip;
    if (vm->sp < 2) return -1;
    a = dvm_vdec(vm->stack[vm->sp - 2]);
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_ucomisd(a, b);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_F64SQRT(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_sqrtsd(b);
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}

int dvm_op_I64TOF64(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_cvtsi2sd(b);
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}

int dvm_op_F64TOI32T(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_cvttsd2si32(b);
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}

int dvm_op_F64TOI64T(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_cvttsd2si64(b);
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}

int dvm_op_F32TOF64(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_cvtss2sd(b);          /* reads only the low dword */
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}

int dvm_op_F64TOF32(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t b, r;
    (void)ip;
    if (vm->sp < 1) return -1;
    b = dvm_vdec(vm->stack[vm->sp - 1]);
    r = dvm_fp64_cvtsd2ss(b);          /* the single, zero-extended */
    vm->stack[vm->sp - 1] = dvm_venc(r);
    vm->pc += 1;
    return 0;
}


/* ---- integer block 0xD0..0xDD */

int dvm_op_UDIV128(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t hi, lo, divisor, q, r, ok;
    (void)ip;
    if (vm->sp < 3) return -1;
    hi = dvm_vdec(vm->stack[vm->sp - 3]);
    lo = dvm_vdec(vm->stack[vm->sp - 2]);
    divisor = dvm_vdec(vm->stack[vm->sp - 1]);
    if (divisor == 0) return -1;
    ok = dvm_udiv128(hi, lo, divisor, &q, &r);
    vm->stack[vm->sp - 3] = dvm_venc(q);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->stack[vm->sp - 1] = dvm_venc(ok);
    vm->pc += 1;
    return 0;
}

int dvm_op_SDIV128(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t hi, lo, divisor, q, r, ok;
    (void)ip;
    if (vm->sp < 3) return -1;
    hi = dvm_vdec(vm->stack[vm->sp - 3]);
    lo = dvm_vdec(vm->stack[vm->sp - 2]);
    divisor = dvm_vdec(vm->stack[vm->sp - 1]);
    if (divisor == 0) return -1;
    ok = dvm_sdiv128(hi, lo, divisor, &q, &r);
    vm->stack[vm->sp - 3] = dvm_venc(q);
    vm->stack[vm->sp - 2] = dvm_venc(r);
    vm->stack[vm->sp - 1] = dvm_venc(ok);
    vm->pc += 1;
    return 0;
}

int dvm_op_LZCNT64(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    unsigned long index;
    uint64_t x;
    if (vm->sp < 1) return -1;
    x = dvm_vdec(vm->stack[vm->sp - 1]);
    /* BSR, not the LZCNT instruction: the result must not depend on
     * whether the host implements LZCNT. */
    vm->stack[vm->sp - 1] = dvm_venc(
        _BitScanReverse64(&index, x) ? (uint64_t)(63u - index) : 64u);
    vm->pc += 1;
    return 0;
}

int dvm_op_CMPXCHG8(DaedalusVM *vm, const uint8_t *ip)
{
    /* Read in place; the operand stack changes only after the locked
     * cycle returns (a faulting access commits nothing). */
    uint64_t addr, expected, desired, old;
    (void)ip;
    if (vm->sp < 3) return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 3]);
    expected = dvm_vdec(vm->stack[vm->sp - 2]);
    desired = dvm_vdec(vm->stack[vm->sp - 1]);
    old = (uint8_t)_InterlockedCompareExchange8(
        (volatile char *)(uintptr_t)addr, (char)desired, (char)expected);
    vm->stack[vm->sp - 3] = dvm_venc(old);
    vm->sp -= 2;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMPXCHG16(DaedalusVM *vm, const uint8_t *ip)
{
    /* Read in place; the operand stack changes only after the locked
     * cycle returns (a faulting access commits nothing). */
    uint64_t addr, expected, desired, old;
    (void)ip;
    if (vm->sp < 3) return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 3]);
    expected = dvm_vdec(vm->stack[vm->sp - 2]);
    desired = dvm_vdec(vm->stack[vm->sp - 1]);
    old = (uint16_t)_InterlockedCompareExchange16(
        (volatile short *)(uintptr_t)addr, (short)desired, (short)expected);
    vm->stack[vm->sp - 3] = dvm_venc(old);
    vm->sp -= 2;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMPXCHG32(DaedalusVM *vm, const uint8_t *ip)
{
    /* Read in place; the operand stack changes only after the locked
     * cycle returns (a faulting access commits nothing). */
    uint64_t addr, expected, desired, old;
    (void)ip;
    if (vm->sp < 3) return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 3]);
    expected = dvm_vdec(vm->stack[vm->sp - 2]);
    desired = dvm_vdec(vm->stack[vm->sp - 1]);
    old = (uint32_t)_InterlockedCompareExchange(
        (volatile long *)(uintptr_t)addr, (long)desired, (long)expected);
    vm->stack[vm->sp - 3] = dvm_venc(old);
    vm->sp -= 2;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMPXCHG64(DaedalusVM *vm, const uint8_t *ip)
{
    /* Read in place; the operand stack changes only after the locked
     * cycle returns (a faulting access commits nothing). */
    uint64_t addr, expected, desired, old;
    (void)ip;
    if (vm->sp < 3) return -1;
    addr = dvm_vdec(vm->stack[vm->sp - 3]);
    expected = dvm_vdec(vm->stack[vm->sp - 2]);
    desired = dvm_vdec(vm->stack[vm->sp - 1]);
    old = (uint64_t)_InterlockedCompareExchange64(
        (volatile long long *)(uintptr_t)addr, (long long)desired, (long long)expected);
    vm->stack[vm->sp - 3] = dvm_venc(old);
    vm->sp -= 2;
    vm->pc += 1;
    return 0;
}

int dvm_op_CPUID(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    int regs[4];
    if (vm->sp < 2 || vm->sp + 2 > DVM_STACK_SIZE) return -1;
    __cpuidex(regs, (int)(uint32_t)dvm_vdec(vm->stack[vm->sp - 2]),
              (int)(uint32_t)dvm_vdec(vm->stack[vm->sp - 1]));
    vm->stack[vm->sp - 2] = dvm_venc((uint32_t)regs[0]);
    vm->stack[vm->sp - 1] = dvm_venc((uint32_t)regs[1]);
    vm->stack[vm->sp]     = dvm_venc((uint32_t)regs[2]);
    vm->stack[vm->sp + 1] = dvm_venc((uint32_t)regs[3]);
    vm->sp += 2;
    vm->pc += 1;
    return 0;
}

int dvm_op_REP_STOS8(DaedalusVM *vm, const uint8_t *ip)
{
    /* One element per iteration, each committing the destination and
     * count cells right after its store, as the CPU retires `rep stos`
     * element by element. A fault leaves the cells at the faulting
     * element and the operands on the stack, so the presented guest
     * RDI/RCX are the CPU's and a resumed fault retries the store. The
     * stores are volatile so the loop cannot become a memset call. */
    uint64_t value;
    uint8_t *dest_cell, *count_cell;
    (void)ip;
    if (vm->sp < 3) return -1;
    dest_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 3]);
    count_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 2]);
    value = dvm_vdec(vm->stack[vm->sp - 1]);
    for (;;) {
        uint64_t count = dvm_rd_u64(count_cell);
        uint64_t dest;
        if (count == 0)
            break;
        dest = dvm_rd_u64(dest_cell);
        *(volatile uint8_t *)(uintptr_t)dest = (uint8_t)value;
        dest += 1u;
        dvm_wr_u64(dest_cell, dest);
        dvm_wr_u64(count_cell, count - 1u);
    }
    vm->sp -= 3;
    vm->pc += 1;
    return 0;
}

int dvm_op_REP_STOS16(DaedalusVM *vm, const uint8_t *ip)
{
    /* One element per iteration, each committing the destination and
     * count cells right after its store, as the CPU retires `rep stos`
     * element by element. A fault leaves the cells at the faulting
     * element and the operands on the stack, so the presented guest
     * RDI/RCX are the CPU's and a resumed fault retries the store. The
     * stores are volatile so the loop cannot become a memset call. */
    uint64_t value;
    uint8_t *dest_cell, *count_cell;
    (void)ip;
    if (vm->sp < 3) return -1;
    dest_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 3]);
    count_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 2]);
    value = dvm_vdec(vm->stack[vm->sp - 1]);
    for (;;) {
        uint64_t count = dvm_rd_u64(count_cell);
        uint64_t dest;
        if (count == 0)
            break;
        dest = dvm_rd_u64(dest_cell);
        *(volatile uint16_t *)(uintptr_t)dest = (uint16_t)value;
        dest += 2u;
        dvm_wr_u64(dest_cell, dest);
        dvm_wr_u64(count_cell, count - 1u);
    }
    vm->sp -= 3;
    vm->pc += 1;
    return 0;
}

int dvm_op_REP_STOS32(DaedalusVM *vm, const uint8_t *ip)
{
    /* One element per iteration, each committing the destination and
     * count cells right after its store, as the CPU retires `rep stos`
     * element by element. A fault leaves the cells at the faulting
     * element and the operands on the stack, so the presented guest
     * RDI/RCX are the CPU's and a resumed fault retries the store. The
     * stores are volatile so the loop cannot become a memset call. */
    uint64_t value;
    uint8_t *dest_cell, *count_cell;
    (void)ip;
    if (vm->sp < 3) return -1;
    dest_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 3]);
    count_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 2]);
    value = dvm_vdec(vm->stack[vm->sp - 1]);
    for (;;) {
        uint64_t count = dvm_rd_u64(count_cell);
        uint64_t dest;
        if (count == 0)
            break;
        dest = dvm_rd_u64(dest_cell);
        *(volatile uint32_t *)(uintptr_t)dest = (uint32_t)value;
        dest += 4u;
        dvm_wr_u64(dest_cell, dest);
        dvm_wr_u64(count_cell, count - 1u);
    }
    vm->sp -= 3;
    vm->pc += 1;
    return 0;
}

int dvm_op_REP_STOS64(DaedalusVM *vm, const uint8_t *ip)
{
    /* One element per iteration, each committing the destination and
     * count cells right after its store, as the CPU retires `rep stos`
     * element by element. A fault leaves the cells at the faulting
     * element and the operands on the stack, so the presented guest
     * RDI/RCX are the CPU's and a resumed fault retries the store. The
     * stores are volatile so the loop cannot become a memset call. */
    uint64_t value;
    uint8_t *dest_cell, *count_cell;
    (void)ip;
    if (vm->sp < 3) return -1;
    dest_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 3]);
    count_cell = (uint8_t *)(uintptr_t)dvm_vdec(vm->stack[vm->sp - 2]);
    value = dvm_vdec(vm->stack[vm->sp - 1]);
    for (;;) {
        uint64_t count = dvm_rd_u64(count_cell);
        uint64_t dest;
        if (count == 0)
            break;
        dest = dvm_rd_u64(dest_cell);
        *(volatile uint64_t *)(uintptr_t)dest = (uint64_t)value;
        dest += 8u;
        dvm_wr_u64(dest_cell, dest);
        dvm_wr_u64(count_cell, count - 1u);
    }
    vm->sp -= 3;
    vm->pc += 1;
    return 0;
}

int dvm_op_BSR32(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t destination, source;
    (void)ip;
    if (vm->sp < 2) return -1;
    destination = dvm_vdec(vm->stack[vm->sp - 2]);
    source = dvm_vdec(vm->stack[vm->sp - 1]);
    vm->stack[vm->sp - 2] = dvm_venc(dvm_x64_bsr32(destination, source));
    vm->sp -= 1;
    vm->pc += 1;
    return 0;
}

int dvm_op_XGETBV(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    /* A #GP (unsupported XCR) or #UD (no OSXSAVE) is raised here and
     * presented at the guest XGETBV, whose RVA the lifter published.
     * The operand stack changes only after the instruction returns. */
    uint64_t value;
    if (vm->sp < 1 || vm->sp + 1 > DVM_STACK_SIZE) return -1;
    value = _xgetbv((unsigned int)(uint32_t)dvm_vdec(vm->stack[vm->sp - 1]));
    vm->stack[vm->sp - 1] = dvm_venc((uint32_t)value);
    vm->stack[vm->sp] = dvm_venc(value >> 32);
    vm->sp += 1;
    vm->pc += 1;
    return 0;
}


/* ---- comparison */

int dvm_op_CMP_EQ(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, dvm_sem_cmp_eq(a, b))) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMP_LT(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, (uint64_t)(a < b ? 1u : 0u))) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- control flow */

int dvm_op_JMP(DaedalusVM *vm, const uint8_t *ip)
{
    uint32_t target;
    if (!dvm_have(vm, 5)) return -1;
    target = dvm_dec_label32(dvm_rd_u32(ip + 1));
    if (target >= vm->code_size) return -1;
    vm->pc = target;
    return 0;
}

int dvm_op_JZ(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t cond;
    uint32_t target;
    if (!dvm_have(vm, 5)) return -1;
    if (dvm_pop(vm, &cond)) return -1;
    target = dvm_dec_label32(dvm_rd_u32(ip + 1));
    if (target >= vm->code_size) return -1;
    if (cond == 0) vm->pc = target;
    else           vm->pc += 5;
    return 0;
}

int dvm_op_JNZ(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t cond;
    uint32_t target;
    if (!dvm_have(vm, 5)) return -1;
    if (dvm_pop(vm, &cond)) return -1;
    target = dvm_dec_label32(dvm_rd_u32(ip + 1));
    if (target >= vm->code_size) return -1;
    if (cond != 0) vm->pc = target;
    else           vm->pc += 5;
    return 0;
}


/* ---- data access */

int dvm_op_PUSH_ARG(DaedalusVM *vm, const uint8_t *ip)
{
    uint8_t idx;
    if (!dvm_have(vm, 2)) return -1;
    idx = dvm_dec_u8(ip[1]);
    if (idx >= 8 || (int)idx >= vm->arg_count) return -1;
    if (dvm_push(vm, vm->args[idx])) return -1;
    vm->pc += 2;
    return 0;
}

int dvm_op_LOCAL_ADDR(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t off;
    if (!dvm_have(vm, 3)) return -1;
    off = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (off >= DVM_LOCAL_SIZE) return -1;
    if (dvm_push(vm, (uint64_t)(uintptr_t)&vm->locals[off])) return -1;
    vm->pc += 3;
    return 0;
}

int dvm_op_DATA_ADDR(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t off;
    if (!dvm_have(vm, 3)) return -1;
    off = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (off >= vm->data_size) return -1;
    if (dvm_push(vm, (uint64_t)(uintptr_t)&vm->data[off])) return -1;
    vm->pc += 3;
    return 0;
}


/* ---- native crypto operations */

int dvm_op_N_SHA256(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t data, len, out;
    int r;
    if (dvm_pop(vm, &out) || dvm_pop(vm, &len) || dvm_pop(vm, &data))
        return -1;
    r = crypto_sha256((const void *)(uintptr_t)data, (size_t)len,
                      (uint8_t *)(uintptr_t)out);
    if (dvm_push(vm, (uint64_t)r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_N_HKDF(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_N_XOR_BUF(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_N_GETENV(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t name, buf, bufsize;
    DWORD written;
    if (dvm_pop(vm, &bufsize) || dvm_pop(vm, &buf) || dvm_pop(vm, &name))
        return -1;
    written = GetEnvironmentVariableA((LPCSTR)(uintptr_t)name,
                                      (LPSTR)(uintptr_t)buf,
                                      (DWORD)bufsize);
    if (dvm_push(vm, (uint64_t)written)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_N_SETENV_NULL(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t name;
    if (dvm_pop(vm, &name)) return -1;
    SetEnvironmentVariableA((LPCSTR)(uintptr_t)name, NULL);
    vm->pc += 1;
    return 0;
}

int dvm_op_N_HEX_DECODE(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_N_ZERO_MEM(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t ptr, len, i;
    volatile uint8_t *p;
    if (dvm_pop(vm, &len) || dvm_pop(vm, &ptr)) return -1;
    p = (volatile uint8_t *)(uintptr_t)ptr;
    for (i = 0; i < len; i++)
        p[i] = 0;
    vm->pc += 1;
    return 0;
}

int dvm_op_N_SCATTER_INIT(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t key;
    int r;
    if (dvm_pop(vm, &key)) return -1;
    r = key_scatter_init((uint8_t *)(uintptr_t)key);
    if (dvm_push(vm, (uint64_t)r)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_N_COPY_MEM(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_N_XOR_REPEAT(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_N_XOR_CONST(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}


/* ---- v2: CALL / RET (separate return stack) */

int dvm_op_CALL(DaedalusVM *vm, const uint8_t *ip)
{
    uint32_t target;
    if (!dvm_have(vm, 5)) return -1;
    target = dvm_dec_label32(dvm_rd_u32(ip + 1));
    if (target >= vm->code_size) return -1;
    if (vm->rsp >= DVM_RET_STACK_SIZE) return -1;   /* overflow */
    vm->ret_stack[vm->rsp++] = vm->pc + 5;
    vm->pc = target;
    return 0;
}

int dvm_op_RET(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->rsp <= 0) return -1;                    /* underflow */
    vm->pc = vm->ret_stack[--vm->rsp];
    return 0;
}


/* ---- v2: native call via trampoline */

int dvm_op_N_CALL_PTR(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}


/* ---- v2: div / mod (with zero check) */

int dvm_op_DIV(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (b == 0) return -1;
    if (dvm_push(vm, a / b)) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_MOD(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (b == 0) return -1;
    if (dvm_push(vm, a % b)) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- v2: unary ops */

int dvm_op_NEG(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a;
    if (dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, dvm_sem_neg(a))) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_NOT(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a;
    if (dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, ~a)) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- v2: additional comparisons */

int dvm_op_CMP_GT(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, (uint64_t)(a > b ? 1u : 0u))) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMP_GE(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, (uint64_t)(a >= b ? 1u : 0u))) return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_CMP_NE(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b;
    if (dvm_pop(vm, &b) || dvm_pop(vm, &a)) return -1;
    if (dvm_push(vm, dvm_sem_cmp_ne(a, b))) return -1;
    vm->pc += 1;
    return 0;
}


/* ---- v2: PUSH_IMM16 */

int dvm_op_PUSH_IMM16(DaedalusVM *vm, const uint8_t *ip)
{
    if (!dvm_have(vm, 3)) return -1;
    if (dvm_push(vm, (uint64_t)dvm_dec_u16(dvm_rd_u16(ip + 1))))
        return -1;
    vm->pc += 3;
    return 0;
}


/* ---- v2: 16-bit memory */

int dvm_op_LOAD16(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr;
    if (dvm_pop(vm, &addr)) return -1;
    if (dvm_push(vm, (uint64_t)*(const uint16_t *)(uintptr_t)addr))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_STORE16(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t addr, val;
    if (dvm_pop(vm, &val) || dvm_pop(vm, &addr)) return -1;
    *(uint16_t *)(uintptr_t)addr = (uint16_t)val;
    vm->pc += 1;
    return 0;
}


/* ---- v2: ROT3 / PICK */

int dvm_op_ROT3(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    uint64_t a, b, c;
    if (dvm_pop(vm, &a) || dvm_pop(vm, &b) || dvm_pop(vm, &c))
        return -1;
    if (dvm_push(vm, a) || dvm_push(vm, c) || dvm_push(vm, b))
        return -1;
    vm->pc += 1;
    return 0;
}

int dvm_op_PICK(DaedalusVM *vm, const uint8_t *ip)
{
    uint8_t n;
    int idx;
    if (!dvm_have(vm, 2)) return -1;
    n = dvm_dec_u8(ip[1]);
    idx = vm->sp - 1 - (int)n;
    if (idx < 0) return -1;
    if (dvm_push(vm, dvm_vdec(vm->stack[idx]))) return -1;
    vm->pc += 2;
    return 0;
}


/* ---- native x64 call-out (lifter `call_import`) */

int dvm_op_CALL_IMPORT(DaedalusVM *vm, const uint8_t *ip)
{
    uint64_t target, return_va;
    uint16_t window_qwords;
    if (!dvm_have(vm, 3)) return -1;
    window_qwords = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (dvm_pop(vm, &return_va) || dvm_pop(vm, &target)) return -1;
    if (dvm_x64_callout_service(vm, target, return_va, window_qwords) != 0)
        return -1;
    vm->pc += 3;
    return 0;
}

#ifdef DVM_SHUFFLED
/* ---- decoy canonical IDs 0x80..0x90 (semantically no-op noise) -------- */

/* stack_bounce */
int dvm_op_DECOY_0(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0 && vm->sp < DVM_STACK_SIZE) {
        vm->stack[vm->sp] = 0;
        vm->sp++;
        vm->sp--;
    }
    vm->pc += 1;
    return 0;
}

/* xor_identity */
int dvm_op_DECOY_1(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] ^= 0;
    vm->pc += 1;
    return 0;
}

/* and_identity */
int dvm_op_DECOY_2(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] &= 0xFFFFFFFFFFFFFFFFULL;
    vm->pc += 1;
    return 0;
}

/* or_identity */
int dvm_op_DECOY_3(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] |= 0;
    vm->pc += 1;
    return 0;
}

/* add_zero */
int dvm_op_DECOY_4(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] += 0;
    vm->pc += 1;
    return 0;
}

/* sub_zero */
int dvm_op_DECOY_5(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] -= 0;
    vm->pc += 1;
    return 0;
}

/* shl_zero */
int dvm_op_DECOY_6(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] <<= 0;
    vm->pc += 1;
    return 0;
}

/* shr_zero */
int dvm_op_DECOY_7(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] >>= 0;
    vm->pc += 1;
    return 0;
}

/* double_not */
int dvm_op_DECOY_8(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) {
        vm->stack[vm->sp - 1] = ~vm->stack[vm->sp - 1];
        vm->stack[vm->sp - 1] = ~vm->stack[vm->sp - 1];
    }
    vm->pc += 1;
    return 0;
}

/* double_neg */
int dvm_op_DECOY_9(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) {
        vm->stack[vm->sp - 1] = ~vm->stack[vm->sp - 1] + 1;
        vm->stack[vm->sp - 1] = ~vm->stack[vm->sp - 1] + 1;
    }
    vm->pc += 1;
    return 0;
}

/* swap_swap */
int dvm_op_DECOY_10(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp >= 2) {
        uint64_t _t = vm->stack[vm->sp - 1];
        vm->stack[vm->sp - 1] = vm->stack[vm->sp - 2];
        vm->stack[vm->sp - 2] = _t;
        _t = vm->stack[vm->sp - 1];
        vm->stack[vm->sp - 1] = vm->stack[vm->sp - 2];
        vm->stack[vm->sp - 2] = _t;
    }
    vm->pc += 1;
    return 0;
}

/* dup_pop */
int dvm_op_DECOY_11(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0 && vm->sp < DVM_STACK_SIZE) {
        vm->stack[vm->sp] = vm->stack[vm->sp - 1];
        vm->sp++;
        vm->sp--;
    }
    vm->pc += 1;
    return 0;
}

/* push_noise */
int dvm_op_DECOY_12(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0 && vm->sp < DVM_STACK_SIZE) {
        vm->stack[vm->sp] = 0x42;
        vm->sp++;
        vm->sp--;
    }
    vm->pc += 1;
    return 0;
}

/* add_sub_roundtrip */
int dvm_op_DECOY_13(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) {
        vm->stack[vm->sp - 1] += 1;
        vm->stack[vm->sp - 1] -= 1;
    }
    vm->pc += 1;
    return 0;
}

/* xor_roundtrip */
int dvm_op_DECOY_14(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) {
        vm->stack[vm->sp - 1] ^= 0xA5A5A5A5A5A5A5A5ULL;
        vm->stack[vm->sp - 1] ^= 0xA5A5A5A5A5A5A5A5ULL;
    }
    vm->pc += 1;
    return 0;
}

/* mul_one */
int dvm_op_DECOY_15(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->sp > 0) vm->stack[vm->sp - 1] *= 1;
    vm->pc += 1;
    return 0;
}

/* touch_locals */
int dvm_op_DECOY_16(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    {
        volatile uint8_t *_p = (volatile uint8_t *)&vm->locals[0];
        uint8_t _t = *_p;
        *_p = 0;
        *_p = _t;
    }
    vm->pc += 1;
    return 0;
}

#endif /* DVM_SHUFFLED */

#ifdef DVM_TIER2_FAULT_OPS
/* ---- Tier-2 exception-frame fault opcodes (SS3.2) -------------------- */

int dvm_op_FAULT_RAISE(DaedalusVM *vm, const uint8_t *ip)
{
    uint32_t exception_code;
    if (!dvm_have(vm, 5)) return -1;
    exception_code = dvm_dec_u32(dvm_rd_u32(ip + 1));
    if (exception_code == 0u) return -1;    /* 0 collides with sentinel */
    vm->pending_fault_code = exception_code;
    vm->pending_fault_record_offset = 0u;
    vm->fault_raise_count++;
    vm->pc += 5;
    return 0;
}

int dvm_op_FAULT_RAISE_RECORD(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t local_off;
    uint32_t code_from_record;
    if (!dvm_have(vm, 3)) return -1;
    local_off = dvm_dec_u16(dvm_rd_u16(ip + 1));
    /* The local slot carries the byte offset into vm->locals where
     * the captured EXCEPTION_RECORD lives. First u32 at that offset
     * is the ExceptionCode field (matches native EXCEPTION_RECORD
     * layout). */
    if ((uint64_t)local_off + 4u > DVM_LOCAL_SIZE) return -1;
    code_from_record = dvm_rd_u32(&vm->locals[local_off]);
    if (code_from_record == 0u) return -1;  /* record must have a code */
    vm->pending_fault_code = code_from_record;
    vm->pending_fault_record_offset = (uint64_t)local_off;
    vm->fault_raise_count++;
    vm->pc += 3;
    return 0;
}

int dvm_op_FAULT_BEGIN_TRY(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t scope_id;
    if (!dvm_have(vm, 3)) return -1;
    scope_id = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (vm->scope_stack_depth >= DVM_SCOPE_STACK_MAX)
        return -1;                           /* scope-stack overflow */
    vm->scope_stack[vm->scope_stack_depth++] = vm->active_scope_id;
    vm->active_scope_id = scope_id;
    vm->pc += 3;
    return 0;
}

int dvm_op_FAULT_END_TRY(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t scope_id;
    if (!dvm_have(vm, 3)) return -1;
    scope_id = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (vm->scope_stack_depth == 0u)
        return -1;                           /* scope-stack underflow */
    if (vm->active_scope_id != scope_id)
        return -1;                           /* misbalanced begin/end */
    vm->scope_stack_depth--;
    vm->active_scope_id = vm->scope_stack[vm->scope_stack_depth];
    vm->scope_stack[vm->scope_stack_depth] = 0u;
    vm->pc += 3;
    return 0;
}

int dvm_op_FAULT_HANDLER_DISPATCH(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t local_off;
    uint32_t table_off;
    uint32_t walk;
    uint32_t code;
    uint32_t entry;
    if (!dvm_have(vm, 3)) return -1;
    local_off = dvm_dec_u16(dvm_rd_u16(ip + 1));
    /* The operand is a local offset holding a u32 byte offset into
     * vm->locals where the handler table begins. Each table entry is
     * (u32 code, u32 entry); a (0, 0) pair ends the table. If no
     * fault is pending the opcode is a no-op (safe to emit
     * defensively per SS4.2 fast-path check). */
    if ((uint64_t)local_off + 4u > DVM_LOCAL_SIZE) return -1;
    table_off = dvm_rd_u32(&vm->locals[local_off]);
    vm->handler_table_offset = table_off;
    if (vm->pending_fault_code == 0u &&
        vm->pending_fault_record_offset == 0u) {
        /* No fault pending -> no-op; advance past the opcode. */
        vm->pc += 3;
        return 0;
    }
    walk = table_off;
    for (;;) {
        /* 64-bit: a u32 `walk + 8` wraps for walk >= 0xFFFFFFF8
         * and would pass, reading ~4 GiB past the locals. */
        if ((uint64_t)walk + 8u > DVM_LOCAL_SIZE) return -1;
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
    return 0;
}

int dvm_op_FAULT_CONTINUE(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->pending_fault_code == 0u &&
        vm->pending_fault_record_offset == 0u)
        return -1;                           /* no fault to continue */
    vm->pending_fault_code = 0u;
    vm->pending_fault_record_offset = 0u;
    vm->fault_continue_count++;
    vm->pc += 1;
    return 0;
}

int dvm_op_FAULT_RETHROW(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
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
    return 0;
}

int dvm_op_CLEANUP_PUSH(DaedalusVM *vm, const uint8_t *ip)
{
    uint16_t scope_id;
    if (!dvm_have(vm, 3)) return -1;
    scope_id = dvm_dec_u16(dvm_rd_u16(ip + 1));
    if (vm->cleanup_stack_depth >= DVM_CLEANUP_MAX)
        return -1;                       /* cleanup-stack overflow */
    vm->cleanup_stack[vm->cleanup_stack_depth++] = scope_id;
    vm->pc += 3;
    return 0;
}

int dvm_op_CLEANUP_POP(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->cleanup_stack_depth == 0u)
        return -1;                       /* cleanup-stack underflow */
    vm->cleanup_stack_depth--;
    vm->cleanup_stack[vm->cleanup_stack_depth] = 0u;
    /* Observable side effect: cleanup_pop_count is the handle a
     * probe / asm shim consults to know a destructor equivalent
     * fired. cleanup_pop_quiet does NOT touch this counter. */
    vm->cleanup_pop_count++;
    vm->pc += 1;
    return 0;
}

int dvm_op_CLEANUP_POP_QUIET(DaedalusVM *vm, const uint8_t *ip)
{
    (void)ip;
    if (vm->cleanup_stack_depth == 0u)
        return -1;                       /* cleanup-stack underflow */
    vm->cleanup_stack_depth--;
    vm->cleanup_stack[vm->cleanup_stack_depth] = 0u;
    /* No cleanup_pop_count increment: used during exception
     * propagation, where the asm shim replays destructors itself. */
    vm->pc += 1;
    return 0;
}

#endif /* DVM_TIER2_FAULT_OPS */

/* ---- interpreter -------------------------------------------------------- */

/* The legacy dispatch loop. Under DVM_SPINE its flat (daedalus_vm_exec) and
 * block-envelope (daedalus_vm_exec_x64_blocks) production paths dispatch
 * through the generated fragment spine instead; what remains here is the
 * paged and rolling runtimes plus the plain-descriptor daedalus_vm_exec_x64
 * entry -- test scaffolding, not production. The flat/blocks arms of the
 * switch below stay: the loop is still the reference implementation the
 * harnesses exercise those paths through, and paged/rolling share the same
 * dispatch body. */
static int dvm_run(DaedalusVM *vm)
{
    /* Dispatch watchdog: the stub's own programs get DVM_MAX_STEPS in every
     * build; lifted functions get none (0), so a legitimate long guest loop
     * runs to completion exactly as it would natively. */
    const uint32_t max_steps =
        vm->context == DVM_CONTEXT_STUB ? DVM_MAX_STEPS : 0u;
    uint32_t steps = 0;
    while (1) {
        uint8_t op;
        const uint8_t *ip = NULL;
                                /* plaintext of the CURRENT instruction      */
#ifdef DVM_ROLLING
        uint8_t dvm_win[DVM_ROLL_MAX_INSTR];
#endif

        if (max_steps != 0u && ++steps > max_steps)
            return -1;    /* watchdog: the entry point wipes the state */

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
#ifdef DVM_BLOCK_RUNTIME
        if (vm->blocks) {
            uint32_t remaining;
            uint32_t fetch_size;
            /* Block envelopes carry no [u16 data][code] container: pc IS the
             * code offset into the plaintext, so there is no +2 header
             * adjustment as in the paged path. */
            remaining = vm->code_size - vm->pc;
            fetch_size = remaining < DVM_FETCH_WINDOW ?
                         remaining : DVM_FETCH_WINDOW;
            ip = dvm_block_fetch(vm, vm->pc, fetch_size);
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
        if (!dvm_opcode_allowed(vm->context, op))
            return -1;                       /* outside this context's list */

        switch (op) {

        /* ---- stack manipulation */
        case DVM_HALT:
            return dvm_op_HALT(vm, ip);
        case DVM_NOP:
            if (dvm_op_NOP(vm, ip) != 0)
                return -1;
            break;
        case DVM_PUSH_IMM8:
            if (dvm_op_PUSH_IMM8(vm, ip) != 0)
                return -1;
            break;
        case DVM_PUSH_IMM32:
            if (dvm_op_PUSH_IMM32(vm, ip) != 0)
                return -1;
            break;
        case DVM_PUSH_IMM64:
            if (dvm_op_PUSH_IMM64(vm, ip) != 0)
                return -1;
            break;
        case DVM_POP:
            if (dvm_op_POP(vm, ip) != 0)
                return -1;
            break;
        case DVM_DUP:
            if (dvm_op_DUP(vm, ip) != 0)
                return -1;
            break;
        case DVM_SWAP:
            if (dvm_op_SWAP(vm, ip) != 0)
                return -1;
            break;

        /* ---- arithmetic */
        case DVM_ADD:
            if (dvm_op_ADD(vm, ip) != 0)
                return -1;
            break;
        case DVM_SUB:
            if (dvm_op_SUB(vm, ip) != 0)
                return -1;
            break;
        case DVM_XOR:
            if (dvm_op_XOR(vm, ip) != 0)
                return -1;
            break;
        case DVM_AND:
            if (dvm_op_AND(vm, ip) != 0)
                return -1;
            break;
        case DVM_OR:
            if (dvm_op_OR(vm, ip) != 0)
                return -1;
            break;
        case DVM_SHL:
            if (dvm_op_SHL(vm, ip) != 0)
                return -1;
            break;
        case DVM_SHR:
            if (dvm_op_SHR(vm, ip) != 0)
                return -1;
            break;
        case DVM_MUL:
            if (dvm_op_MUL(vm, ip) != 0)
                return -1;
            break;

        /* ---- memory */
        case DVM_LOAD8:
            if (dvm_op_LOAD8(vm, ip) != 0)
                return -1;
            break;
        case DVM_LOAD32:
            if (dvm_op_LOAD32(vm, ip) != 0)
                return -1;
            break;
        case DVM_LOAD64:
            if (dvm_op_LOAD64(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE8:
            if (dvm_op_STORE8(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE32:
            if (dvm_op_STORE32(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE64:
            if (dvm_op_STORE64(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE128:
            if (dvm_op_STORE128(vm, ip) != 0)
                return -1;
            break;
        case DVM_LOAD128A:
            if (dvm_op_LOAD128A(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE128A:
            if (dvm_op_STORE128A(vm, ip) != 0)
                return -1;
            break;

        /* ---- atomic read-modify-write */
        case DVM_XADD8:
            if (dvm_op_XADD8(vm, ip) != 0)
                return -1;
            break;
        case DVM_XADD16:
            if (dvm_op_XADD16(vm, ip) != 0)
                return -1;
            break;
        case DVM_XADD32:
            if (dvm_op_XADD32(vm, ip) != 0)
                return -1;
            break;
        case DVM_XADD64:
            if (dvm_op_XADD64(vm, ip) != 0)
                return -1;
            break;
        case DVM_XCHG8:
            if (dvm_op_XCHG8(vm, ip) != 0)
                return -1;
            break;
        case DVM_XCHG16:
            if (dvm_op_XCHG16(vm, ip) != 0)
                return -1;
            break;
        case DVM_XCHG32:
            if (dvm_op_XCHG32(vm, ip) != 0)
                return -1;
            break;
        case DVM_XCHG64:
            if (dvm_op_XCHG64(vm, ip) != 0)
                return -1;
            break;

        /* ---- SSE2 scalar double */
        case DVM_F64ADD:
            if (dvm_op_F64ADD(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64SUB:
            if (dvm_op_F64SUB(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64MUL:
            if (dvm_op_F64MUL(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64DIV:
            if (dvm_op_F64DIV(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64MAX:
            if (dvm_op_F64MAX(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64MIN:
            if (dvm_op_F64MIN(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64COMI:
            if (dvm_op_F64COMI(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64UCOMI:
            if (dvm_op_F64UCOMI(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64SQRT:
            if (dvm_op_F64SQRT(vm, ip) != 0)
                return -1;
            break;
        case DVM_I64TOF64:
            if (dvm_op_I64TOF64(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64TOI32T:
            if (dvm_op_F64TOI32T(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64TOI64T:
            if (dvm_op_F64TOI64T(vm, ip) != 0)
                return -1;
            break;
        case DVM_F32TOF64:
            if (dvm_op_F32TOF64(vm, ip) != 0)
                return -1;
            break;
        case DVM_F64TOF32:
            if (dvm_op_F64TOF32(vm, ip) != 0)
                return -1;
            break;

        /* ---- integer block 0xD0..0xDD */
        case DVM_UDIV128:
            if (dvm_op_UDIV128(vm, ip) != 0)
                return -1;
            break;
        case DVM_SDIV128:
            if (dvm_op_SDIV128(vm, ip) != 0)
                return -1;
            break;
        case DVM_LZCNT64:
            if (dvm_op_LZCNT64(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMPXCHG8:
            if (dvm_op_CMPXCHG8(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMPXCHG16:
            if (dvm_op_CMPXCHG16(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMPXCHG32:
            if (dvm_op_CMPXCHG32(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMPXCHG64:
            if (dvm_op_CMPXCHG64(vm, ip) != 0)
                return -1;
            break;
        case DVM_CPUID:
            if (dvm_op_CPUID(vm, ip) != 0)
                return -1;
            break;
        case DVM_REP_STOS8:
            if (dvm_op_REP_STOS8(vm, ip) != 0)
                return -1;
            break;
        case DVM_REP_STOS16:
            if (dvm_op_REP_STOS16(vm, ip) != 0)
                return -1;
            break;
        case DVM_REP_STOS32:
            if (dvm_op_REP_STOS32(vm, ip) != 0)
                return -1;
            break;
        case DVM_REP_STOS64:
            if (dvm_op_REP_STOS64(vm, ip) != 0)
                return -1;
            break;
        case DVM_XGETBV:
            if (dvm_op_XGETBV(vm, ip) != 0)
                return -1;
            break;
        case DVM_BSR32:
            if (dvm_op_BSR32(vm, ip) != 0)
                return -1;
            break;

        /* ---- comparison */
        case DVM_CMP_EQ:
            if (dvm_op_CMP_EQ(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMP_LT:
            if (dvm_op_CMP_LT(vm, ip) != 0)
                return -1;
            break;

        /* ---- control flow */
        case DVM_JMP:
            if (dvm_op_JMP(vm, ip) != 0)
                return -1;
            break;
        case DVM_JZ:
            if (dvm_op_JZ(vm, ip) != 0)
                return -1;
            break;
        case DVM_JNZ:
            if (dvm_op_JNZ(vm, ip) != 0)
                return -1;
            break;

        /* ---- data access */
        case DVM_PUSH_ARG:
            if (dvm_op_PUSH_ARG(vm, ip) != 0)
                return -1;
            break;
        case DVM_LOCAL_ADDR:
            if (dvm_op_LOCAL_ADDR(vm, ip) != 0)
                return -1;
            break;
        case DVM_DATA_ADDR:
            if (dvm_op_DATA_ADDR(vm, ip) != 0)
                return -1;
            break;

        /* ---- native crypto operations */
        case DVM_N_SHA256:
            if (dvm_op_N_SHA256(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_HKDF:
            if (dvm_op_N_HKDF(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_XOR_BUF:
            if (dvm_op_N_XOR_BUF(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_GETENV:
            if (dvm_op_N_GETENV(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_SETENV_NULL:
            if (dvm_op_N_SETENV_NULL(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_HEX_DECODE:
            if (dvm_op_N_HEX_DECODE(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_ZERO_MEM:
            if (dvm_op_N_ZERO_MEM(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_SCATTER_INIT:
            if (dvm_op_N_SCATTER_INIT(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_COPY_MEM:
            if (dvm_op_N_COPY_MEM(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_XOR_REPEAT:
            if (dvm_op_N_XOR_REPEAT(vm, ip) != 0)
                return -1;
            break;
        case DVM_N_XOR_CONST:
            if (dvm_op_N_XOR_CONST(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: CALL / RET (separate return stack) */
        case DVM_CALL:
            if (dvm_op_CALL(vm, ip) != 0)
                return -1;
            break;
        case DVM_RET:
            if (dvm_op_RET(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: native call via trampoline */
        case DVM_N_CALL_PTR:
            if (dvm_op_N_CALL_PTR(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: div / mod (with zero check) */
        case DVM_DIV:
            if (dvm_op_DIV(vm, ip) != 0)
                return -1;
            break;
        case DVM_MOD:
            if (dvm_op_MOD(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: unary ops */
        case DVM_NEG:
            if (dvm_op_NEG(vm, ip) != 0)
                return -1;
            break;
        case DVM_NOT:
            if (dvm_op_NOT(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: additional comparisons */
        case DVM_CMP_GT:
            if (dvm_op_CMP_GT(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMP_GE:
            if (dvm_op_CMP_GE(vm, ip) != 0)
                return -1;
            break;
        case DVM_CMP_NE:
            if (dvm_op_CMP_NE(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: PUSH_IMM16 */
        case DVM_PUSH_IMM16:
            if (dvm_op_PUSH_IMM16(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: 16-bit memory */
        case DVM_LOAD16:
            if (dvm_op_LOAD16(vm, ip) != 0)
                return -1;
            break;
        case DVM_STORE16:
            if (dvm_op_STORE16(vm, ip) != 0)
                return -1;
            break;

        /* ---- v2: ROT3 / PICK */
        case DVM_ROT3:
            if (dvm_op_ROT3(vm, ip) != 0)
                return -1;
            break;
        case DVM_PICK:
            if (dvm_op_PICK(vm, ip) != 0)
                return -1;
            break;

#ifdef DVM_TIER2_FAULT_OPS
        /* ---- Tier-2 exception-frame fault opcodes (SS3.2) */
        case DVM_FAULT_RAISE:
            if (dvm_op_FAULT_RAISE(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_RAISE_RECORD:
            if (dvm_op_FAULT_RAISE_RECORD(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_BEGIN_TRY:
            if (dvm_op_FAULT_BEGIN_TRY(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_END_TRY:
            if (dvm_op_FAULT_END_TRY(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_HANDLER_DISPATCH:
            if (dvm_op_FAULT_HANDLER_DISPATCH(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_CONTINUE:
            if (dvm_op_FAULT_CONTINUE(vm, ip) != 0)
                return -1;
            break;
        case DVM_FAULT_RETHROW:
            if (dvm_op_FAULT_RETHROW(vm, ip) != 0)
                return -1;
            break;
        case DVM_CLEANUP_PUSH:
            if (dvm_op_CLEANUP_PUSH(vm, ip) != 0)
                return -1;
            break;
        case DVM_CLEANUP_POP:
            if (dvm_op_CLEANUP_POP(vm, ip) != 0)
                return -1;
            break;
        case DVM_CLEANUP_POP_QUIET:
            if (dvm_op_CLEANUP_POP_QUIET(vm, ip) != 0)
                return -1;
            break;
#endif /* DVM_TIER2_FAULT_OPS */

        /* ---- native x64 call-out (lifter `call_import`) */
        case DVM_CALL_IMPORT:
            if (dvm_op_CALL_IMPORT(vm, ip) != 0)
                return -1;
            break;

#ifdef DVM_SHUFFLED
        /* ---- decoy canonical IDs 0x80..0x90 */
        case DVM_DECOY_0:
            if (dvm_op_DECOY_0(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_1:
            if (dvm_op_DECOY_1(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_2:
            if (dvm_op_DECOY_2(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_3:
            if (dvm_op_DECOY_3(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_4:
            if (dvm_op_DECOY_4(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_5:
            if (dvm_op_DECOY_5(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_6:
            if (dvm_op_DECOY_6(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_7:
            if (dvm_op_DECOY_7(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_8:
            if (dvm_op_DECOY_8(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_9:
            if (dvm_op_DECOY_9(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_10:
            if (dvm_op_DECOY_10(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_11:
            if (dvm_op_DECOY_11(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_12:
            if (dvm_op_DECOY_12(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_13:
            if (dvm_op_DECOY_13(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_14:
            if (dvm_op_DECOY_14(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_15:
            if (dvm_op_DECOY_15(vm, ip) != 0)
                return -1;
            break;
        case DVM_DECOY_16:
            if (dvm_op_DECOY_16(vm, ip) != 0)
                return -1;
            break;
#endif /* DVM_SHUFFLED */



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
    /* The flat context executes plaintext -- there is no envelope key for
     * the environment word to fold into. The measurement still happens at
     * every VM entry, so a nonzero environment feeds the monitor's ordinary
     * low-signal scoring here exactly as in the sealed paths. */
#ifdef LETHE_TAMPER_VM_GATE
    /* The gate first: it waits out a monitor that is only starved by load, so
     * the measurement below never folds a transient stale heartbeat into the
     * keys (that would crash a clean process on a busy machine). */
    tamperguard_vm_gate();
#endif
    vm->env_word = antidbg_env_word();
    if (vm->env_word != 0)
        (void)tamperguard_suspicion_add(DVM_ENV_SUSPICION_WEIGHT);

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
    /* Decision 5: the environment is measured once per VM entry, before the
     * first key derivation of the run (the program-header validation read
     * below is one). Entry proceeds identically whatever the value is --
     * there is no abort branch; the folded keys are the enforcement. The
     * nonzero case still feeds the monitor's ordinary low-signal scoring so
     * the worker's escalation sees it. */
#ifdef LETHE_TAMPER_VM_GATE
    /* The gate first: it waits out a monitor that is only starved by load, so
     * the measurement below never folds a transient stale heartbeat into the
     * keys (that would crash a clean process on a busy machine). */
    tamperguard_vm_gate();
#endif
    vm->env_word = antidbg_env_word();
    if (vm->env_word != 0)
        (void)tamperguard_suspicion_add(DVM_ENV_SUSPICION_WEIGHT);
    if (key_scatter_get(master_key) != 0) {
        orion_secure_wipe(master_key, sizeof(master_key));
        return -1;
    }
    status = dvm_page_cache_init(
        &vm->page_cache, envelope, envelope_size, master_key);
    orion_secure_wipe(master_key, sizeof(master_key));
    if (status != DVM_PAGE_OK)
        return -1;
    /* Every fault-in derivation of this run folds the measured word through
     * the cache copy -- the fault-in path reaches only the cache. */
    vm->page_cache.env_word = vm->env_word;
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

#ifdef DVM_BLOCK_RUNTIME
/* Open a 'DVSB' block envelope for execution: parse and authenticate the
 * header and block table, verify the descriptor-authenticated identity,
 * precompute the path-independent ciphertext chain table, and arm the
 * per-run tape register at zero.  A block plaintext IS the code region: the
 * format's canonical geometry covers [0, plaintext_size) with code offsets
 * only, there is no [u16 data][code] container to validate or skip (the
 * seal-side construction enforces data_size == 0). */
static int dvm_prepare_blocks(DaedalusVM *vm,
                              const uint8_t *envelope,
                              uint32_t envelope_size,
                              const uint8_t expected_program_id[16])
{
    uint8_t master_key[DVM_BLOCK_MASTER_KEY_SIZE];
    DvmBlockStatus status;

    dvm_state_wipe(vm);
    if (!envelope || !expected_program_id ||
        envelope_size < DVM_BLOCK_HEADER_SIZE)
        return -1;
    /* Decision 5: the environment is measured once per VM entry, before any
     * key derivation of the run. Entry proceeds identically whatever the
     * value is -- there is no abort branch; the folded keys are the
     * enforcement. The nonzero case still feeds the monitor's ordinary
     * low-signal scoring so the worker's escalation sees it. */
#ifdef LETHE_TAMPER_VM_GATE
    /* The gate first: it waits out a monitor that is only starved by load, so
     * the measurement below never folds a transient stale heartbeat into the
     * keys (that would crash a clean process on a busy machine). */
    tamperguard_vm_gate();
#endif
    vm->env_word = antidbg_env_word();
    if (vm->env_word != 0)
        (void)tamperguard_suspicion_add(DVM_ENV_SUSPICION_WEIGHT);
    if (key_scatter_get(master_key) != 0) {
        orion_secure_wipe(master_key, sizeof(master_key));
        return -1;
    }
    status = dvm_block_cache_init(
        &vm->block_cache, envelope, envelope_size, master_key);
    orion_secure_wipe(master_key, sizeof(master_key));
    if (status != DVM_BLOCK_OK)
        return -1;
    /* Every fault-in derivation of this run folds the measured word through
     * the cache copy -- the fault-in path reaches only the cache. */
    vm->block_cache.env_word = vm->env_word;
    if (!dvm_identity_equal(
            vm->block_cache.view.program_id, expected_program_id)) {
        dvm_block_cache_wipe(&vm->block_cache);
        return -1;
    }
    if (dvm_block_precompute_chain(&vm->block_cache) != 0) {
        dvm_block_cache_wipe(&vm->block_cache);
        return -1;
    }
    vm->code = NULL;
    vm->code_size = vm->block_cache.view.plaintext_size;
    vm->data = NULL;
    vm->data_size = 0;
    vm->blocks = 1;
    vm->tape = 0;
#ifdef DVM_ROLLING
    vm->rolling = 0;
#endif
#ifdef DVM_PAGED_RUNTIME
    vm->paged = 0;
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
    vm.context = DVM_CONTEXT_STUB;     /* natives allowed, DVM_MAX_STEPS */
#ifdef DVM_SPINE
#ifdef DVM_ROLLING
    if (vm.rolling)                    /* rolling containers keep the loop */
        rc = dvm_run(&vm);
    else
#endif
        rc = dvm_spine_flat_stub(&vm);
#else
    rc = dvm_run(&vm);
#endif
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
    vm->context = DVM_CONTEXT_X64;     /* no natives, no step budget */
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

/* ---- guest fault presentation ------------------------------------------- */

/* A fault inside the interpreter is raised at an interpreter instruction with
 * interpreter registers. The bridge handler rewrites the dispatch's exception
 * record and CONTEXT to the guest's -- the address of the guest instruction,
 * the guest GPRs, arithmetic flags, XMM0-XMM15 and RSP -- so every handler
 * after it, filters (GetExceptionInformation), the unhandled-exception filter,
 * WER and second-chance debugging see the fault as the native function would
 * have raised it. Vectored exception handlers run before any frame handler and
 * still see the interpreter.
 *
 * CONTEXT.MxCsr needs no rewriting: the interpreter never touches MXCSR, so
 * the value the CPU captured is already the guest's. For an unmasked SSE
 * exception raised by an f64 opcode that is the faulting instruction's MXCSR
 * with its status flag set, exactly as natively, and a handler that masks the
 * exception in the CONTEXT and continues gets the instruction retried.
 *
 * The arithmetic flags in CONTEXT.EFlags are NOT guaranteed to be the native
 * ones. They are rebuilt from the flag locals, and the lifter stores a flag
 * only when a later guest instruction reads it, so a flag that is dead at the
 * faulting instruction holds whatever an earlier instruction left there; AF
 * is not modeled at all. That is safe: lifted code cannot read a dead flag,
 * flags are undefined across an unwind by ABI, and the continue handler
 * compares against the same locals, so a retry is self-consistent.
 *
 * The interpreter values it replaces are kept in a slot keyed by thread and
 * CONTEXT record. A handler that resumes execution sends the same CONTEXT
 * through the vectored continue chain, where dvm_x64_continue_handler_impl
 * puts the interpreter back so the guest access is retried, as the CPU would.
 * The slot is dropped there or on the unwind pass. With no free slot, or no
 * continue handler, the fault is left as the interpreter raised it. */
#define DVM_X64_FAULT_SLOTS 32u

enum { DVM_SLOT_FREE = 0, DVM_SLOT_FILLING = 1, DVM_SLOT_PUBLISHED = 2 };

typedef struct DvmX64FaultSlot {
    volatile LONG     state;
    DWORD             thread;
    PCONTEXT          context;
    DaedalusVM       *vm;
    PVOID             exception_address;
    DWORD64           gpr[DVM_X64_GPR_COUNT];
    DWORD64           rip;
    DWORD             eflags;
    uint64_t          xmm[DVM_X64_XMM_QWORDS];   /* XMM0..XMM15, low qword first */
} DvmX64FaultSlot;

typedef char DvmContextGprOrderGuard[
    FIELD_OFFSET(CONTEXT, R15) - FIELD_OFFSET(CONTEXT, Rax) == 15 * 8 ? 1 : -1];
typedef char DvmContextXmmOrderGuard[
    FIELD_OFFSET(CONTEXT, Xmm15) - FIELD_OFFSET(CONTEXT, Xmm0) == 15 * 16 ? 1 : -1];

static DvmX64FaultSlot g_dvm_fault_slots[DVM_X64_FAULT_SLOTS];
static PVOID volatile  g_dvm_continue_handle;
/* 0 = none, 1 = being changed, 2 = registered */
static volatile LONG   g_dvm_continue_state;

static int dvm_x64_continue_handler_ready(void)
{
    PVOID handle;
    if (g_dvm_continue_state == 2)
        return 1;
    if (InterlockedCompareExchange(&g_dvm_continue_state, 1, 0) != 0)
        return 0;
    /* First in the chain: the interpreter must be restored before any other
     * continue handler can stop the chain with CONTINUE_EXECUTION. */
    handle = AddVectoredContinueHandler(1, daedalus_x64_continue_handler);
    InterlockedExchangePointer(&g_dvm_continue_handle, handle);
    InterlockedExchange(&g_dvm_continue_state, handle ? 2 : 0);
    return handle != NULL;
}

static void dvm_x64_fault_slot_release(DvmX64FaultSlot *slot)
{
    dvm_x64_wipe_bytes((uint8_t *)slot + sizeof(slot->state),
                       sizeof(*slot) - sizeof(slot->state));
    InterlockedExchange(&slot->state, DVM_SLOT_FREE);
}

static DvmX64FaultSlot *dvm_x64_fault_slot_for_context(const CONTEXT *context)
{
    DWORD thread = GetCurrentThreadId();
    uint32_t i;
    for (i = 0; i < DVM_X64_FAULT_SLOTS; i++) {
        DvmX64FaultSlot *slot = &g_dvm_fault_slots[i];
        if (slot->state == DVM_SLOT_PUBLISHED && slot->thread == thread &&
                slot->context == context)
            return slot;
    }
    return NULL;
}

static void dvm_x64_fault_release_vm(const DaedalusVM *vm)
{
    DWORD thread = GetCurrentThreadId();
    uint32_t i;
    if (!vm)
        return;
    for (i = 0; i < DVM_X64_FAULT_SLOTS; i++) {
        DvmX64FaultSlot *slot = &g_dvm_fault_slots[i];
        if (slot->state == DVM_SLOT_PUBLISHED && slot->thread == thread &&
                slot->vm == vm)
            dvm_x64_fault_slot_release(slot);
    }
}

static uint64_t dvm_x64_guest_rip(const DaedalusVM *vm)
{
    return dvm_x64_local_read(vm, DVM_X64_LOCAL_IMAGE_BASE) +
           dvm_x64_local_read(vm, DVM_X64_LOCAL_GUEST_RIP);
}

static uint32_t dvm_x64_guest_flags(const DaedalusVM *vm)
{
    static const struct { uint32_t local; uint64_t bit; } flag_map[5] = {
        { DVM_X64_LOCAL_CF, DVM_X64_RFLAGS_CF },
        { DVM_X64_LOCAL_PF, DVM_X64_RFLAGS_PF },
        { DVM_X64_LOCAL_ZF, DVM_X64_RFLAGS_ZF },
        { DVM_X64_LOCAL_SF, DVM_X64_RFLAGS_SF },
        { DVM_X64_LOCAL_OF, DVM_X64_RFLAGS_OF },
    };
    uint32_t flags = 0, i;
    for (i = 0; i < 5u; i++)
        if (vm->locals[flag_map[i].local] & 1u)
            flags |= (uint32_t)flag_map[i].bit;
    return flags;
}

static uint64_t dvm_x64_guest_xmm(const DaedalusVM *vm, uint32_t reg, uint32_t lane)
{
    return dvm_x64_local_read(
        vm, DVM_X64_LOCAL_XMM_BASE + reg * DVM_X64_XMM_STRIDE + lane * 8u);
}

static void dvm_x64_guest_to_context(const DaedalusVM *vm, CONTEXT *context)
{
    DWORD64 *gpr = &context->Rax;
    M128A *xmm = &context->Xmm0;
    uint32_t i;
    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        gpr[i] = dvm_x64_local_read(vm, i * 8u);
    context->Rip = dvm_x64_guest_rip(vm);
    context->EFlags = (context->EFlags & ~(DWORD)DVM_X64_RFLAGS_MASK) |
                      dvm_x64_guest_flags(vm);
    for (i = 0; i < DVM_X64_XMM_COUNT; i++) {
        xmm[i].Low = dvm_x64_guest_xmm(vm, i, 0);
        xmm[i].High = (LONGLONG)dvm_x64_guest_xmm(vm, i, 1);
    }
}

static int dvm_x64_context_is_guest(const DaedalusVM *vm, const CONTEXT *context)
{
    const DWORD64 *gpr = &context->Rax;
    const M128A *xmm = &context->Xmm0;
    uint32_t i;
    if (context->Rip != dvm_x64_guest_rip(vm) ||
            (context->EFlags & (DWORD)DVM_X64_RFLAGS_MASK) != dvm_x64_guest_flags(vm))
        return 0;
    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        if (gpr[i] != dvm_x64_local_read(vm, i * 8u))
            return 0;
    for (i = 0; i < DVM_X64_XMM_COUNT; i++)
        if (xmm[i].Low != dvm_x64_guest_xmm(vm, i, 0) ||
                (uint64_t)xmm[i].High != dvm_x64_guest_xmm(vm, i, 1))
            return 0;
    return 1;
}

static void dvm_x64_present_guest_fault(EXCEPTION_RECORD *record,
                                        CONTEXT *context, DaedalusVM *vm)
{
    DvmX64FaultSlot *slot = NULL;
    const DWORD64 *gpr;
    const M128A *xmm;
    uint32_t i;

    if (!context || (context->ContextFlags & CONTEXT_FULL) != CONTEXT_FULL)
        return;
    if (!dvm_x64_continue_handler_ready())
        return;
    for (i = 0; i < DVM_X64_FAULT_SLOTS && !slot; i++)
        if (InterlockedCompareExchange(&g_dvm_fault_slots[i].state,
                                       DVM_SLOT_FILLING, DVM_SLOT_FREE) == DVM_SLOT_FREE)
            slot = &g_dvm_fault_slots[i];
    if (!slot)
        return;
    gpr = &context->Rax;
    xmm = &context->Xmm0;
    for (i = 0; i < DVM_X64_GPR_COUNT; i++)
        slot->gpr[i] = gpr[i];
    for (i = 0; i < DVM_X64_XMM_COUNT; i++) {
        slot->xmm[2u * i] = xmm[i].Low;
        slot->xmm[2u * i + 1u] = (uint64_t)xmm[i].High;
    }
    slot->rip = context->Rip;
    slot->eflags = context->EFlags;
    slot->exception_address = record->ExceptionAddress;
    slot->thread = GetCurrentThreadId();
    slot->context = context;
    slot->vm = vm;
    InterlockedExchange(&slot->state, DVM_SLOT_PUBLISHED);

    record->ExceptionAddress = (PVOID)(uintptr_t)dvm_x64_guest_rip(vm);
    dvm_x64_guest_to_context(vm, context);
}

/* Vectored continue handler: a handler resumed a fault that was presented as
 * the guest's. Unchanged guest state: restore the interpreter, which retries
 * the access. A new RIP: the handler redirected execution away from the
 * function, as it could natively; the VM is abandoned. The guest RIP with
 * changed registers cannot be honored mid-instruction: fail fast. */
long dvm_x64_continue_handler_impl(struct _EXCEPTION_POINTERS *pointers)
{
    DvmX64FaultSlot *slot;
    CONTEXT *context;
    DaedalusVM *vm;
    DWORD64 *gpr;
    M128A *xmm;
    uint32_t i;

    if (!pointers || !pointers->ContextRecord || !pointers->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    context = pointers->ContextRecord;
    slot = dvm_x64_fault_slot_for_context(context);
    if (!slot)
        return EXCEPTION_CONTINUE_SEARCH;
    vm = slot->vm;
    if (dvm_x64_context_is_guest(vm, context)) {
        gpr = &context->Rax;
        xmm = &context->Xmm0;
        for (i = 0; i < DVM_X64_GPR_COUNT; i++)
            gpr[i] = slot->gpr[i];
        for (i = 0; i < DVM_X64_XMM_COUNT; i++) {
            xmm[i].Low = slot->xmm[2u * i];
            xmm[i].High = (LONGLONG)slot->xmm[2u * i + 1u];
        }
        context->Rip = slot->rip;
        context->EFlags = slot->eflags;
        pointers->ExceptionRecord->ExceptionAddress = slot->exception_address;
        dvm_x64_fault_slot_release(slot);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (context->Rip == dvm_x64_guest_rip(vm))
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    dvm_x64_fault_slot_release(slot);
    dvm_x64_abandon(vm);
    return EXCEPTION_CONTINUE_SEARCH;
}

void daedalus_x64_fault_shutdown(void)
{
    PVOID handle;
    uint32_t i;
    if (InterlockedCompareExchange(&g_dvm_continue_state, 1, 2) != 2)
        return;
    handle = InterlockedExchangePointer(&g_dvm_continue_handle, NULL);
    if (handle)
        RemoveVectoredContinueHandler(handle);
    for (i = 0; i < DVM_X64_FAULT_SLOTS; i++)
        if (g_dvm_fault_slots[i].state != DVM_SLOT_FREE)
            dvm_x64_fault_slot_release(&g_dvm_fault_slots[i]);
    InterlockedExchange(&g_dvm_continue_state, 0);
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
 * The exception record and CONTEXT are presented as the guest's as well (see
 * "guest fault presentation"). Unwind pass: wipe the abandoned VM. A
 * first-pass filter that continues execution resumes the interpreter at the
 * faulting access, i.e. retries the guest instruction, as the CPU would. */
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

    (void)dispatcher;
    if (!record || !establisher_frame)
        return ExceptionContinueSearch;
    x64 = *(DaedalusX64Context **)((uint8_t *)establisher_frame +
                                   DVM_X64_GUARD_CONTEXT_OFFSET);
    if (!x64)
        return ExceptionContinueSearch;
    vm = (DaedalusVM *)(uintptr_t)x64->vm_state;
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        dvm_x64_fault_release_vm(vm);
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
    slots[8] = dvm_x64_guest_rip(vm);
    slots[11] = dvm_x64_local_read(vm, DVM_X64_RSP * 8u);
    dvm_x64_present_guest_fault(record, context, vm);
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

#ifdef LETHE_TAMPER_VM_GATE
#include "tamperguard.h"   /* tamperguard_vm_gate                              */
#include "failclosed.h"    /* lethe_await_fail_closed_termination              */
#endif

/* A failed lifted call makes the generated shim fast-fail. If ANY detector is
 * already ending the process (its first step revokes the key, which is why this
 * call failed), wait for that instead, so the exit code is the detection's.
 * The flag is the shared one: the tamper monitor, the memory guard and the
 * startup anti-debug exit all raise it. */
static int dvm_exec_result(int rc, uint64_t env_word)
{
#ifdef LETHE_TAMPER_VM_GATE
    if (rc != 0) {
        lethe_await_fail_closed_termination();
        /* The entry measured a nonzero environment, so the folded keys were
         * wrong and this failure is the detection itself (Decision 5). End it
         * as one: exit 13 with a reason, not the shim's 0xC0000409. This adds
         * no branch to patch: the keys are already wrong either way. */
        if (env_word != 0)
            lethe_fail_closed("virtualized call under a measured debugger",
                              LETHE_FC_NORMAL);
    }
#else
    (void)env_word;
#endif
    return rc;
}

static int dvm_x64_run(DaedalusVM *vm, DaedalusX64Context *context,
                       const uint8_t *image_base)
{
    uint64_t saved_vm_state;
    int rc;

#ifdef LETHE_TAMPER_VM_GATE
    /* Entry only, not per instruction: with --tamper-monitor, a stopped or
       starved monitor fails closed here (tamperguard.c, HEARTBEAT). */
    tamperguard_vm_gate();
#endif
    dvm_x64_import(vm, context, image_base);
    /* Published only while the VM runs (the bridge's exception handler reads
       it); restored afterwards so a failed run leaves the context untouched. */
    saved_vm_state = context->vm_state;
    context->vm_state = (uint64_t)(uintptr_t)vm;
#if defined(DVM_SPINE) && defined(DVM_BLOCK_RUNTIME)
    if (vm->blocks)
        rc = dvm_spine_blocks(vm);
    else
#endif
        rc = dvm_run(vm);
    if (rc == DVM_X64_HALT_DIVIDE_BY_ZERO || rc == DVM_X64_HALT_INTEGER_OVERFLOW) {
        /* The guest's #DE, raised while the VM is still published so the
           bridge presents it at the guest division. Returning means a handler
           resumed it: the unchanged division would only fault again, and the
           continue handler fails fast on changed registers, so abort. */
        RaiseException(rc == DVM_X64_HALT_DIVIDE_BY_ZERO
                           ? EXCEPTION_INT_DIVIDE_BY_ZERO : EXCEPTION_INT_OVERFLOW,
                       0, 0, NULL);
        rc = DVM_X64_HALT_ABORT;
    }
    context->vm_state = saved_vm_state;
    if (rc == 0)
        dvm_x64_export(vm, context);
    return rc;
}

int daedalus_vm_exec_x64(const uint8_t *program, uint32_t program_size,
                         DaedalusX64Context *context,
                         const uint8_t *image_base)
{
    DaedalusVM vm;
    int rc;
    uint64_t env = 0;

    if (!context || !image_base)
        return -1;
    if (dvm_prepare(&vm, program, program_size, NULL, 0) != 0) {
        env = vm.env_word;
        dvm_state_wipe(&vm);
        return dvm_exec_result(-1, env);
    }
    rc = dvm_x64_run(&vm, context, image_base);
    env = vm.env_word;
    dvm_state_wipe(&vm);
    return dvm_exec_result(rc, env);
}

#ifdef DVM_PAGED_RUNTIME
int daedalus_vm_exec_x64_paged(const uint8_t *envelope,
                               uint32_t envelope_size,
                               const uint8_t expected_program_id[16],
                               DaedalusX64Context *context,
                               const uint8_t *image_base)
{
    DaedalusVM vm;
    int rc;
    uint64_t env = 0;

    if (!context || !image_base)
        return -1;
    if (dvm_prepare_paged(
            &vm, envelope, envelope_size, expected_program_id) != 0) {
        env = vm.env_word;
        dvm_state_wipe(&vm);
        return dvm_exec_result(-1, env);
    }
    rc = dvm_x64_run(&vm, context, image_base);
    env = vm.env_word;
    dvm_state_wipe(&vm);
    return dvm_exec_result(rc, env);
}
#endif

#ifdef DVM_BLOCK_RUNTIME
int daedalus_vm_exec_x64_blocks(const uint8_t *envelope,
                                uint32_t envelope_size,
                                const uint8_t expected_program_id[16],
                                DaedalusX64Context *context,
                                const uint8_t *image_base)
{
    DaedalusVM vm;
    int rc;
    uint64_t env = 0;

    if (!context || !image_base)
        return -1;
    if (dvm_prepare_blocks(
            &vm, envelope, envelope_size, expected_program_id) != 0) {
        env = vm.env_word;
        dvm_state_wipe(&vm);
        return dvm_exec_result(-1, env);
    }
    rc = dvm_x64_run(&vm, context, image_base);
    env = vm.env_word;
    dvm_state_wipe(&vm);
    return dvm_exec_result(rc, env);
}
#endif
