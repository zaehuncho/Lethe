#define _CRT_SECURE_NO_WARNINGS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytecode_blocks.h"
#include "key_scatter.h"

/* Compiled with DVM_BLOCK_RUNTIME: pulls the interpreter source in, so the
 * harness can drive the internal prepare/run/wipe steps directly (the paged
 * test only needs the public entry; the block test also pins the per-entry
 * tape fold and the full-struct wipe, which are internals). */
#include "daedalus_vm.c"

typedef struct WorkerInput {
    const uint8_t *envelope;
    uint32_t envelope_size;
    const uint8_t *program_id;
    uint64_t expected_rax;
    volatile LONG *failed;
} WorkerInput;

uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    return 0;
}

/* Decision 5 harness seam: defining antidbg_env_word here overrides the
 * zero-returning alternatename fallback inside daedalus_vm.c, so the test
 * controls what the VM entry measures. The vectors are sealed for a clean
 * environment (word zero); a nonzero measurement must make the execution
 * fault closed with no branch anywhere. The suspicion shim records the
 * low-signal scoring feed. */
static uint64_t g_test_env_word = 0;
static uint32_t g_test_suspicion_calls = 0;
static uint32_t g_test_suspicion_weight = 0;

uint64_t antidbg_env_word(void)
{
    return g_test_env_word;
}

uint32_t tamperguard_suspicion_add(uint32_t weight)
{
    g_test_suspicion_calls++;
    g_test_suspicion_weight += weight;
    return g_test_suspicion_weight;
}

static int read_file(const char *path, uint8_t **out, size_t *out_size)
{
    FILE *file = NULL;
    long length;
    uint8_t *buffer;

    if (fopen_s(&file, path, "rb") != 0 || file == NULL)
        return 0;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return 0;
    }
    length = ftell(file);
    if (length <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }
    buffer = (uint8_t *)malloc((size_t)length);
    if (buffer == NULL) {
        fclose(file);
        return 0;
    }
    if (fread(buffer, 1, (size_t)length, file) != (size_t)length) {
        SecureZeroMemory(buffer, (size_t)length);
        free(buffer);
        fclose(file);
        return 0;
    }
    fclose(file);
    *out = buffer;
    *out_size = (size_t)length;
    return 1;
}

static int nibble(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, uint8_t *output, size_t output_size)
{
    size_t i;
    if (strlen(hex) != output_size * 2u)
        return 0;
    for (i = 0; i < output_size; ++i) {
        int high = nibble(hex[i * 2u]);
        int low = nibble(hex[i * 2u + 1u]);
        if (high < 0 || low < 0)
            return 0;
        output[i] = (uint8_t)((high << 4) | low);
    }
    return 1;
}

static uint32_t test_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* code_offset of the code_offset field of block record `index`. */
static uint32_t block_leader(const DvmBlockEnvelopeView *view, uint32_t index)
{
    return test_rd32(view->table + index * DVM_BLOCK_RECORD_SIZE);
}

/* Absolute blob offset of block record `index`'s ciphertext. */
static uint32_t block_ciphertext(const DvmBlockEnvelopeView *view, uint32_t index)
{
    return test_rd32(view->table + index * DVM_BLOCK_RECORD_SIZE + 8u);
}

static void fill_context(DaedalusX64Context *context)
{
    uint32_t i;
    memset(context, 0, sizeof(*context));
    for (i = 0; i < DVM_X64_GPR_COUNT; ++i)
        context->gpr[i] = UINT64_C(0x1111111111111111) * (i + 1u);
    context->rflags = UINT64_C(0x202);
}

static int expect_failure_unchanged(const uint8_t *envelope,
                                    uint32_t envelope_size,
                                    const uint8_t program_id[16])
{
    DaedalusX64Context context;
    DaedalusX64Context original;
    fill_context(&context);
    original = context;
    if (daedalus_vm_exec_x64_blocks(
            envelope, envelope_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 0;
    return memcmp(&context, &original, sizeof(context)) == 0;
}

static DWORD WINAPI execute_worker(void *opaque)
{
    WorkerInput *input = (WorkerInput *)opaque;
    uint32_t iteration;
    for (iteration = 0; iteration < 32u; ++iteration) {
        DaedalusX64Context context;
        fill_context(&context);
        if (daedalus_vm_exec_x64_blocks(
                input->envelope, input->envelope_size,
                input->program_id, &context,
                (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) != 0 ||
            context.gpr[0] != input->expected_rax) {
            InterlockedExchange(input->failed, 1);
            return 1;
        }
    }
    return 0;
}

/* Drive the internal steps the public entry wraps: prepare, run, inspect the
 * carried tape, then wipe and prove every byte of the VM -- block window,
 * chain table, tape -- is gone. */
static int internal_run_and_wipe(const uint8_t *envelope,
                                 uint32_t envelope_size,
                                 const uint8_t program_id[16],
                                 uint64_t expected_rax,
                                 const DvmBlockEnvelopeView *view)
{
    DaedalusVM vm;
    DaedalusX64Context context;
    uint64_t expected_tape = 0;
    uint32_t last_size;
    const uint8_t *flat;
    size_t i;

    if (dvm_prepare_blocks(&vm, envelope, envelope_size, program_id) != 0)
        return 30;
    if (!vm.blocks || vm.tape != 0 ||
        vm.code_size != view->plaintext_size)
        return 31;
    fill_context(&context);
    if (dvm_x64_run(&vm, &context,
                    (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) != 0 ||
        context.gpr[0] != expected_rax)
        return 32;
    /* The program enters blocks 0,1 (fall-through + loop), 2 (call), 1 again
     * (ret), 3 (jump): one tape fold per newly resident block. */
    expected_tape = dvm_block_tape_fold(expected_tape, 0u);
    expected_tape = dvm_block_tape_fold(expected_tape, 1u);
    expected_tape = dvm_block_tape_fold(expected_tape, 2u);
    expected_tape = dvm_block_tape_fold(expected_tape, 1u);
    expected_tape = dvm_block_tape_fold(expected_tape, 3u);
    if (vm.tape != expected_tape)
        return 33;
    /* Only the last-entered block stays decrypted: its plaintext is
     * "push_imm8 0; halt" and the rest of the window was evict-wiped. The
     * decrypted block holds the WIRE encoding, so the push operand byte is
     * the masked form 0 ^ DVM_OPMASK_IMM8 (daedalus_vm.c decodes it back to
     * zero at consumption; canonical harness masks are deterministic). */
    last_size = test_rd32(view->table +
                          (view->block_count - 1u) * DVM_BLOCK_RECORD_SIZE + 4u);
    flat = vm.block_cache.window;
    if (last_size != 3u || flat[0] != 0x02 ||
        flat[1] != (uint8_t)DVM_OPMASK_IMM8 || flat[2] != 0x00)
        return 34;
    for (i = last_size; i < last_size + 64u; ++i) {
        if (flat[i] != 0)
            return 35;
    }
    dvm_state_wipe(&vm);
    flat = (const uint8_t *)&vm;
    for (i = 0; i < sizeof(vm); ++i) {
        if (flat[i] != 0)
            return 36;
    }
    return 0;
}

/* Forcing vm.pc to a block leader before the run: the entered block faults in
 * and verifies its chain link like any entry, then executes to HALT. */
static int internal_forced_pc(const uint8_t *envelope,
                              uint32_t envelope_size,
                              const uint8_t program_id[16],
                              const DvmBlockEnvelopeView *view)
{
    DaedalusVM vm;
    DaedalusX64Context context;

    /* The last block is `push_imm8 0; halt`: a forced entry HALTs cleanly and
     * commits the imported frame untouched (local 0 was never written). */
    if (dvm_prepare_blocks(&vm, envelope, envelope_size, program_id) != 0)
        return 40;
    vm.pc = block_leader(view, view->block_count - 1u);
    fill_context(&context);
    if (dvm_x64_run(&vm, &context,
                    (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) != 0 ||
        context.gpr[0] != UINT64_C(0x1111111111111111))
        return 41;
    dvm_state_wipe(&vm);

    /* The call target's block ends in `ret`: forcing into it with an empty
     * return stack must fault, not misbehave. */
    if (dvm_prepare_blocks(&vm, envelope, envelope_size, program_id) != 0)
        return 42;
    vm.pc = block_leader(view, view->block_count - 2u);
    fill_context(&context);
    if (dvm_x64_run(&vm, &context,
                    (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 43;
    dvm_state_wipe(&vm);
    return 0;
}

/* The per-entry chain-link verification is the one check a corrupted chain
 * table trips that AEAD alone cannot: all ciphertext still authenticates, but
 * the recomputed link no longer reproduces the next table entry. */
static int internal_chain_tamper(const uint8_t *envelope,
                                 uint32_t envelope_size,
                                 const uint8_t program_id[16])
{
    DaedalusVM vm;
    DaedalusX64Context context;

    if (dvm_prepare_blocks(&vm, envelope, envelope_size, program_id) != 0)
        return 50;
    vm.block_cache.chain[2] ^= 1u;   /* expected-next-link for block 1 */
    fill_context(&context);
    if (dvm_x64_run(&vm, &context,
                    (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 51;
    dvm_state_wipe(&vm);

    if (dvm_prepare_blocks(&vm, envelope, envelope_size, program_id) != 0)
        return 52;
    vm.block_cache.chain_valid = 0;
    fill_context(&context);
    if (dvm_x64_run(&vm, &context,
                    (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 53;
    dvm_state_wipe(&vm);
    return 0;
}

/* Decision 5, VM level: the harness overrides antidbg_env_word, so entry
 * measures whatever the test plants. A nonzero word must fault the whole
 * execution closed -- preparation is identical (the metadata key carries no
 * environment word) and the first block's GCM open simply never
 * authenticates. There is no abort branch to observe; the imported frame is
 * left untouched exactly like every other failure. */
static int internal_env_key_fault(const uint8_t *envelope,
                                  uint32_t envelope_size,
                                  const uint8_t program_id[16],
                                  uint64_t expected_rax)
{
    DaedalusX64Context context;
    DaedalusX64Context original;
    uint32_t calls_before;

    fill_context(&context);
    original = context;
    calls_before = g_test_suspicion_calls;
    g_test_env_word = 1u;    /* the lone PEB.BeingDebugged bit suffices */
    if (daedalus_vm_exec_x64_blocks(
            envelope, envelope_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 60;
    if (memcmp(&context, &original, sizeof(context)) != 0)
        return 61;
    /* The measurement fed the monitor's low-signal scoring once, at the
     * documented weight -- the keys are the enforcement, this feed only
     * makes the escalation see it. */
    if (g_test_suspicion_calls != calls_before + 1u ||
        g_test_suspicion_weight != DVM_ENV_SUSPICION_WEIGHT)
        return 62;

    /* Any nonzero pattern folds identically: it is key material, not a
     * threshold comparison. */
    fill_context(&context);
    original = context;
    g_test_env_word = UINT64_C(0x9E3779B97F4A7C15);
    if (daedalus_vm_exec_x64_blocks(
            envelope, envelope_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) == 0)
        return 63;
    if (memcmp(&context, &original, sizeof(context)) != 0)
        return 64;

    /* A clean measurement executes the same bytes to the expected answer:
     * nothing about the faulted entries persisted. */
    g_test_env_word = 0;
    fill_context(&context);
    if (daedalus_vm_exec_x64_blocks(
            envelope, envelope_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) != 0 ||
        context.gpr[0] != expected_rax)
        return 65;
    return 0;
}

static int run_tests(uint8_t *envelope, uint32_t envelope_size,
                     const uint8_t key[32], const uint8_t program_id[16],
                     uint64_t expected_rax)
{
    uint8_t key_copy[32];
    uint8_t wrong_key[32];
    uint8_t wrong_id[16];
    uint8_t *changed;
    DvmBlockEnvelopeView view;
    DaedalusX64Context context;
    WorkerInput input;
    HANDLE workers[4];
    volatile LONG failed = 0;
    uint32_t i;
    int internal;

    if (dvm_block_envelope_parse(envelope, envelope_size, &view) !=
            DVM_BLOCK_OK ||
        view.block_count < 3u ||
        memcmp(view.program_id, program_id, sizeof(wrong_id)) != 0)
        return 10;

    memcpy(wrong_key, key, sizeof(wrong_key));
    wrong_key[0] ^= 0x80u;
    if (key_scatter_init(wrong_key) != 0 ||
        !expect_failure_unchanged(envelope, envelope_size, program_id))
        return 11;
    key_scatter_destroy();

    memcpy(key_copy, key, sizeof(key_copy));
    if (key_scatter_init(key_copy) != 0)
        return 12;
    fill_context(&context);
    if (daedalus_vm_exec_x64_blocks(
            envelope, envelope_size, program_id, &context,
            (const uint8_t *)(uintptr_t)UINT64_C(0x180000000)) != 0 ||
        context.gpr[0] != expected_rax)
        return 13;

    memcpy(wrong_id, program_id, sizeof(wrong_id));
    wrong_id[0] ^= 1u;
    if (!expect_failure_unchanged(envelope, envelope_size, wrong_id))
        return 14;
    if (!expect_failure_unchanged(envelope, envelope_size - 1u, program_id))
        return 15;

    changed = (uint8_t *)malloc(envelope_size);
    if (changed == NULL)
        return 16;
    memcpy(changed, envelope, envelope_size);
    changed[24] ^= 1u;
    if (!expect_failure_unchanged(changed, envelope_size, program_id))
        return 17;
    memcpy(changed, envelope, envelope_size);
    changed[view.table_offset + 8u] ^= 1u;
    if (!expect_failure_unchanged(changed, envelope_size, program_id))
        return 18;
    /* Executed-block ciphertext: faults at the AEAD open, never a wrong
     * answer. */
    memcpy(changed, envelope, envelope_size);
    changed[block_ciphertext(&view, 1u)] ^= 1u;
    if (!expect_failure_unchanged(changed, envelope_size, program_id))
        return 19;
    SecureZeroMemory(changed, envelope_size);
    free(changed);

    internal = internal_run_and_wipe(
        envelope, envelope_size, program_id, expected_rax, &view);
    if (internal != 0)
        return internal;
    internal = internal_forced_pc(
        envelope, envelope_size, program_id, &view);
    if (internal != 0)
        return internal;
    internal = internal_chain_tamper(
        envelope, envelope_size, program_id);
    if (internal != 0)
        return internal;
    internal = internal_env_key_fault(
        envelope, envelope_size, program_id, expected_rax);
    if (internal != 0)
        return internal;

    input.envelope = envelope;
    input.envelope_size = envelope_size;
    input.program_id = program_id;
    input.expected_rax = expected_rax;
    input.failed = &failed;
    for (i = 0; i < 4u; ++i) {
        workers[i] = CreateThread(NULL, 0, execute_worker, &input, 0, NULL);
        if (workers[i] == NULL)
            return 20;
    }
    if (WaitForMultipleObjects(4u, workers, TRUE, 30000u) != WAIT_OBJECT_0)
        return 21;
    for (i = 0; i < 4u; ++i)
        CloseHandle(workers[i]);
    key_scatter_destroy();
    return failed == 0 ? 0 : 22;
}

int main(int argc, char **argv)
{
    uint8_t *envelope = NULL;
    size_t envelope_size = 0;
    uint8_t key[32];
    uint8_t program_id[16];
    uint64_t expected_rax;
    int result;

    if (argc != 5 || !decode_hex(argv[2], key, sizeof(key)) ||
        !decode_hex(argv[3], program_id, sizeof(program_id)) ||
        sscanf_s(argv[4], "%llx", &expected_rax) != 1 ||
        !read_file(argv[1], &envelope, &envelope_size) ||
        envelope_size > UINT32_MAX)
        return 2;
    result = run_tests(
        envelope, (uint32_t)envelope_size, key, program_id, expected_rax);
    key_scatter_destroy();
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(program_id, sizeof(program_id));
    SecureZeroMemory(envelope, envelope_size);
    free(envelope);
    if (result != 0)
        fprintf(stderr, "block VM native test failed: %d\n", result);
    else
        puts("block VM cross-block execution and tamper vectors: PASS");
    return result;
}
