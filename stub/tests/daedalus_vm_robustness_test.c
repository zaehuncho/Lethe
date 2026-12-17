/*
 * daedalus_vm_robustness_test.c -- interpreter robustness vectors for
 * tests/test_daedalus_vm_robustness.py (red-team RT-42, RT-43, RT-56, RT-21
 * part 2, RT-57).
 *
 * Runs canonical (unshuffled) bytecode through the two public entry points and
 * reports what each run did, so the Python side can compare it with the
 * reference VM:
 *
 *   daedalus_vm_robustness_test <cases.bin>
 *     cases.bin: { u32 entry, u32 timeout_ms, u32 len, u8 program[len] }*
 *       entry 0: daedalus_vm_exec(program, len, {&probe, 0x2222}, 2)
 *                (DVM_CONTEXT_STUB)
 *       entry 1: daedalus_vm_exec_x64(program, len, &context, image_base)
 *                with context.gpr[RCX] = &probe (DVM_CONTEXT_X64)
 *
 * One line per case:
 *   <idx> RC <int> PROBE <0|1> CALLS <n>
 *   <idx> HANG
 *   <idx> EXC <code>
 * PROBE is 1 when the 16-byte probe buffer still holds its fill pattern (no
 * native wrote it); CALLS counts daedalus_trampoline_call (n_call_ptr) calls.
 * Every case runs on its own thread under __try/__except with a wall-clock
 * timeout, so a crash or a hang is reported instead of killing the driver.
 *
 *   daedalus_vm_robustness_test --allowlist
 *     prints "<op> <stub> <x64>" for canonical opcodes 0..255: the
 *     interpreter's own dvm_opcode_allowed, compared with daedalus_ref.
 *
 * The interpreter is compiled into this file so the static allowlist is
 * reachable.
 */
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

#include "daedalus_vm.c"

#define PROBE_SIZE 16
#define PROBE_FILL 0xA5

static uint8_t g_probe[PROBE_SIZE];
static volatile LONG g_trampoline_calls;

/* N_CALL_PTR target: count the call, never jump anywhere. */
uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    InterlockedIncrement(&g_trampoline_calls);
    return 0x77;
}

typedef struct Job {
    uint32_t entry;
    const uint8_t *program;
    uint32_t size;
    int rc;
    int faulted;
    DWORD code;
} Job;

static int record_fault(EXCEPTION_POINTERS *pointers, Job *job)
{
    job->faulted = 1;
    job->code = pointers->ExceptionRecord->ExceptionCode;
    return EXCEPTION_EXECUTE_HANDLER;
}

static DWORD WINAPI worker(void *opaque)
{
    Job *job = (Job *)opaque;
    __try {
        if (job->entry == 0) {
            uint64_t args[2];
            args[0] = (uint64_t)(uintptr_t)g_probe;
            args[1] = 0x2222;
            job->rc = daedalus_vm_exec(job->program, job->size, args, 2);
        } else {
            DaedalusX64Context context;
            uint32_t i;
            memset(&context, 0, sizeof(context));
            for (i = 0; i < DVM_X64_GPR_COUNT; ++i)
                context.gpr[i] = UINT64_C(0x1111111111111111) * (i + 1u);
            context.gpr[DVM_X64_RCX] = (uint64_t)(uintptr_t)g_probe;
            context.gpr[DVM_X64_RSP] = 0;
            context.rflags = UINT64_C(0x202);
            job->rc = daedalus_vm_exec_x64(
                job->program, job->size, &context,
                (const uint8_t *)(uintptr_t)UINT64_C(0x180000000));
        }
    } __except (record_fault(GetExceptionInformation(), job)) {
        job->rc = 0x7fffffff;
    }
    return 0;
}

static int probe_intact(void)
{
    int i;
    for (i = 0; i < PROBE_SIZE; ++i)
        if (g_probe[i] != PROBE_FILL)
            return 0;
    return 1;
}

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *buffer;
    if (!file)
        return NULL;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
            fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    buffer = (uint8_t *)malloc((size_t)length + 1u);
    if (!buffer || fread(buffer, 1, (size_t)length, file) != (size_t)length) {
        free(buffer);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *size = (size_t)length;
    return buffer;
}

int main(int argc, char **argv)
{
    size_t size = 0, offset = 0;
    uint8_t *raw;
    unsigned index = 0;

    if (argc != 2)
        return 2;
    if (strcmp(argv[1], "--allowlist") == 0) {
#ifdef DVM_CONTEXT_STUB
        unsigned op;
        for (op = 0; op < 256u; ++op)
            printf("%u %d %d\n", op,
                   dvm_opcode_allowed(DVM_CONTEXT_STUB, (uint8_t)op),
                   dvm_opcode_allowed(DVM_CONTEXT_X64, (uint8_t)op));
        return 0;
#else
        return 7;          /* an interpreter without per-context allowlists */
#endif
    }
    raw = read_file(argv[1], &size);
    if (!raw)
        return 3;
    while (size - offset >= 12u) {
        uint32_t header[3];
        HANDLE thread;
        Job job;
        memcpy(header, raw + offset, sizeof(header));
        offset += sizeof(header);
        if (header[2] > size - offset)
            return 4;
        memset(&job, 0, sizeof(job));
        job.entry = header[0];
        job.program = raw + offset;
        job.size = header[2];
        offset += header[2];
        memset(g_probe, PROBE_FILL, sizeof(g_probe));
        InterlockedExchange(&g_trampoline_calls, 0);

        thread = CreateThread(NULL, 1u << 20, worker, &job, 0, NULL);
        if (!thread)
            return 5;
        if (WaitForSingleObject(thread, header[1]) == WAIT_TIMEOUT) {
            /* A wedged interpreter thread: report and leave the process to
             * exit with it (TerminateThread would leak its stack anyway). */
            printf("%u HANG\n", index++);
            fflush(stdout);
            CloseHandle(thread);
            ExitProcess(0);
        }
        CloseHandle(thread);
        if (job.faulted)
            printf("%u EXC %08lX\n", index, job.code);
        else
            printf("%u RC %d PROBE %d CALLS %ld\n", index, job.rc,
                   probe_intact(), (long)g_trampoline_calls);
        fflush(stdout);
        ++index;
    }
    free(raw);
    return 0;
}
