#define _CRT_SECURE_NO_WARNINGS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "antidebug.h"
#include "bytecode_blocks.h"
#include "key_scatter.h"

/* Decision 5 behavioral proof (docs/VM_REDESIGN.md): unlike the unit
 * harnesses -- which compile daedalus_vm.c with the zero-returning
 * alternatename measurement -- this executable links the REAL antidebug.c.
 * The parent process proves the clean control: an unmanipulated process
 * measures a zero environment word and the virtualized program executes to
 * its expected answer. It then spawns itself as a child; the child writes
 * its own PEB.BeingDebugged byte before touching the VM, so the genuine
 * measurement at VM entry is nonzero, every block key is wrong, and the
 * execution faults closed -- with no abort branch anywhere in the path.
 * The child exits 0 only when that fault happens exactly as specified. */
#include "daedalus_vm.c"

uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    return 0;
}

/* Link debris of the real modules: antidebug.c/tamperguard.c carry the
 * production runtime battery, which references the pack-info global, the
 * hardware-breakpoint probe thread and the memguard worker. None of it is
 * reachable from antidbg_env_word -- the only entry this harness exercises
 * -- so inert definitions satisfy the linker without dragging the production
 * runtime into a unit executable. */
volatile PackInfo g_packinfo;

DWORD WINAPI antidbg_hwbp_probe_thread(LPVOID param)
{
    (void)param;
    return 0;
}

void memguard_shutdown(void)
{
}

int memguard_verify_active_pages(void)
{
    return 1;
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

static void fill_context(DaedalusX64Context *context)
{
    uint32_t i;
    memset(context, 0, sizeof(*context));
    for (i = 0; i < DVM_X64_GPR_COUNT; ++i)
        context->gpr[i] = UINT64_C(0x1111111111111111) * (i + 1u);
    context->rflags = UINT64_C(0x202);
}

/* The measurement byte the child dirties: PEB.BeingDebugged at +0x002, the
 * exact byte antidebug.c's check_being_debugged reads. */
#define PEB_BEINGDEBUGGED_BYTE 0x002u

static uint8_t *own_peb(void)
{
    return (uint8_t *)(uintptr_t)__readgsqword(0x60);
}

typedef struct VectorArgs {
    const char *envelope_path;
    uint8_t key[32];
    uint8_t program_id[16];
    uint64_t expected_rax;
} VectorArgs;

/* One execution of the vector under whatever environment the process
 * currently presents. Returns 0 when the VM ran to the expected answer, 1
 * when it faulted closed with the imported frame untouched, and -1 for any
 * deviation from those two specified outcomes. */
static int execute_once(const VectorArgs *args, uint64_t *out_rax)
{
    uint8_t key_copy[32];
    uint8_t *envelope = NULL;
    size_t envelope_size = 0;
    DaedalusX64Context context;
    DaedalusX64Context original;
    int result;
    int ran;

    if (!read_file(args->envelope_path, &envelope, &envelope_size) ||
        envelope_size == 0 || envelope_size > UINT32_MAX)
        return -1;
    memcpy(key_copy, args->key, sizeof(key_copy));
    if (key_scatter_init(key_copy) != 0) {
        SecureZeroMemory(envelope, envelope_size);
        free(envelope);
        return -1;
    }
    fill_context(&context);
    original = context;
    ran = daedalus_vm_exec_x64_blocks(
        envelope, (uint32_t)envelope_size, args->program_id, &context,
        (const uint8_t *)(uintptr_t)UINT64_C(0x180000000));
    key_scatter_destroy();
    if (ran == 0 && context.gpr[0] == args->expected_rax) {
        result = 0;
        if (out_rax != NULL)
            *out_rax = context.gpr[0];
    } else if (ran != 0 &&
               memcmp(&context, &original, sizeof(context)) == 0) {
        result = 1;   /* faulted closed, frame untouched: the specified failure */
    } else {
        result = -1;  /* wrong answer, partial commit, anything unspecified */
    }
    SecureZeroMemory(envelope, envelope_size);
    free(envelope);
    return result;
}

/* Child mode: dirty the PEB before any VM entry, prove the real measurement
 * sees it, prove the execution faults closed, then restore the byte. The
 * restoration matters even in a short-lived child: the proof is meaningless
 * if the process cannot run cleanly afterwards, so a final clean execution
 * must succeed in the same process. */
static int child_main(const VectorArgs *args)
{
    uint8_t *being_debugged = own_peb() + PEB_BEINGDEBUGGED_BYTE;
    uint8_t saved = *being_debugged;
    uint64_t word;
    int verdict = 20;

    *being_debugged = 1;
    word = antidbg_env_word();
    if ((word & ANTIDBG_ENV_PEB_BEING_DEBUGGED) == 0) {
        verdict = 21;               /* the real measurement missed the byte */
        goto out;
    }
    if (execute_once(args, NULL) != 1) {
        verdict = 22;               /* execution must fault closed, untouched */
        goto out;
    }
    *being_debugged = saved;
    if (execute_once(args, NULL) != 0) {
        verdict = 23;               /* clean again: same bytes must execute */
        goto out;
    }
    verdict = 0;
out:
    *being_debugged = saved;
    return verdict;
}

/* Parent mode: clean control in-process, then the dirty-child proof. */
static int parent_main(const VectorArgs *args, const char *self_path)
{
    char command[1024];
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    DWORD exit_code = 1;
    int ok = 0;

    /* Control: this process is not debugged, so the measurement is zero and
     * the identical bytes execute to the expected answer. If the harness
     * itself is ever run under a debugger this control fails -- correctly:
     * the pack is not meant to execute there either. */
    if (antidbg_env_word() != 0)
        return 10;
    if (execute_once(args, NULL) != 0)
        return 11;

    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    memset(&process, 0, sizeof(process));
    /* The child re-reads the vector arguments from its own argv; they are
     * public KAT material, nothing secret crosses the command line. */
    {
        char key_hex[65];
        char id_hex[33];
        char rax_hex[17];
        size_t i;
        for (i = 0; i < 32; ++i)
            _snprintf_s(key_hex + i * 2u, 3u, _TRUNCATE, "%02x", args->key[i]);
        for (i = 0; i < 16; ++i)
            _snprintf_s(id_hex + i * 2u, 3u, _TRUNCATE, "%02x", args->program_id[i]);
        _snprintf_s(rax_hex, sizeof(rax_hex), _TRUNCATE, "%llx",
                    (unsigned long long)args->expected_rax);
        if (_snprintf_s(command, sizeof(command), _TRUNCATE,
                        "\"%s\" --child \"%s\" %s %s %s",
                        self_path, args->envelope_path,
                        key_hex, id_hex, rax_hex) < 0)
            return 12;
    }
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL,
                        &startup, &process))
        return 13;
    if (WaitForSingleObject(process.hProcess, 30000u) != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 1u);
        ok = 14;
    } else if (!GetExitCodeProcess(process.hProcess, &exit_code)) {
        ok = 15;
    } else if (exit_code != 0) {
        ok = 16;
    } else {
        ok = 0;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return ok;
}

int main(int argc, char **argv)
{
    VectorArgs args;
    const char *mode;
    int arg_base;
    int result;
    char self_path[MAX_PATH];

    if (argc < 2)
        return 2;
    if (strcmp(argv[1], "--child") == 0) {
        mode = "child";
        arg_base = 2;
    } else {
        mode = "parent";
        arg_base = 1;
    }
    if (argc != arg_base + 4)
        return 2;
    args.envelope_path = argv[arg_base];
    if (!decode_hex(argv[arg_base + 1], args.key, sizeof(args.key)) ||
        !decode_hex(argv[arg_base + 2], args.program_id,
                    sizeof(args.program_id)) ||
        sscanf_s(argv[arg_base + 3], "%llx",
                 (unsigned long long *)&args.expected_rax) != 1)
        return 2;

    if (strcmp(mode, "child") == 0) {
        result = child_main(&args);
    } else {
        if (GetModuleFileNameA(NULL, self_path, sizeof(self_path)) == 0)
            return 3;
        result = parent_main(&args, self_path);
    }
    key_scatter_destroy();
    SecureZeroMemory(args.key, sizeof(args.key));
    if (result != 0) {
        if (strcmp(mode, "parent") == 0)
            fprintf(stderr, "environment key folding behavioral failed: %d\n",
                    result);
    } else if (strcmp(mode, "parent") == 0) {
        puts("environment key folding behavioral: PASS");
    }
    return result;
}
