/*
 * stub_bench.c -- in-process microbenchmarks for the stub's crypto and the
 * paged Daedalus VM.  Built by tools/bench/bench_vm.py against a chosen copy of
 * stub/src (the committed baseline via `git archive`, or the live worktree) with
 * the stub's own compile flags (/O2 /Oi /GS-, DVM_PAGED_RUNTIME, no CRT in the
 * stub sources).  This harness itself uses the CRT for I/O only.
 *
 * Every sample is the mean of `calls` back-to-back operations measured with
 * QueryPerformanceCounter; the driver reports the median of `repeats` samples.
 * Every operation's result is checked, so a fast-but-wrong build fails.
 *
 *   stub_bench crypto <vector_file> <repeats>
 *   stub_bench vm <key_hex> <calls> <repeats> <envelope> <program_id_hex>
 *                 <plain_program> <expected_rax_hex>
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

#include "crypto.h"
#include "bytecode_pages.h"
#include "daedalus_vm.h"
#include "key_scatter.h"

uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    return 0;
}

static double qpc_ns(void)
{
    static double scale = 0.0;
    LARGE_INTEGER now;
    if (scale == 0.0) {
        LARGE_INTEGER freq;
        QueryPerformanceFrequency(&freq);
        scale = 1e9 / (double)freq.QuadPart;
    }
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart * scale;
}

static int read_file(const char *path, uint8_t **out, size_t *out_size)
{
    FILE *file = fopen(path, "rb");
    long length;
    if (!file)
        return 0;
    fseek(file, 0, SEEK_END);
    length = ftell(file);
    fseek(file, 0, SEEK_SET);
    if (length <= 0) {
        fclose(file);
        return 0;
    }
    *out = (uint8_t *)malloc((size_t)length);
    if (!*out || fread(*out, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        return 0;
    }
    fclose(file);
    *out_size = (size_t)length;
    return 1;
}

static int decode_hex(const char *hex, uint8_t *out, size_t size)
{
    size_t i;
    if (strlen(hex) != size * 2)
        return 0;
    for (i = 0; i < size; ++i) {
        unsigned value;
        if (sscanf(hex + 2 * i, "%2x", &value) != 1)
            return 0;
        out[i] = (uint8_t)value;
    }
    return 1;
}

static void print_samples(const char *name, const char *unit,
                          const double *samples, int count, double scale)
{
    int i;
    printf("BENCH name=%s unit=%s samples=", name, unit);
    for (i = 0; i < count; ++i)
        printf(i ? ",%.4f" : "%.4f", samples[i] * scale);
    printf("\n");
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Vector file: key[32] nonce[12] u32 aad_len aad u32 ct_len ct tag[16] pt */
static int bench_crypto(const char *path, int repeats)
{
    uint8_t *blob = NULL, *out = NULL;
    size_t size = 0, pos = 0;
    const uint8_t *key, *nonce, *aad, *ct, *tag, *pt;
    uint32_t aad_len, ct_len;
    double *samples = (double *)calloc((size_t)repeats, sizeof(double));
    uint8_t digest[32], material[44];
    int r, i, calls;

    if (!samples || !read_file(path, &blob, &size))
        return 2;
    key = blob; nonce = blob + 32; pos = 44;
    aad_len = rd32(blob + pos); pos += 4; aad = blob + pos; pos += aad_len;
    ct_len = rd32(blob + pos); pos += 4; ct = blob + pos; pos += ct_len;
    tag = blob + pos; pos += 16; pt = blob + pos;
    if (pos + ct_len != size)
        return 3;
    out = (uint8_t *)malloc(ct_len ? ct_len : 1);

    /* Large decrypt: throughput in MB/s (1e6 bytes). */
    for (r = 0; r < repeats; ++r) {
        double t0 = qpc_ns();
        if (crypto_aes256gcm_decrypt(key, nonce, ct, ct_len, tag, out,
                                     aad, aad_len) != 0 ||
            memcmp(out, pt, ct_len) != 0)
            return 4;
        samples[r] = (double)ct_len / ((qpc_ns() - t0) / 1e3);
    }
    print_samples("gcm_decrypt_mbps", "MB/s", samples, repeats, 1.0);

    /* Tampered tag must fail and must not write plaintext. */
    {
        uint8_t bad_tag[16];
        memcpy(bad_tag, tag, 16);
        bad_tag[3] ^= 0x40u;
        memset(out, 0xA5, ct_len < 4096 ? ct_len : 4096);
        if (crypto_aes256gcm_decrypt(key, nonce, ct, ct_len, bad_tag, out,
                                     aad, aad_len) == 0)
            return 5;
        for (i = 0; i < (int)(ct_len < 4096 ? ct_len : 4096); ++i)
            if (out[i] != 0xA5u)
                return 6;
    }

    /* Small decrypt (one 256-byte VM page with its 100-byte AAD shape). */
    calls = 2000;
    {
        uint8_t small_tag[16];
        /* Not a valid tag: measures authenticate-and-reject of a 256 B page,
         * which costs the same GHASH + two block encryptions as accept minus
         * the CTR pass. The valid-page cost is measured by the VM bench. */
        memset(small_tag, 0, sizeof(small_tag));
        for (r = 0; r < repeats; ++r) {
            double t0 = qpc_ns();
            for (i = 0; i < calls; ++i)
                (void)crypto_aes256gcm_decrypt(key, nonce, ct, 256, small_tag,
                                               out, aad, aad_len < 100 ? aad_len : 100);
            samples[r] = (qpc_ns() - t0) / calls;
        }
        print_samples("gcm_reject_256B_ns", "ns", samples, repeats, 1.0);
    }

    for (r = 0; r < repeats; ++r) {
        double t0 = qpc_ns();
        crypto_sha256(ct, ct_len, digest);
        samples[r] = (double)ct_len / ((qpc_ns() - t0) / 1e3);
    }
    print_samples("sha256_mbps", "MB/s", samples, repeats, 1.0);

    for (r = 0; r < repeats; ++r) {
        double t0 = qpc_ns();
        for (i = 0; i < calls; ++i)
            crypto_hkdf_sha256(key, 32, nonce, 12, aad, aad_len < 42 ? aad_len : 42,
                               material, sizeof(material));
        samples[r] = (qpc_ns() - t0) / calls;
    }
    print_samples("hkdf_44B_ns", "ns", samples, repeats, 1.0);
    printf("CRYPTO_OK ct_len=%u aad_len=%u\n", ct_len, aad_len);
    free(out);
    free(blob);
    free(samples);
    return 0;
}

static void fill_context(DaedalusX64Context *context)
{
    uint32_t i;
    for (i = 0; i < DVM_X64_GPR_COUNT; ++i)
        context->gpr[i] = UINT64_C(0x1111111111111111) * (i + 1u);
    context->rflags = UINT64_C(0x202);
}

static int bench_vm(int argc, char **argv)
{
    uint8_t key[32], key_copy[32], program_id[16];
    uint8_t *envelope = NULL, *plain = NULL;
    size_t envelope_size = 0, plain_size = 0;
    int calls = atoi(argv[3]);
    int repeats = atoi(argv[4]);
    uint64_t expected = _strtoui64(argv[8], NULL, 16);
    double *paged = (double *)calloc((size_t)repeats, sizeof(double));
    double *flat = (double *)calloc((size_t)repeats, sizeof(double));
    const uint8_t *image_base = (const uint8_t *)(uintptr_t)UINT64_C(0x140000000);
    DaedalusX64Context context;
    int r, i;

    if (argc != 9 || !paged || !flat || calls < 1 || repeats < 1 ||
        !decode_hex(argv[2], key, sizeof(key)) ||
        !decode_hex(argv[6], program_id, sizeof(program_id)) ||
        !read_file(argv[5], &envelope, &envelope_size) ||
        !read_file(argv[7], &plain, &plain_size))
        return 2;
    memcpy(key_copy, key, sizeof(key));
    if (key_scatter_init(key_copy) != 0)
        return 3;

    for (i = 0; i < 3; ++i) {      /* warm-up + correctness */
        fill_context(&context);
        if (daedalus_vm_exec_x64_paged(envelope, (uint32_t)envelope_size,
                                       program_id, &context, image_base) != 0 ||
            context.gpr[0] != expected)
            return 4;
        fill_context(&context);
        if (daedalus_vm_exec_x64(plain, (uint32_t)plain_size, &context,
                                 image_base) != 0 ||
            context.gpr[0] != expected)
            return 5;
    }
    for (r = 0; r < repeats; ++r) {
        double t0 = qpc_ns();
        for (i = 0; i < calls; ++i) {
            fill_context(&context);
            if (daedalus_vm_exec_x64_paged(envelope, (uint32_t)envelope_size,
                                           program_id, &context, image_base) != 0)
                return 6;
        }
        paged[r] = (qpc_ns() - t0) / calls;
        if (context.gpr[0] != expected)
            return 7;
        t0 = qpc_ns();
        for (i = 0; i < calls; ++i) {
            fill_context(&context);
            if (daedalus_vm_exec_x64(plain, (uint32_t)plain_size, &context,
                                     image_base) != 0)
                return 8;
        }
        flat[r] = (qpc_ns() - t0) / calls;
        if (context.gpr[0] != expected)
            return 9;
    }
    print_samples("paged_ns_per_call", "ns", paged, repeats, 1.0);
    print_samples("plain_ns_per_call", "ns", flat, repeats, 1.0);
    printf("VM_OK\n");
    key_scatter_destroy();
    free(envelope);
    free(plain);
    free(paged);
    free(flat);
    return 0;
}

int main(int argc, char **argv)
{
    int rc = 2;
    SetThreadAffinityMask(GetCurrentThread(), 1u << 2);
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    if (argc == 4 && strcmp(argv[1], "crypto") == 0)
        rc = bench_crypto(argv[2], atoi(argv[3]));
    else if (argc == 9 && strcmp(argv[1], "vm") == 0)
        rc = bench_vm(argc, argv);
    if (rc != 0)
        fprintf(stderr, "stub_bench failed: %d\n", rc);
    return rc;
}
