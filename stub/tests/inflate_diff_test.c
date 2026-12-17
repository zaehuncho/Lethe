/*
 * inflate_diff_test.c -- differential test of the loader's zlib inflate
 * (lethe_inflate.c over vendored libdeflate) against miniz mz_uncompress, the
 * inflate the loader used before.
 *
 * Input: a vector file of records
 *   u8  kind      'V' = valid stream, plaintext follows; 'X' = adversarial
 *   u32 out_size  exact size the caller asks for (little endian)
 *   u32 comp_len, comp_len bytes of zlib stream
 *   'V': out_size bytes of plaintext
 *   'X': u32 origin, the index of the valid record it was derived from
 *
 * 'V': both inflaters must accept and reproduce the plaintext exactly.
 * 'X': when both accept, their outputs must be identical; miniz must never
 *      accept what libdeflate rejects. libdeflate may accept a stream miniz
 *      rejects only if its output is exactly the origin's plaintext: upstream
 *      deliberately decodes the reserved lit/len symbols 286-287 as length 258
 *      and distance symbols 30-31 like 29, so a mutation onto a reserved
 *      symbol can still reproduce the original bytes ("lenient").
 * Prints one PASS line on success.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lethe_inflate.h"
#include "miniz.h"

/* The stub's build compiles miniz.c with LETHE_FREESTANDING_ALLOC (hooks from
 * stubrt.c, which cannot link next to the CRT); back them with the CRT here. */
void *__cdecl lethe_malloc(size_t n) { return malloc(n ? n : 1); }
void __cdecl lethe_free(void *p) { free(p); }
void *__cdecl lethe_realloc(void *p, size_t n) { return realloc(p, n); }

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(int argc, char **argv)
{
    FILE *f;
    uint8_t *buf;
    long size;
    size_t pos = 0;
    unsigned valid = 0, adversarial = 0, both_accept = 0, both_reject = 0;
    unsigned lenient = 0, record = 0;
    const uint8_t *origin_plain[256];
    uint32_t origin_size[256];

    if (argc != 2) {
        fprintf(stderr, "usage: %s <inflate.vec>\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 2; }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (uint8_t *)malloc((size_t)size + 1);
    if (!buf || fread(buf, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "read failed\n");
        return 2;
    }
    fclose(f);

    while (pos < (size_t)size) {
        uint8_t kind;
        uint32_t out_size, comp_len, origin = 0;
        const uint8_t *comp, *plain = NULL;
        uint8_t *a, *b;
        mz_ulong b_len;
        int rc_a, rc_b, ok_a, ok_b;

        if ((size_t)size - pos < 9) { fprintf(stderr, "truncated header\n"); return 2; }
        kind = buf[pos];
        out_size = rd32(buf + pos + 1);
        comp_len = rd32(buf + pos + 5);
        pos += 9;
        if ((size_t)size - pos < comp_len) { fprintf(stderr, "truncated stream\n"); return 2; }
        comp = buf + pos;
        pos += comp_len;
        if (kind == 'V') {
            if ((size_t)size - pos < out_size) { fprintf(stderr, "truncated plain\n"); return 2; }
            if (valid >= 256) { fprintf(stderr, "too many valid records\n"); return 2; }
            plain = buf + pos;
            pos += out_size;
            origin_plain[valid] = plain;
            origin_size[valid] = out_size;
        } else if (kind == 'X') {
            if ((size_t)size - pos < 4) { fprintf(stderr, "truncated origin\n"); return 2; }
            origin = rd32(buf + pos);
            pos += 4;
            if (origin >= valid) { fprintf(stderr, "bad origin\n"); return 2; }
        } else {
            fprintf(stderr, "bad record kind\n");
            return 2;
        }

        a = (uint8_t *)malloc(out_size + 1u);
        b = (uint8_t *)malloc(out_size + 1u);
        if (!a || !b) { fprintf(stderr, "oom\n"); return 2; }
        rc_a = lethe_zlib_inflate(a, out_size, comp, comp_len);
        b_len = (mz_ulong)out_size;
        rc_b = mz_uncompress(b, &b_len, comp, (mz_ulong)comp_len);
        ok_a = rc_a == 0;
        ok_b = rc_b == MZ_OK && b_len == (mz_ulong)out_size;

        if (kind == 'V') {
            ++valid;
            if (!ok_a || memcmp(a, plain, out_size) != 0) {
                fprintf(stderr, "record %u: valid stream rejected or wrong (rc=%d)\n",
                        record, rc_a);
                return 1;
            }
            if (!ok_b || memcmp(b, plain, out_size) != 0) {
                fprintf(stderr, "record %u: miniz reference disagrees on a valid stream\n",
                        record);
                return 1;
            }
        } else {
            ++adversarial;
            if (ok_a && !ok_b) {
                if (out_size != origin_size[origin] ||
                    memcmp(a, origin_plain[origin], out_size) != 0) {
                    fprintf(stderr, "record %u: libdeflate accepted a stream miniz rejects "
                            "(rc_b=%d) and the output is not the original\n", record, rc_b);
                    return 1;
                }
                ++lenient;
            } else if (ok_a != ok_b) {
                fprintf(stderr, "record %u: miniz accepted a stream libdeflate rejects\n",
                        record);
                return 1;
            } else if (ok_a) {
                ++both_accept;
                if (memcmp(a, b, out_size) != 0) {
                    fprintf(stderr, "record %u: both accepted, outputs differ\n", record);
                    return 1;
                }
            } else {
                ++both_reject;
            }
        }
        free(a);
        free(b);
        ++record;
    }
    printf("inflate differential: PASS valid=%u adversarial=%u both_accept=%u "
           "both_reject=%u lenient=%u\n",
           valid, adversarial, both_accept, both_reject, lenient);
    free(buf);
    return 0;
}
