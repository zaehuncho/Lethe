/*
 * Native known-answer harness for stub/src/crypto.c, driven by
 * tests/test_stub_crypto_native.py with vectors from Python's `cryptography`
 * and `hashlib`.  Built twice: once with the run-time engine selection and once
 * with -DLETHE_CRYPTO_FORCE_PORTABLE, so the AES-NI/PCLMULQDQ engine and the
 * portable engine are both pinned to the same reference answers.
 *
 * Vector file records (little-endian lengths):
 *   'G' key[32] nonce[12] u32 aad_len aad u32 ct_len ct tag[16] u8 expect_ok pt
 *   'S' u32 len data digest[32]
 *   'K' u32 ikm_len ikm u32 salt_len salt u32 info_len info u32 out_len out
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

int crypto_test_gcm_engine(void);

/* crypto.c references the Daedalus key-derivation program; it is not used by
 * these vectors, so a stub keeps the harness independent of daedalus_vm.c. */
int daedalus_vm_exec(const uint8_t *program, uint32_t program_size,
                     const uint64_t *args, int arg_count)
{
    (void)program;
    (void)program_size;
    (void)args;
    (void)arg_count;
    return -1;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(int argc, char **argv)
{
    FILE *file;
    uint8_t *blob;
    long size;
    size_t pos = 0;
    unsigned gcm = 0, gcm_reject = 0, gcm_stream = 0, sha = 0, kdf = 0;

    if (argc != 2 || (file = fopen(argv[1], "rb")) == NULL)
        return 2;
    fseek(file, 0, SEEK_END);
    size = ftell(file);
    fseek(file, 0, SEEK_SET);
    blob = (uint8_t *)malloc((size_t)size);
    if (!blob || fread(blob, 1, (size_t)size, file) != (size_t)size)
        return 3;
    fclose(file);

    while (pos < (size_t)size) {
        uint8_t kind = blob[pos++];
        if (kind == 'G') {
            const uint8_t *key = blob + pos, *nonce = blob + pos + 32;
            const uint8_t *aad, *ct, *tag, *pt;
            uint32_t aad_len, ct_len;
            uint8_t expect_ok, *out;
            int rc;
            size_t i;
            pos += 44;
            aad_len = rd32(blob + pos); pos += 4; aad = blob + pos; pos += aad_len;
            ct_len = rd32(blob + pos); pos += 4; ct = blob + pos; pos += ct_len;
            tag = blob + pos; pos += 16;
            expect_ok = blob[pos++];
            pt = blob + pos; pos += expect_ok ? ct_len : 0;
            out = (uint8_t *)malloc(ct_len + 1u);
            memset(out, 0xA5, ct_len + 1u);
            rc = crypto_aes256gcm_decrypt(key, nonce, ct_len ? ct : NULL, ct_len,
                                          tag, out, aad_len ? aad : NULL, aad_len);
            if (expect_ok) {
                if (rc != 0 || memcmp(out, pt, ct_len) != 0 || out[ct_len] != 0xA5) {
                    fprintf(stderr, "GCM vector %u (aad=%u ct=%u) failed rc=%d\n",
                            gcm, aad_len, ct_len, rc);
                    return 10;
                }
                ++gcm;
            } else {
                for (i = 0; i <= ct_len; ++i) {
                    if (out[i] != 0xA5) {
                        fprintf(stderr, "rejected GCM vector wrote plaintext\n");
                        return 11;
                    }
                }
                if (rc == 0) {
                    fprintf(stderr, "tampered GCM vector %u was accepted\n", gcm_reject);
                    return 12;
                }
                ++gcm_reject;
            }
            /* The two-pass stream must agree with the one-shot decrypt on
             * every vector: same accept/reject verdict, same plaintext when
             * fed in uneven chunks, nothing written on reject, state wiped. */
            {
                static const size_t chunks[] = { 1, 7, 16, 33, 4096, 5 };
                crypto_gcm_stream st;
                const uint8_t *sp = (const uint8_t *)&st;
                size_t off = 0, c = 0, z;
                memset(out, 0xA5, ct_len + 1u);
                rc = crypto_aes256gcm_stream_begin(&st, key, nonce,
                                                   ct_len ? ct : NULL, ct_len, tag,
                                                   aad_len ? aad : NULL, aad_len);
                if ((rc == 0) != (expect_ok != 0)) {
                    fprintf(stderr, "GCM stream verdict differs (aad=%u ct=%u)\n",
                            aad_len, ct_len);
                    return 13;
                }
                if (rc == 0) {
                    while (off < ct_len) {
                        size_t n = chunks[c++ % (sizeof(chunks) / sizeof(chunks[0]))];
                        if (n > ct_len - off) n = ct_len - off;
                        crypto_aes256gcm_stream_xor(&st, ct + off, out + off, n);
                        off += n;
                    }
                    if (memcmp(out, pt, ct_len) != 0 || out[ct_len] != 0xA5) {
                        fprintf(stderr, "GCM stream plaintext differs (ct=%u)\n", ct_len);
                        return 14;
                    }
                    crypto_aes256gcm_stream_end(&st);
                    ++gcm_stream;
                }
                for (z = 0; z < sizeof(st); ++z) {
                    if (sp[z] != 0) {
                        fprintf(stderr, "GCM stream state not wiped\n");
                        return 15;
                    }
                }
            }
            free(out);
        } else if (kind == 'S') {
            uint32_t len = rd32(blob + pos);
            uint8_t digest[32];
            pos += 4;
            if (crypto_sha256(blob + pos, len, digest) != 0 ||
                memcmp(digest, blob + pos + len, 32) != 0) {
                fprintf(stderr, "SHA-256 vector len=%u failed\n", len);
                return 20;
            }
            pos += len + 32u;
            ++sha;
        } else if (kind == 'K') {
            const uint8_t *ikm, *salt, *info, *expected;
            uint32_t ikm_len, salt_len, info_len, out_len;
            uint8_t out[8160];
            ikm_len = rd32(blob + pos); pos += 4; ikm = blob + pos; pos += ikm_len;
            salt_len = rd32(blob + pos); pos += 4; salt = blob + pos; pos += salt_len;
            info_len = rd32(blob + pos); pos += 4; info = blob + pos; pos += info_len;
            out_len = rd32(blob + pos); pos += 4; expected = blob + pos; pos += out_len;
            if (out_len > sizeof(out) ||
                crypto_hkdf_sha256(ikm, ikm_len, salt, salt_len, info, info_len,
                                   out, out_len) != 0 ||
                memcmp(out, expected, out_len) != 0) {
                fprintf(stderr, "HKDF vector %u failed\n", kdf);
                return 30;
            }
            ++kdf;
        } else {
            return 4;
        }
    }
    if (gcm_stream != gcm) {
        fprintf(stderr, "GCM stream accepted %u of %u vectors\n", gcm_stream, gcm);
        return 16;
    }
    printf("crypto KAT: PASS engine=%s sha_engine=%s gcm=%u gcm_reject=%u "
           "sha256=%u hkdf=%u\n",
           (crypto_test_gcm_engine() & 1) ? "hardware" : "portable",
           (crypto_test_gcm_engine() & 2) ? "hardware" : "portable",
           gcm, gcm_reject, sha, kdf);
    free(blob);
    return 0;
}
