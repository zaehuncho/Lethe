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
 *   'A' u32 domain_len domain shard[32] release_pubkey[65] fold[32]
 *   'M' key[16] u32 len data mac[8]le
 *   'F' key[16] u32 len orig[len] mac[8]le u32 fixpos forged[len]
 *
 * 'M' pins crypto_integrity_mac / crypto_integrity_verify (the keyed
 * construction RR-24/PK-3 requires) against the Python mirror in
 * packer/variance.py. 'F' is the forge-is-dead proof: `forged` is `orig` with
 * bytes flipped in a live area and four dead-region bytes repaired so the
 * zlib CRC32 still matches -- exactly the fix-up the red team's page forge
 * relied on. The harness first proves the CRC32 collision really holds (the
 * repair is genuine, so the old unkeyed check WOULD have passed), then proves
 * the keyed verification rejects the forged page anyway.
 *
 * The KR2 anchor fold (lethe_kr2_anchor_fold) is also checked against one
 * vector pinned here and, with the same bytes, in tests/test_kr2_anchor_fold.py
 * (packer/container.py kr2_anchor_fold), so the packer and the stub cannot
 * drift apart even if the generated vectors change. The code-hash key binding
 * (crypto_derive_key, run through the real Daedalus VM and the canonical
 * DVM_PROG_DERIVE_KEY) is pinned the same way against
 * tests/test_code_binding.py (packer/container.py code_binding_mask).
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

/* daedalus_vm.c links against these; DVM_PROG_DERIVE_KEY uses neither. */
int key_scatter_init(uint8_t key[32])
{
    SecureZeroMemory(key, 32);
    return 1;
}

uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    return 0;
}

/* Pinned code-hash key-binding masks: HKDF-SHA256(ikm = measurement 00..1f
 * [|| shard term 20..3f], salt = 40..4f, info = HKDF_INFO_CODEHASH, the
 * placeholder label the canonical DVM_PROG_DERIVE_KEY carries). */
static const char CODE_BINDING_SHARD_PIN_HEX[] =
    "ee6d50f26432ccd046d71d1b9c745fe340f09d9f3af99859ebe81042d1824614";
static const char CODE_BINDING_PLAIN_PIN_HEX[] =
    "fdf41a4987f1621c7e7f73a62c2c4f409bd43d1c2fc21bbb329ae059285c6f61";

static int parse_hex32(const char *hex, uint8_t out[32])
{
    unsigned value;
    size_t i;
    for (i = 0; i < 32; ++i) {
        if (sscanf(hex + 2 * i, "%2x", &value) != 1)
            return 1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

static int check_pinned_code_binding(void)
{
    PackInfo pi;
    uint8_t measurement[32], term[32], key[32], mask[32];
    size_t i;

    memset(&pi, 0, sizeof(pi));
    for (i = 0; i < 32; ++i) {
        pi.aes_key_enc[i] = (uint8_t)(0x80 + i);
        measurement[i] = (uint8_t)i;
        term[i] = (uint8_t)(0x20 + i);
    }
    for (i = 0; i < 16; ++i)
        pi.kdf_salt[i] = (uint8_t)(0x40 + i);

    if (parse_hex32(CODE_BINDING_SHARD_PIN_HEX, mask) != 0 ||
        crypto_derive_key(&pi, measurement, term, key) != 0)
        return 1;
    for (i = 0; i < 32; ++i)
        if (key[i] != (uint8_t)(pi.aes_key_enc[i] ^ mask[i]))
            return 1;
    if (parse_hex32(CODE_BINDING_PLAIN_PIN_HEX, mask) != 0 ||
        crypto_derive_key(&pi, measurement, NULL, key) != 0)
        return 1;
    for (i = 0; i < 32; ++i)
        if (key[i] != (uint8_t)(pi.aes_key_enc[i] ^ mask[i]))
            return 1;
    /* A different measurement gives a different key. */
    measurement[0] ^= 1;
    if (crypto_derive_key(&pi, measurement, NULL, key) != 0)
        return 1;
    for (i = 0; i < 32; ++i)
        if (key[i] != (uint8_t)(pi.aes_key_enc[i] ^ mask[i]))
            return 0;
    return 1;
}

/* Pinned KR2 anchor-fold vector: HKDF-SHA256(ikm = 00..1f,
 * salt = "lethe-kr2-anchor\n", info = 04 || 40..7f). */
static const char ANCHOR_FOLD_PIN_HEX[] =
    "5d79a471c3bf1a96a8edd946171cd10979f06f3ccc3b81589cc6601c62c2d6e4";

static int check_pinned_anchor_fold(void)
{
    static const uint8_t domain[] = "lethe-kr2-anchor\n";
    uint8_t shard[32], pubkey[65], fold[32], expected[32];
    unsigned value;
    size_t i;

    for (i = 0; i < 32; ++i) shard[i] = (uint8_t)i;
    pubkey[0] = 0x04;
    for (i = 0; i < 64; ++i) pubkey[1 + i] = (uint8_t)(0x40 + i);
    for (i = 0; i < 32; ++i) {
        if (sscanf(ANCHOR_FOLD_PIN_HEX + 2 * i, "%2x", &value) != 1)
            return 1;
        expected[i] = (uint8_t)value;
    }
    if (lethe_kr2_anchor_fold(domain, sizeof(domain) - 1, shard, pubkey, fold) != 0 ||
        memcmp(fold, expected, 32) != 0)
        return 1;
    /* Failure paths leave no fold behind. */
    memset(fold, 0xA5, sizeof(fold));
    if (lethe_kr2_anchor_fold(domain, 0, shard, pubkey, fold) == 0)
        return 1;
    for (i = 0; i < 32; ++i) {
        if (fold[i] != 0)
            return 1;
    }
    return 0;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* zlib-compatible CRC32, bitwise. This is the attacker's tool in the 'F'
 * forge vectors -- the checksum the red team repaired -- not a verification
 * primitive the stub still relies on. Bitwise is fine: it runs over a handful
 * of 4 KiB pages per harness run. */
static uint32_t kat_crc32(const uint8_t *p, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int b;
    for (i = 0; i < len; ++i) {
        crc ^= p[i];
        for (b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

int main(int argc, char **argv)
{
    FILE *file;
    uint8_t *blob;
    long size;
    size_t pos = 0;
    unsigned gcm = 0, gcm_reject = 0, gcm_stream = 0, sha = 0, kdf = 0, anchor = 0;
    unsigned mac = 0, forge_dead = 0;

    if (argc != 2 || (file = fopen(argv[1], "rb")) == NULL)
        return 2;
    if (check_pinned_anchor_fold() != 0) {
        fprintf(stderr, "pinned KR2 anchor-fold vector failed\n");
        return 40;
    }
    if (check_pinned_code_binding() != 0) {
        fprintf(stderr, "pinned code-binding vector failed\n");
        return 41;
    }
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
        } else if (kind == 'A') {
            const uint8_t *domain, *shard, *pubkey, *expected;
            uint32_t domain_len;
            uint8_t fold[32];
            domain_len = rd32(blob + pos); pos += 4; domain = blob + pos; pos += domain_len;
            shard = blob + pos; pos += 32;
            pubkey = blob + pos; pos += 65;
            expected = blob + pos; pos += 32;
            if (lethe_kr2_anchor_fold(domain, domain_len, shard, pubkey, fold) != 0 ||
                memcmp(fold, expected, 32) != 0) {
                fprintf(stderr, "KR2 anchor-fold vector %u failed\n", anchor);
                return 41;
            }
            ++anchor;
        } else if (kind == 'M') {
            const uint8_t *key = blob + pos, *data;
            uint32_t len;
            uint64_t expect, actual;
            pos += 16;
            len = rd32(blob + pos); pos += 4;
            data = blob + pos; pos += len;
            expect = rd64(blob + pos); pos += 8;
            actual = crypto_integrity_mac(key, len ? data : NULL, len);
            if (actual != expect ||
                crypto_integrity_verify(key, len ? data : NULL, len,
                                        expect) != 0) {
                fprintf(stderr, "MAC vector len=%u failed\n", len);
                return 50;
            }
            /* Negative control: a one-bit-different tag must be rejected. */
            if (crypto_integrity_verify(key, len ? data : NULL, len,
                                        expect ^ 1u) == 0) {
                fprintf(stderr, "MAC verify accepted a wrong tag (len=%u)\n",
                        len);
                return 51;
            }
            ++mac;
        } else if (kind == 'F') {
            const uint8_t *key = blob + pos, *orig, *forged;
            uint64_t mac64;
            uint32_t len, fixpos;
            pos += 16;
            len = rd32(blob + pos); pos += 4;
            orig = blob + pos; pos += len;
            mac64 = rd64(blob + pos); pos += 8;
            fixpos = rd32(blob + pos); pos += 4;
            forged = blob + pos; pos += len;
            (void)fixpos;
            /* The red-team premise: the dead-byte CRC32 repair genuinely
             * collides, so the unkeyed check this replaces WOULD have passed
             * over the forged bytes. */
            if (len == 0 || memcmp(orig, forged, len) == 0) {
                fprintf(stderr, "forge vector is not a forgery\n");
                return 52;
            }
            if (kat_crc32(orig, len) != kat_crc32(forged, len)) {
                fprintf(stderr, "forge vector CRC32 collision does not hold\n");
                return 53;
            }
            /* The original verifies under the keyed construction... */
            if (crypto_integrity_verify(key, orig, len, mac64) != 0) {
                fprintf(stderr, "forge vector baseline MAC rejected\n");
                return 54;
            }
            /* ...and the CRC-repaired forgery does NOT. The RR-24/PK-3 fix-up
             * is dead: hiding the edit now needs the per-boot key, not four
             * dead bytes. */
            if (crypto_integrity_verify(key, forged, len, mac64) == 0) {
                fprintf(stderr, "FORGE ACCEPTED: CRC32-repaired page passed "
                        "the keyed verification\n");
                return 55;
            }
            ++forge_dead;
        } else {
            return 4;
        }
    }
    if (gcm_stream != gcm) {
        fprintf(stderr, "GCM stream accepted %u of %u vectors\n", gcm_stream, gcm);
        return 16;
    }
    printf("crypto KAT: PASS engine=%s sha_engine=%s gcm=%u gcm_reject=%u "
           "sha256=%u hkdf=%u anchor_fold=%u+pinned code_binding=pinned "
           "mac=%u forge_dead=%u\n",
           (crypto_test_gcm_engine() & 1) ? "hardware" : "portable",
           (crypto_test_gcm_engine() & 2) ? "hardware" : "portable",
           gcm, gcm_reject, sha, kdf, anchor, mac, forge_dead);
    free(blob);
    return 0;
}
