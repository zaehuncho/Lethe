#include "aead.h"

#include "c25519.h"
#include "hash.h"

#include <stdlib.h>
#include <string.h>

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (uint32_t)v);
    put_le32(p + 4, (uint32_t)(v >> 32));
}

#define ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d)                     \
    a += b; d ^= a; d = ROTL(d, 16);       \
    c += d; b ^= c; b = ROTL(b, 12);       \
    a += b; d ^= a; d = ROTL(d, 8);        \
    c += d; b ^= c; b = ROTL(b, 7)

static void chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12])
{
    uint32_t s[16], x[16];
    int i;
    s[0] = 0x61707865u;
    s[1] = 0x3320646eu;
    s[2] = 0x79622d32u;
    s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    s[13] = le32(nonce);
    s[14] = le32(nonce + 4);
    s[15] = le32(nonce + 8);
    for (i = 0; i < 16; i++) x[i] = s[i];
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) put_le32(out + 4 * i, x[i] + s[i]);
    secure_zero(s, sizeof(s));
    secure_zero(x, sizeof(x));
}

void chacha20_xor(uint8_t *out, const uint8_t *in, size_t length, const uint8_t key[32],
                  uint32_t counter, const uint8_t nonce[12])
{
    uint8_t block[64];
    size_t i;
    while (length > 0) {
        size_t take = length < 64 ? length : 64;
        chacha20_block(block, key, counter++, nonce);
        for (i = 0; i < take; i++) out[i] = (uint8_t)(in[i] ^ block[i]);
        out += take;
        in += take;
        length -= take;
    }
    secure_zero(block, sizeof(block));
}

/* Poly1305 with 26-bit limbs (after poly1305-donna, public domain). */
void poly1305(uint8_t tag[16], const uint8_t *m, size_t length, const uint8_t key[32])
{
    uint32_t r0, r1, r2, r3, r4, s1, s2, s3, s4;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    uint32_t g0, g1, g2, g3, g4, c, mask;
    uint64_t d0, d1, d2, d3, d4, f;
    uint8_t last[16];

    r0 = le32(key + 0) & 0x3ffffff;
    r1 = (le32(key + 3) >> 2) & 0x3ffff03;
    r2 = (le32(key + 6) >> 4) & 0x3ffc0ff;
    r3 = (le32(key + 9) >> 6) & 0x3f03fff;
    r4 = (le32(key + 12) >> 8) & 0x00fffff;
    s1 = r1 * 5;
    s2 = r2 * 5;
    s3 = r3 * 5;
    s4 = r4 * 5;

    while (length > 0) {
        const uint8_t *block = m;
        uint32_t hibit = 1u << 24;
        size_t take = 16;
        if (length < 16) {
            memset(last, 0, sizeof(last));
            memcpy(last, m, length);
            last[length] = 1;
            block = last;
            hibit = 0;
            take = length;
        }
        h0 += le32(block + 0) & 0x3ffffff;
        h1 += (le32(block + 3) >> 2) & 0x3ffffff;
        h2 += (le32(block + 6) >> 4) & 0x3ffffff;
        h3 += (le32(block + 9) >> 6) & 0x3ffffff;
        h4 += (le32(block + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        m += take;
        length -= take;
    }

    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1;               /* all ones when h >= p */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    f = (uint64_t)h0 + le32(key + 16); h0 = (uint32_t)f;
    f = (uint64_t)h1 + le32(key + 20) + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + le32(key + 24) + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + le32(key + 28) + (f >> 32); h3 = (uint32_t)f;

    put_le32(tag + 0, h0);
    put_le32(tag + 4, h1);
    put_le32(tag + 8, h2);
    put_le32(tag + 12, h3);
    secure_zero(last, sizeof(last));
}

static int aead_tag(uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len)
{
    uint8_t block[64];
    size_t aad_pad = (16 - aad_len % 16) % 16, ct_pad = (16 - ct_len % 16) % 16;
    size_t total = aad_len + aad_pad + ct_len + ct_pad + 16;
    uint8_t *mac = (uint8_t *)calloc(1, total);
    if (!mac) return -1;
    memcpy(mac, aad, aad_len);
    memcpy(mac + aad_len + aad_pad, ct, ct_len);
    put_le64(mac + total - 16, aad_len);
    put_le64(mac + total - 8, ct_len);
    chacha20_block(block, key, 0, nonce);
    poly1305(tag, mac, total, block);
    secure_zero(block, sizeof(block));
    free(mac);
    return 0;
}

int chacha20poly1305_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *plaintext, size_t length)
{
    chacha20_xor(out, plaintext, length, key, 1, nonce);
    return aead_tag(out + length, key, nonce, aad, aad_len, out, length);
}

int chacha20poly1305_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *in, size_t in_len)
{
    uint8_t tag[16];
    if (in_len < 16) return -1;
    if (aead_tag(tag, key, nonce, aad, aad_len, in, in_len - 16)) return -1;
    if (!ct_equal(tag, in + in_len - 16, 16)) return -1;
    chacha20_xor(out, in, in_len - 16, key, 1, nonce);
    return 0;
}

/* ---- HPKE (RFC 9180), mode_base, KEM 0x0020, KDF 0x0001, AEAD 0x0003 ---- */
static const uint8_t KEM_SUITE[5] = {'K', 'E', 'M', 0x00, 0x20};
static const uint8_t HPKE_SUITE[10] = {'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03};

static int labeled_extract(uint8_t prk[32], const uint8_t *suite, size_t suite_len,
                           const uint8_t *salt, size_t salt_len, const char *label,
                           const uint8_t *ikm, size_t ikm_len)
{
    size_t label_len = strlen(label), n = 7 + suite_len + label_len + ikm_len;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    int rc;
    if (!buf) return -1;
    memcpy(buf, "HPKE-v1", 7);
    memcpy(buf + 7, suite, suite_len);
    memcpy(buf + 7 + suite_len, label, label_len);
    if (ikm_len) memcpy(buf + 7 + suite_len + label_len, ikm, ikm_len);
    rc = hkdf_extract(prk, salt, salt_len, buf, n);
    secure_zero(buf, n);
    free(buf);
    return rc;
}

static int labeled_expand(uint8_t *out, size_t out_len, const uint8_t prk[32],
                          const uint8_t *suite, size_t suite_len, const char *label,
                          const uint8_t *info, size_t info_len)
{
    size_t label_len = strlen(label), n = 2 + 7 + suite_len + label_len + info_len;
    uint8_t *buf = (uint8_t *)malloc(n);
    int rc;
    if (!buf) return -1;
    buf[0] = (uint8_t)(out_len >> 8);
    buf[1] = (uint8_t)out_len;
    memcpy(buf + 2, "HPKE-v1", 7);
    memcpy(buf + 9, suite, suite_len);
    memcpy(buf + 9 + suite_len, label, label_len);
    if (info_len) memcpy(buf + 9 + suite_len + label_len, info, info_len);
    rc = hkdf_expand(out, out_len, prk, buf, n);
    free(buf);
    return rc;
}

/* shared_secret from dh and kem_context = enc || pkR. */
static int kem_shared_secret(uint8_t shared[32], const uint8_t dh[32], const uint8_t enc[32],
                             const uint8_t recipient_public[32])
{
    uint8_t prk[32], context[64];
    int rc;
    memcpy(context, enc, 32);
    memcpy(context + 32, recipient_public, 32);
    rc = labeled_extract(prk, KEM_SUITE, sizeof(KEM_SUITE), NULL, 0, "eae_prk", dh, 32)
         || labeled_expand(shared, 32, prk, KEM_SUITE, sizeof(KEM_SUITE), "shared_secret",
                           context, sizeof(context));
    secure_zero(prk, sizeof(prk));
    return rc ? -1 : 0;
}

static int key_schedule(uint8_t key[32], uint8_t nonce[12], const uint8_t shared[32],
                        const uint8_t *info, size_t info_len)
{
    uint8_t context[65], secret[32];
    int rc;
    context[0] = 0x00;                                      /* mode_base */
    rc = labeled_extract(context + 1, HPKE_SUITE, sizeof(HPKE_SUITE), NULL, 0, "psk_id_hash",
                         NULL, 0)
         || labeled_extract(context + 33, HPKE_SUITE, sizeof(HPKE_SUITE), NULL, 0, "info_hash",
                            info, info_len)
         || labeled_extract(secret, HPKE_SUITE, sizeof(HPKE_SUITE), shared, 32, "secret",
                            NULL, 0)
         || labeled_expand(key, 32, secret, HPKE_SUITE, sizeof(HPKE_SUITE), "key",
                           context, sizeof(context))
         || labeled_expand(nonce, 12, secret, HPKE_SUITE, sizeof(HPKE_SUITE), "base_nonce",
                           context, sizeof(context));
    secure_zero(secret, sizeof(secret));
    return rc ? -1 : 0;
}

int hpke_open(uint8_t *out, const uint8_t *sealed, size_t sealed_len,
              const uint8_t recipient_private[32], const uint8_t *info, size_t info_len)
{
    uint8_t dh[32], recipient_public[32], shared[32], key[32], nonce[12];
    int rc = -1;
    if (sealed_len < 32 + 16) return -1;
    if (x25519(dh, recipient_private, sealed)) goto done;
    if (x25519_base(recipient_public, recipient_private)) goto done;
    if (kem_shared_secret(shared, dh, sealed, recipient_public)) goto done;
    if (key_schedule(key, nonce, shared, info, info_len)) goto done;
    rc = chacha20poly1305_open(out, key, nonce, NULL, 0, sealed + 32, sealed_len - 32);
done:
    secure_zero(dh, sizeof(dh));
    secure_zero(shared, sizeof(shared));
    secure_zero(key, sizeof(key));
    return rc;
}

int hpke_seal_with_ephemeral(uint8_t *sealed, const uint8_t *plaintext, size_t length,
                             const uint8_t recipient_public[32],
                             const uint8_t ephemeral_private[32],
                             const uint8_t *info, size_t info_len)
{
    uint8_t dh[32], shared[32], key[32], nonce[12];
    int rc = -1;
    if (x25519_base(sealed, ephemeral_private)) goto done;
    if (x25519(dh, ephemeral_private, recipient_public)) goto done;
    if (kem_shared_secret(shared, dh, sealed, recipient_public)) goto done;
    if (key_schedule(key, nonce, shared, info, info_len)) goto done;
    rc = chacha20poly1305_seal(sealed + 32, key, nonce, NULL, 0, plaintext, length);
done:
    secure_zero(dh, sizeof(dh));
    secure_zero(shared, sizeof(shared));
    secure_zero(key, sizeof(key));
    return rc;
}
