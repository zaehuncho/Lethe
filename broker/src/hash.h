/* SHA-256 / SHA-512 / HMAC-SHA256 / HKDF-SHA256 over CNG (bcrypt.dll). */
#ifndef LETHE_BROKER_HASH_H
#define LETHE_BROKER_HASH_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    void *handle;      /* BCRYPT_HASH_HANDLE */
} hash_ctx;

enum hash_alg { HASH_SHA256, HASH_SHA512, HASH_HMAC_SHA256 };

int hash_init(hash_ctx *ctx, enum hash_alg alg, const uint8_t *key, size_t key_len);
int hash_update(hash_ctx *ctx, const void *data, size_t length);
int hash_final(hash_ctx *ctx, uint8_t *out, size_t out_len);   /* also frees */
void hash_abort(hash_ctx *ctx);

int sha256(uint8_t out[32], const void *data, size_t length);
int sha512(uint8_t out[64], const void *data, size_t length);
int hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                const void *data, size_t length);

/* RFC 5869. extract: salt may be NULL/0 (then 32 zero bytes). */
int hkdf_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len);
int hkdf_expand(uint8_t *out, size_t out_len, const uint8_t prk[32],
                const uint8_t *info, size_t info_len);

int random_bytes(void *out, size_t length);
void secure_zero(void *data, size_t length);
int ct_equal(const void *a, const void *b, size_t length);   /* 1 if equal */

#endif
