#include "hash.h"

#include <windows.h>
#include <bcrypt.h>
#include <string.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

static BCRYPT_ALG_HANDLE alg_handle(enum hash_alg alg)
{
    switch (alg) {
    case HASH_SHA256: return BCRYPT_SHA256_ALG_HANDLE;
    case HASH_SHA512: return BCRYPT_SHA512_ALG_HANDLE;
    case HASH_HMAC_SHA256: return BCRYPT_HMAC_SHA256_ALG_HANDLE;
    }
    return NULL;
}

int hash_init(hash_ctx *ctx, enum hash_alg alg, const uint8_t *key, size_t key_len)
{
    BCRYPT_HASH_HANDLE handle = NULL;
    ctx->handle = NULL;
    if (key_len > 0xFFFFFFFFu) return -1;
    if (!NT_SUCCESS(BCryptCreateHash(alg_handle(alg), &handle, NULL, 0, (PUCHAR)key,
                                     (ULONG)key_len, 0)))
        return -1;
    ctx->handle = handle;
    return 0;
}

int hash_update(hash_ctx *ctx, const void *data, size_t length)
{
    const uint8_t *p = (const uint8_t *)data;
    while (length > 0) {
        ULONG chunk = length > 0x40000000u ? 0x40000000u : (ULONG)length;
        if (!NT_SUCCESS(BCryptHashData((BCRYPT_HASH_HANDLE)ctx->handle, (PUCHAR)p, chunk, 0)))
            return -1;
        p += chunk;
        length -= chunk;
    }
    return 0;
}

int hash_final(hash_ctx *ctx, uint8_t *out, size_t out_len)
{
    NTSTATUS status = BCryptFinishHash((BCRYPT_HASH_HANDLE)ctx->handle, out, (ULONG)out_len, 0);
    BCryptDestroyHash((BCRYPT_HASH_HANDLE)ctx->handle);
    ctx->handle = NULL;
    return NT_SUCCESS(status) ? 0 : -1;
}

void hash_abort(hash_ctx *ctx)
{
    if (ctx->handle) BCryptDestroyHash((BCRYPT_HASH_HANDLE)ctx->handle);
    ctx->handle = NULL;
}

static int one_shot(enum hash_alg alg, const uint8_t *key, size_t key_len,
                    uint8_t *out, size_t out_len, const void *data, size_t length)
{
    hash_ctx ctx;
    if (hash_init(&ctx, alg, key, key_len)) return -1;
    if (hash_update(&ctx, data, length)) { hash_abort(&ctx); return -1; }
    return hash_final(&ctx, out, out_len);
}

int sha256(uint8_t out[32], const void *data, size_t length)
{
    return one_shot(HASH_SHA256, NULL, 0, out, 32, data, length);
}

int sha512(uint8_t out[64], const void *data, size_t length)
{
    return one_shot(HASH_SHA512, NULL, 0, out, 64, data, length);
}

int hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                const void *data, size_t length)
{
    static const uint8_t empty = 0;
    /* CNG refuses a zero-length HMAC key; HMAC pads short keys with zeros, so
     * one zero byte is the same key. */
    if (key_len == 0) { key = &empty; key_len = 1; }
    return one_shot(HASH_HMAC_SHA256, key, key_len, out, 32, data, length);
}

int hkdf_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len)
{
    static const uint8_t zeros[32] = {0};
    if (salt == NULL || salt_len == 0) { salt = zeros; salt_len = sizeof(zeros); }
    return hmac_sha256(prk, salt, salt_len, ikm, ikm_len);
}

int hkdf_expand(uint8_t *out, size_t out_len, const uint8_t prk[32],
                const uint8_t *info, size_t info_len)
{
    uint8_t block[32];
    size_t done = 0, previous = 0;
    uint8_t counter = 1;
    if (out_len > 255 * 32) return -1;
    while (done < out_len) {
        hash_ctx ctx;
        size_t take;
        if (hash_init(&ctx, HASH_HMAC_SHA256, prk, 32)) return -1;
        if ((previous && hash_update(&ctx, block, previous))
            || (info_len && hash_update(&ctx, info, info_len))
            || hash_update(&ctx, &counter, 1)) {
            hash_abort(&ctx);
            return -1;
        }
        if (hash_final(&ctx, block, sizeof(block))) return -1;
        previous = sizeof(block);
        take = out_len - done < sizeof(block) ? out_len - done : sizeof(block);
        memcpy(out + done, block, take);
        done += take;
        counter++;
    }
    secure_zero(block, sizeof(block));
    return 0;
}

int random_bytes(void *out, size_t length)
{
    if (length > 0xFFFFFFFFu) return -1;
    return NT_SUCCESS(BCryptGenRandom(NULL, (PUCHAR)out, (ULONG)length,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ? 0 : -1;
}

void secure_zero(void *data, size_t length)
{
    if (data && length) SecureZeroMemory(data, length);
}

int ct_equal(const void *a, const void *b, size_t length)
{
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < length; i++) diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0;
}
