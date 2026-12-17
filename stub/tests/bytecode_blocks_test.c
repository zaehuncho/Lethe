#define _CRT_SECURE_NO_WARNINGS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "bytecode_blocks.h"
#include "crypto.h"
#include "markers.h"

int key_scatter_init(uint8_t key[32])
{
    SecureZeroMemory(key, 32);
    return 0;
}

uint64_t daedalus_trampoline_call(void *function, int argument_count,
                                  const uint64_t *arguments)
{
    (void)function;
    (void)argument_count;
    (void)arguments;
    return 0;
}

#define TEST_BLOCK_COUNT       5u
#define TEST_PROGRAM_SIZE     160u
#define TEST_ENVELOPE_SIZE   (DVM_BLOCK_HEADER_SIZE + \
        TEST_BLOCK_COUNT * DVM_BLOCK_RECORD_SIZE + TEST_PROGRAM_SIZE)
#define TEST_TABLE_OFFSET     DVM_BLOCK_HEADER_SIZE
#define TEST_TABLE_SIZE      (TEST_BLOCK_COUNT * DVM_BLOCK_RECORD_SIZE)
#define TEST_DATA_OFFSET     (TEST_TABLE_OFFSET + TEST_TABLE_SIZE)
#define TEST_DATA_SIZE        TEST_PROGRAM_SIZE
#define TEST_MATERIAL_SIZE     44u
#define TEST_DOMAIN_SIZE       22u
#define TEST_AAD_DOMAIN_SIZE   16u
#define TEST_BLOCK_AAD_SIZE   104u
#define TEST_META_AAD_SIZE    176u

static const uint8_t test_master_key[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};
static const uint8_t test_program_id[16] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t test_salt[16] = {
    0xf0,0xe0,0xd0,0xc0,0xb0,0xa0,0x90,0x80,
    0x70,0x60,0x50,0x40,0x30,0x20,0x10,0x00
};
static const uint8_t test_chain_seed[16] = {
    0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef
};
static const uint32_t test_offsets[TEST_BLOCK_COUNT] = {
    0u, 24u, 44u, 80u, 128u
};
static const uint32_t test_sizes[TEST_BLOCK_COUNT] = {
    24u, 20u, 36u, 48u, 32u
};

static void wr16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void wr32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void wr64(uint8_t *p, uint64_t value)
{
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        p[i] = (uint8_t)(value >> (i * 8u));
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t value = 0;
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        value |= (uint64_t)p[i] << (i * 8u);
    return value;
}

static int all_zero(const uint8_t *data, size_t size)
{
    size_t i;
    uint8_t value = 0;
    for (i = 0; i < size; ++i)
        value |= data[i];
    return value == 0;
}

static void copy_bytes(uint8_t *out, const volatile uint8_t *in, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        out[i] = in[i];
}

static int derive_material(const uint8_t master_key[32],
                           const uint8_t salt[16],
                           const volatile uint8_t *domain,
                           const uint8_t program_id[16],
                           uint32_t block_index, int include_index,
                           uint64_t env_word,
                           uint8_t material[TEST_MATERIAL_SIZE])
{
    uint8_t info[TEST_DOMAIN_SIZE + 16u + 4u + 8u];
    size_t info_size = TEST_DOMAIN_SIZE + 16u;

    copy_bytes(info, domain, TEST_DOMAIN_SIZE);
    copy_bytes(info + TEST_DOMAIN_SIZE, program_id, 16u);
    if (include_index) {
        wr32(info + info_size, block_index);
        info_size += 4u;
        wr64(info + info_size, env_word);
        info_size += 8u;
    }
    if (crypto_hkdf_sha256(master_key, 32u, salt, 16u,
                           info, info_size, material,
                           TEST_MATERIAL_SIZE) != 0) {
        SecureZeroMemory(info, sizeof(info));
        return 0;
    }
    SecureZeroMemory(info, sizeof(info));
    return 1;
}

static int gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *plaintext, size_t plaintext_size,
                       const uint8_t *aad, size_t aad_size,
                       uint8_t *ciphertext, uint8_t tag[16])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key_handle = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    ULONG written = 0;
    NTSTATUS status;
    uint8_t empty = 0;
    int ok = 0;

    if (plaintext_size > ULONG_MAX || aad_size > ULONG_MAX ||
        nonce == NULL || tag == NULL ||
        (plaintext == NULL && plaintext_size != 0) ||
        (ciphertext == NULL && plaintext_size != 0))
        return 0;
    status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_AES_ALGORITHM,
                                         NULL, 0);
    if (status != 0)
        goto cleanup;
    status = BCryptSetProperty(algorithm, BCRYPT_CHAINING_MODE,
                               (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                               (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (status != 0)
        goto cleanup;
    status = BCryptGenerateSymmetricKey(algorithm, &key_handle, NULL, 0,
                                        (PUCHAR)key, 32u, 0);
    if (status != 0)
        goto cleanup;
    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = (PUCHAR)nonce;
    auth_info.cbNonce = 12u;
    auth_info.pbAuthData = (PUCHAR)aad;
    auth_info.cbAuthData = (ULONG)aad_size;
    auth_info.pbTag = tag;
    auth_info.cbTag = 16u;
    status = BCryptEncrypt(key_handle,
                           plaintext != NULL ? (PUCHAR)plaintext : &empty,
                           (ULONG)plaintext_size, &auth_info, NULL, 0,
                           ciphertext != NULL ? ciphertext : &empty,
                           (ULONG)plaintext_size, &written, 0);
    ok = status == 0 && written == (ULONG)plaintext_size;

cleanup:
    if (key_handle != NULL)
        BCryptDestroyKey(key_handle);
    if (algorithm != NULL)
        BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(&auth_info, sizeof(auth_info));
    return ok;
}

static void build_block_aad(const uint8_t *header, uint32_t block_index,
                            uint32_t code_offset, uint32_t plain_size,
                            uint32_t ciphertext_offset,
                            uint8_t out[TEST_BLOCK_AAD_SIZE])
{
    copy_bytes(out, g_lethe_markers.dvm_page_aad, TEST_AAD_DOMAIN_SIZE);
    memcpy(out + TEST_AAD_DOMAIN_SIZE, header, 72u);
    wr32(out + 88u, block_index);
    wr32(out + 92u, plain_size);
    wr32(out + 96u, ciphertext_offset);
    wr32(out + 100u, code_offset);
}

static int build_envelope(const uint8_t *program, uint32_t program_size,
                          uint8_t *envelope, size_t envelope_capacity)
{
    uint8_t material[TEST_MATERIAL_SIZE];
    uint8_t aad[TEST_META_AAD_SIZE];
    uint32_t i;
    uint32_t ciphertext_offset;
    size_t needed = TEST_ENVELOPE_SIZE;

    if (program == NULL || envelope == NULL ||
        program_size != TEST_PROGRAM_SIZE ||
        envelope_capacity < needed)
        return 0;
    SecureZeroMemory(envelope, needed);
    envelope[0] = 'D'; envelope[1] = 'V';
    envelope[2] = 'S'; envelope[3] = 'B';
    wr16(envelope + 4u, DVM_BLOCK_VERSION);
    wr16(envelope + 6u, DVM_BLOCK_HEADER_SIZE);
    wr32(envelope + 12u, TEST_BLOCK_COUNT);
    wr32(envelope + 16u, program_size);
    wr32(envelope + 20u, 48u);
    memcpy(envelope + 24u, test_program_id, 16u);
    memcpy(envelope + 40u, test_salt, 16u);
    memcpy(envelope + 56u, test_chain_seed, 16u);
    wr32(envelope + 72u, TEST_TABLE_OFFSET);
    wr32(envelope + 76u, TEST_TABLE_SIZE);
    wr32(envelope + 80u, TEST_DATA_OFFSET);
    wr32(envelope + 84u, TEST_DATA_SIZE);

    ciphertext_offset = TEST_DATA_OFFSET;
    for (i = 0; i < TEST_BLOCK_COUNT; ++i) {
        uint8_t *record = envelope + TEST_TABLE_OFFSET +
                          i * DVM_BLOCK_RECORD_SIZE;
        wr32(record, test_offsets[i]);
        wr32(record + 4u, test_sizes[i]);
        wr32(record + 8u, ciphertext_offset);
        if (!derive_material(test_master_key, test_salt,
                             g_lethe_markers.dvm_page_info,
                             test_program_id, i, 1, 0, material))
            return 0;
        build_block_aad(envelope, i, test_offsets[i], test_sizes[i],
                        ciphertext_offset, aad);
        if (!gcm_encrypt(material, material + 32u,
                         program + test_offsets[i], test_sizes[i],
                         aad, TEST_BLOCK_AAD_SIZE,
                         envelope + ciphertext_offset, record + 12u)) {
            SecureZeroMemory(material, sizeof(material));
            SecureZeroMemory(aad, sizeof(aad));
            return 0;
        }
        SecureZeroMemory(material, sizeof(material));
        SecureZeroMemory(aad, sizeof(aad));
        ciphertext_offset += test_sizes[i];
    }

    if (crypto_sha256(envelope + TEST_TABLE_OFFSET, TEST_TABLE_SIZE,
                      envelope + 88u) != 0)
        return 0;
    if (!derive_material(test_master_key, test_salt,
                         g_lethe_markers.dvm_meta_info,
                         test_program_id, 0, 0, 0, material))
        return 0;
    copy_bytes(aad, g_lethe_markers.dvm_meta_aad, TEST_AAD_DOMAIN_SIZE);
    memcpy(aad + TEST_AAD_DOMAIN_SIZE, envelope, DVM_BLOCK_HEADER_SIZE);
    SecureZeroMemory(aad + TEST_AAD_DOMAIN_SIZE + 120u, 16u);
    if (!gcm_encrypt(material, material + 32u, NULL, 0,
                     aad, TEST_META_AAD_SIZE, NULL,
                     envelope + 120u)) {
        SecureZeroMemory(material, sizeof(material));
        SecureZeroMemory(aad, sizeof(aad));
        return 0;
    }
    SecureZeroMemory(material, sizeof(material));
    SecureZeroMemory(aad, sizeof(aad));
    return ciphertext_offset == TEST_ENVELOPE_SIZE;
}

static uint64_t rotl64(uint64_t value, unsigned count)
{
    count &= 63u;
    return (value << count) | (value >> ((64u - count) & 63u));
}

static int chain_digest(uint64_t previous, const uint8_t *ciphertext,
                        uint32_t size, uint64_t *out)
{
    uint8_t input[33];
    uint8_t digest[32];
    uint64_t folded = previous;
    uint32_t i;

    for (i = 0; i < size; ++i) {
        folded = rotl64(folded ^ ciphertext[i], 7u);
        folded += UINT64_C(0x9E3779B97F4A7C15);
    }
    memcpy(input, test_chain_seed, 16u);
    input[16] = 'C';
    wr64(input + 17u, previous);
    wr64(input + 25u, folded);
    if (crypto_sha256(input, sizeof(input), digest) != 0) {
        SecureZeroMemory(input, sizeof(input));
        SecureZeroMemory(digest, sizeof(digest));
        return 0;
    }
    *out = rd64(digest);
    SecureZeroMemory(input, sizeof(input));
    SecureZeroMemory(digest, sizeof(digest));
    return 1;
}

int main(void)
{
    uint8_t program[TEST_PROGRAM_SIZE];
    uint8_t envelope[TEST_ENVELOPE_SIZE];
    uint8_t changed[TEST_ENVELOPE_SIZE];
    uint8_t output[64];
    uint8_t wrong_key[32];
    uint64_t expected_chain[TEST_BLOCK_COUNT];
    uint64_t running;
    DvmBlockEnvelopeView view;
    DvmBlockCache cache;
    const uint8_t *block;
    uint32_t block_size;
    uint32_t i;
    int result = 0;

    for (i = 0; i < TEST_PROGRAM_SIZE; ++i)
        program[i] = (uint8_t)(i * 73u + 19u);
    if (!build_envelope(program, TEST_PROGRAM_SIZE, envelope,
                        sizeof(envelope)))
        return 2;

    if (dvm_block_envelope_parse(envelope, sizeof(envelope), &view) !=
        DVM_BLOCK_OK)
        return 3;
    if (view.block_count != TEST_BLOCK_COUNT ||
        view.plaintext_size != TEST_PROGRAM_SIZE ||
        view.max_block_size != 48u || view.data_size != TEST_DATA_SIZE)
        return 4;
    if (dvm_block_cache_init(&cache, envelope, sizeof(envelope),
                             test_master_key) != DVM_BLOCK_OK)
        return 5;
    if (cache.current_index != DVM_BLOCK_NO_BLOCK || cache.chain_valid != 0)
        return 6;
    if (dvm_block_precompute_chain(&cache) != 0 || cache.chain_valid == 0)
        return 7;

    running = 0;
    for (i = 0; i < TEST_BLOCK_COUNT; ++i) {
        const uint8_t *record = envelope + TEST_TABLE_OFFSET +
                                i * DVM_BLOCK_RECORD_SIZE;
        uint32_t ciphertext_offset =
            (uint32_t)record[8] | ((uint32_t)record[9] << 8) |
            ((uint32_t)record[10] << 16) | ((uint32_t)record[11] << 24);
        expected_chain[i] = running;
        if (!chain_digest(running, envelope + ciphertext_offset,
                          test_sizes[i], &running))
            return 8;
        if (cache.chain[i] != expected_chain[i])
            return 9;
    }

    for (i = 0; i < TEST_BLOCK_COUNT; ++i) {
        block = dvm_block_cache_open(&cache, test_master_key,
                                     test_offsets[i], &block_size);
        if (block == NULL || block_size != test_sizes[i] ||
            memcmp(block, program + test_offsets[i], test_sizes[i]) != 0)
            return 11;
        if (cache.current_index != i ||
            cache.current_code_offset != test_offsets[i] ||
            cache.current_size != test_sizes[i])
            return 12;
        if (!all_zero(cache.window + test_sizes[i],
                      sizeof(cache.window) - test_sizes[i]))
            return 13;
        if (dvm_block_cache_read(&cache, test_master_key,
                                 test_offsets[i] + 1u, output,
                                 test_sizes[i] - 1u) != 0 ||
            memcmp(output, program + test_offsets[i] + 1u,
                   test_sizes[i] - 1u) != 0)
            return 14;
    }

    memset(output, 0xa5, sizeof(output));
    if (dvm_block_cache_read(&cache, test_master_key,
                             test_offsets[1] + test_sizes[1] - 1u,
                             output, 2u) != -1 || !all_zero(output, 2u))
        return 15;
    if (dvm_block_cache_read(&cache, test_master_key, TEST_PROGRAM_SIZE,
                             output, 1u) != -1 || !all_zero(output, 1u))
        return 16;

    /* Decision 5 proof: the envelope is sealed for a clean environment
     * (env_word 0, which the wiped cache carries), and EVERY block's GCM
     * open fails when the derivation is fed a nonzero environment word.
     * Nothing branches on the value -- the wrong key material simply never
     * authenticates. */
    if (dvm_block_cache_init(&cache, envelope, sizeof(envelope),
                             test_master_key) != DVM_BLOCK_OK)
        return 40;
    if (cache.env_word != 0)
        return 41;
    cache.env_word = UINT64_C(0x9E3779B97F4A7C15);
    for (i = 0; i < TEST_BLOCK_COUNT; ++i) {
        block = dvm_block_cache_open(&cache, test_master_key,
                                     test_offsets[i], &block_size);
        if (block != NULL || block_size != 0 ||
            !all_zero(cache.window, sizeof(cache.window)) ||
            cache.current_index != DVM_BLOCK_NO_BLOCK)
            return 42;
    }
    /* A nonzero single bit suffices: the fold is key material, not a
     * threshold comparison. */
    cache.env_word = 1u;
    block = dvm_block_cache_open(&cache, test_master_key,
                                 test_offsets[0], &block_size);
    if (block != NULL || cache.current_index != DVM_BLOCK_NO_BLOCK)
        return 43;
    /* Restoring the clean measurement opens every block again: the failures
     * left no persistent state behind. */
    cache.env_word = 0;
    for (i = 0; i < TEST_BLOCK_COUNT; ++i) {
        block = dvm_block_cache_open(&cache, test_master_key,
                                     test_offsets[i], &block_size);
        if (block == NULL || block_size != test_sizes[i] ||
            memcmp(block, program + test_offsets[i], test_sizes[i]) != 0)
            return 44;
    }
    /* Resident-hit semantics: an already authenticated block serves without
     * re-deriving (the word is fixed per execution in production, so a hit
     * is always same-env plaintext); the next MISS derives with whatever
     * the cache carries and fails. */
    cache.env_word = UINT64_C(0xDEADBEEF);
    block = dvm_block_cache_open(&cache, test_master_key,
                                 test_offsets[TEST_BLOCK_COUNT - 1u],
                                 &block_size);
    if (block == NULL || block_size != test_sizes[TEST_BLOCK_COUNT - 1u])
        return 45;              /* still resident: no re-derivation on a hit */
    block = dvm_block_cache_open(&cache, test_master_key,
                                 test_offsets[0], &block_size);
    if (block != NULL || cache.current_index != DVM_BLOCK_NO_BLOCK)
        return 46;              /* the miss faults closed */

    memcpy(wrong_key, test_master_key, sizeof(wrong_key));
    wrong_key[0] ^= 0x80u;
    if (dvm_block_cache_init(&cache, envelope, sizeof(envelope),
                             wrong_key) != DVM_BLOCK_ERROR_AUTHENTICATION)
        return 17;
    SecureZeroMemory(wrong_key, sizeof(wrong_key));

    memcpy(changed, envelope, sizeof(changed));
    changed[120] ^= 1u;
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_ERROR_AUTHENTICATION)
        return 18;

    memcpy(changed, envelope, sizeof(changed));
    changed[88] ^= 1u;
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_ERROR_AUTHENTICATION)
        return 19;

    memcpy(changed, envelope, sizeof(changed));
    changed[24] ^= 1u;
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_ERROR_AUTHENTICATION)
        return 20;

    memcpy(changed, envelope, sizeof(changed));
    changed[TEST_DATA_OFFSET + 3u] ^= 1u;
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_OK)
        return 21;
    block = dvm_block_cache_open(&cache, test_master_key, 0, &block_size);
    if (block != NULL || block_size != 0 ||
        !all_zero(cache.window, sizeof(cache.window)) ||
        cache.current_index != DVM_BLOCK_NO_BLOCK)
        return 22;

    memcpy(changed, envelope, sizeof(changed));
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_OK)
        return 23;
    changed[TEST_TABLE_OFFSET + 8u] ^= 0x80u;
    block = dvm_block_cache_open(&cache, test_master_key, 0, &block_size);
    if (block != NULL || block_size != 0 ||
        !all_zero(cache.window, sizeof(cache.window)))
        return 24;

    memcpy(changed, envelope, sizeof(changed));
    if (dvm_block_cache_init(&cache, changed, sizeof(changed),
                             test_master_key) != DVM_BLOCK_OK)
        return 25;
    changed[TEST_TABLE_OFFSET + 12u] ^= 1u;
    block = dvm_block_cache_open(&cache, test_master_key, 0, &block_size);
    if (block != NULL || block_size != 0 ||
        !all_zero(cache.window, sizeof(cache.window)))
        return 26;

    if (dvm_block_envelope_parse(envelope, sizeof(envelope) - 1u, &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 27;
    memcpy(changed, envelope, sizeof(changed));
    changed[136] = 1u;
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 28;
    changed[136] = 0u;
    changed[0] = 'X';
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 29;

    memcpy(changed, envelope, sizeof(changed));
    wr32(changed + TEST_TABLE_OFFSET, 1u);
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 32;

    memcpy(changed, envelope, sizeof(changed));
    wr32(changed + TEST_TABLE_OFFSET + 4u, test_sizes[0] - 1u);
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 33;

    memcpy(changed, envelope, sizeof(changed));
    wr32(changed + TEST_TABLE_OFFSET + 8u, TEST_DATA_OFFSET + 1u);
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 34;

    memcpy(changed, envelope, sizeof(changed));
    wr32(changed + 20u, 47u);
    if (dvm_block_envelope_parse(changed, sizeof(changed), &view) !=
        DVM_BLOCK_ERROR_FORMAT)
        return 35;

    if (dvm_block_cache_init(&cache, envelope, sizeof(envelope),
                             test_master_key) != DVM_BLOCK_OK)
        return 30;
    dvm_block_cache_close(&cache);
    if (cache.view.blob != NULL || cache.current_size != 0 ||
        cache.current_index != DVM_BLOCK_NO_BLOCK || cache.chain_valid != 0 ||
        cache.env_word != 0 ||
        !all_zero(cache.window, sizeof(cache.window)) ||
        !all_zero((const uint8_t *)cache.chain, sizeof(cache.chain)))
        return 31;

    SecureZeroMemory(program, sizeof(program));
    SecureZeroMemory(envelope, sizeof(envelope));
    SecureZeroMemory(changed, sizeof(changed));
    SecureZeroMemory(output, sizeof(output));
    puts("authenticated bytecode block vectors: PASS");
    return result;
}
