#include "bytecode_blocks.h"

#include <stddef.h>
#include <stdint.h>

#include "crypto.h"
#include "markers.h"

#define DVM_BLOCK_FLAGS_OFFSET          8u
#define DVM_BLOCK_COUNT_OFFSET         12u
#define DVM_BLOCK_PLAINTEXT_OFFSET     16u
#define DVM_BLOCK_MAX_SIZE_OFFSET      20u
#define DVM_BLOCK_PROGRAM_ID_OFFSET    24u
#define DVM_BLOCK_SALT_OFFSET          40u
#define DVM_BLOCK_CHAIN_SEED_OFFSET    56u
#define DVM_BLOCK_TABLE_OFFSET_OFFSET  72u
#define DVM_BLOCK_TABLE_SIZE_OFFSET    76u
#define DVM_BLOCK_DATA_OFFSET_OFFSET   80u
#define DVM_BLOCK_DATA_SIZE_OFFSET     84u
#define DVM_BLOCK_HEADER_PREFIX_SIZE   72u
#define DVM_BLOCK_TABLE_HASH_OFFSET    88u
#define DVM_BLOCK_META_TAG_OFFSET     120u
#define DVM_BLOCK_RESERVED_OFFSET     136u
#define DVM_BLOCK_NONCE_SIZE           12u
#define DVM_BLOCK_MATERIAL_SIZE        44u
#define DVM_BLOCK_AAD_SIZE            104u
#define DVM_BLOCK_CHAIN_GOLDEN UINT64_C(0x9E3779B97F4A7C15)

/* Per-pack domain bytes: patched into g_lethe_markers at pack time.  The block
 * format deliberately reuses the paged-VM marker domains: they are per-pack
 * random, the envelope magic separates the two formats, and one pack never
 * carries both runtimes.  Adding a dvm_blk_* family would grow the marker ABI
 * without gaining separation. */
#define DVM_META_INFO        g_lethe_markers.dvm_meta_info
#define DVM_BLOCK_INFO       g_lethe_markers.dvm_page_info
#define DVM_META_AAD_DOMAIN  g_lethe_markers.dvm_meta_aad
#define DVM_BLOCK_AAD_DOMAIN g_lethe_markers.dvm_page_aad
#define DVM_DOMAIN_LEN       LETHE_MARKER_DVM_INFO_LEN
#define DVM_AAD_DOMAIN_LEN   LETHE_MARKER_AAD_DOMAIN_LEN

static uint16_t dvm_rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t dvm_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t dvm_rd64(const uint8_t *p)
{
    uint32_t i;
    uint64_t value = 0;
    for (i = 0; i < 8u; ++i)
        value |= (uint64_t)p[i] << (i * 8u);
    return value;
}

static void dvm_wr32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void dvm_wr64(uint8_t *p, uint64_t value)
{
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        p[i] = (uint8_t)(value >> (i * 8u));
}

static void dvm_copy(uint8_t *out, const volatile uint8_t *in, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        out[i] = in[i];
}

static int dvm_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
    uint8_t difference = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        difference |= (uint8_t)(left[i] ^ right[i]);
    return difference == 0;
}

static void dvm_evict(DvmBlockCache *cache)
{
    orion_secure_wipe(cache->window, sizeof(cache->window));
    cache->current_index = DVM_BLOCK_NO_BLOCK;
    cache->current_code_offset = 0;
    cache->current_size = 0;
}

/* Per-block keys are
 * HKDF(master, salt, dvm_page_info | program_id | u32le(index) |
 * u64le(env_word)) -- the environment measurement is the trailing slot of
 * the indexed derivation, folded unconditionally (docs/VM_REDESIGN.md,
 * Decision 5).  The header-metadata derivation is indexless and envless:
 * prefix | program_id, exactly as the page format's. */
static int dvm_derive_material(const uint8_t master_key[32],
                               const uint8_t salt[16],
                               const volatile uint8_t *prefix, size_t prefix_size,
                               const uint8_t program_id[16],
                               uint32_t block_index, int include_index,
                               uint64_t env_word,
                               uint8_t material[DVM_BLOCK_MATERIAL_SIZE])
{
    uint8_t info[DVM_DOMAIN_LEN +
                 DVM_BLOCK_PROGRAM_ID_SIZE + sizeof(uint32_t) +
                 sizeof(uint64_t)];
    size_t info_size = prefix_size + DVM_BLOCK_PROGRAM_ID_SIZE;

    dvm_copy(info, prefix, prefix_size);
    dvm_copy(info + prefix_size, program_id, DVM_BLOCK_PROGRAM_ID_SIZE);
    if (include_index) {
        dvm_wr32(info + info_size, block_index);
        info_size += sizeof(uint32_t);
        dvm_wr64(info + info_size, env_word);
        info_size += sizeof(uint64_t);
    }
    if (crypto_hkdf_sha256(master_key, DVM_BLOCK_MASTER_KEY_SIZE,
                           salt, DVM_BLOCK_SALT_SIZE,
                           info, info_size,
                           material, DVM_BLOCK_MATERIAL_SIZE) != 0) {
        orion_secure_wipe(info, sizeof(info));
        orion_secure_wipe(material, DVM_BLOCK_MATERIAL_SIZE);
        return 0;
    }
    orion_secure_wipe(info, sizeof(info));
    return 1;
}

static void dvm_build_block_aad(const DvmBlockEnvelopeView *view,
                                uint32_t block_index, uint32_t code_offset,
                                uint32_t plain_size, uint32_t ciphertext_offset,
                                uint8_t out[DVM_BLOCK_AAD_SIZE])
{
    dvm_copy(out, DVM_BLOCK_AAD_DOMAIN, DVM_AAD_DOMAIN_LEN);
    dvm_copy(out + DVM_AAD_DOMAIN_LEN, view->blob,
             DVM_BLOCK_HEADER_PREFIX_SIZE);
    dvm_wr32(out + 88u, block_index);
    dvm_wr32(out + 92u, plain_size);
    dvm_wr32(out + 96u, ciphertext_offset);
    dvm_wr32(out + 100u, code_offset);
}

/* Canonical record geometry.  code_offsets cover [0, plaintext_size) without
 * gaps or overlap; ciphertext is packed contiguously at absolute blob offsets
 * in the same order. */
static int dvm_table_geometry_valid(const DvmBlockEnvelopeView *view,
                                  uint32_t *out_data_size,
                                  uint32_t *out_max_block_size)
{
    uint32_t index;
    uint32_t expected_code_offset;
    uint32_t expected_ciphertext;
    uint32_t total_size;
    uint32_t max_size;

    if (view->block_count == 0 || view->block_count > DVM_BLOCK_MAX_COUNT)
        return 0;
    expected_code_offset = 0;
    expected_ciphertext = view->data_offset;
    total_size = 0;
    max_size = 0;
    for (index = 0; index < view->block_count; ++index) {
        const uint8_t *record = view->table +
                                index * DVM_BLOCK_RECORD_SIZE;
        uint32_t code_offset = dvm_rd32(record);
        uint32_t plain_size = dvm_rd32(record + 4u);
        uint32_t ciphertext_offset = dvm_rd32(record + 8u);

        if (plain_size == 0 || plain_size > DVM_BLOCK_MAX_BLOCK_SIZE ||
            code_offset != expected_code_offset ||
            ciphertext_offset != expected_ciphertext ||
            plain_size > view->plaintext_size - expected_code_offset)
            return 0;
        if (ciphertext_offset > view->blob_size ||
            plain_size > view->blob_size - ciphertext_offset)
            return 0;
        if (plain_size > UINT32_MAX - total_size)
            return 0;
        total_size += plain_size;
        if (plain_size > max_size)
            max_size = plain_size;
        expected_code_offset += plain_size;
        expected_ciphertext += plain_size;
    }
    if (expected_code_offset != view->plaintext_size ||
        expected_ciphertext != view->data_offset + view->data_size)
        return 0;
    if (out_data_size != NULL)
        *out_data_size = total_size;
    if (out_max_block_size != NULL)
        *out_max_block_size = max_size;
    return 1;
}

/* O(1) post-init validation for the one record about to be used.  The table
 * was authenticated as a whole during init; these neighbor-edge checks keep a
 * later memory write from controlling ciphertext pointer arithmetic without
 * making every block fault-in scan the entire table. */
static int dvm_open_record_geometry_valid(const DvmBlockEnvelopeView *view,
                                          uint32_t block_index)
{
    const uint8_t *record;
    uint32_t code_offset;
    uint32_t plain_size;
    uint32_t ciphertext_offset;
    uint64_t code_end;
    uint64_t ciphertext_end;
    uint64_t data_end;

    if (block_index >= view->block_count)
        return 0;
    record = view->table + block_index * DVM_BLOCK_RECORD_SIZE;
    code_offset = dvm_rd32(record);
    plain_size = dvm_rd32(record + 4u);
    ciphertext_offset = dvm_rd32(record + 8u);
    code_end = (uint64_t)code_offset + plain_size;
    ciphertext_end = (uint64_t)ciphertext_offset + plain_size;
    data_end = (uint64_t)view->data_offset + view->data_size;

    if (plain_size == 0 || plain_size > DVM_BLOCK_MAX_BLOCK_SIZE ||
        code_offset >= view->plaintext_size ||
        code_end > view->plaintext_size ||
        ciphertext_offset < view->data_offset ||
        ciphertext_end > data_end || ciphertext_end > view->blob_size)
        return 0;

    if (block_index == 0) {
        if (code_offset != 0 || ciphertext_offset != view->data_offset)
            return 0;
    } else {
        const uint8_t *previous = view->table +
                                  (block_index - 1u) * DVM_BLOCK_RECORD_SIZE;
        uint32_t previous_code = dvm_rd32(previous);
        uint32_t previous_size = dvm_rd32(previous + 4u);
        uint32_t previous_ciphertext = dvm_rd32(previous + 8u);
        if ((uint64_t)previous_code + previous_size != code_offset ||
            (uint64_t)previous_ciphertext + previous_size != ciphertext_offset)
            return 0;
    }

    if (block_index + 1u == view->block_count) {
        if (code_end != view->plaintext_size || ciphertext_end != data_end)
            return 0;
    } else {
        const uint8_t *next = view->table +
                              (block_index + 1u) * DVM_BLOCK_RECORD_SIZE;
        if (code_end != dvm_rd32(next) ||
            ciphertext_end != dvm_rd32(next + 8u))
            return 0;
    }
    return 1;
}

DvmBlockStatus dvm_block_envelope_parse(const uint8_t *blob, size_t blob_size,
                                      DvmBlockEnvelopeView *out_view)
{
    DvmBlockEnvelopeView view;
    uint32_t data_size;
    uint32_t max_block_size;
    size_t i;

    if (out_view != NULL)
        orion_secure_wipe(out_view, sizeof(*out_view));
    if (blob == NULL || out_view == NULL)
        return DVM_BLOCK_ERROR_ARGUMENT;
    if (blob_size < DVM_BLOCK_HEADER_SIZE ||
        blob_size > (size_t)DVM_BLOCK_MAX_ENVELOPE_SIZE)
        return DVM_BLOCK_ERROR_FORMAT;
    if (blob[0] != 'D' || blob[1] != 'V' ||
        blob[2] != 'S' || blob[3] != 'B' ||
        dvm_rd16(blob + 4u) != DVM_BLOCK_VERSION ||
        dvm_rd16(blob + 6u) != DVM_BLOCK_HEADER_SIZE ||
        dvm_rd32(blob + DVM_BLOCK_FLAGS_OFFSET) != 0)
        return DVM_BLOCK_ERROR_FORMAT;

    view.blob = blob;
    view.blob_size = blob_size;
    view.flags = dvm_rd32(blob + DVM_BLOCK_FLAGS_OFFSET);
    view.block_count = dvm_rd32(blob + DVM_BLOCK_COUNT_OFFSET);
    view.plaintext_size = dvm_rd32(blob + DVM_BLOCK_PLAINTEXT_OFFSET);
    view.max_block_size = dvm_rd32(blob + DVM_BLOCK_MAX_SIZE_OFFSET);
    view.program_id = blob + DVM_BLOCK_PROGRAM_ID_OFFSET;
    view.salt = blob + DVM_BLOCK_SALT_OFFSET;
    view.chain_seed = blob + DVM_BLOCK_CHAIN_SEED_OFFSET;
    view.table_offset = dvm_rd32(blob + DVM_BLOCK_TABLE_OFFSET_OFFSET);
    view.table_size = dvm_rd32(blob + DVM_BLOCK_TABLE_SIZE_OFFSET);
    view.data_offset = dvm_rd32(blob + DVM_BLOCK_DATA_OFFSET_OFFSET);
    view.data_size = dvm_rd32(blob + DVM_BLOCK_DATA_SIZE_OFFSET);
    view.table_sha256 = blob + DVM_BLOCK_TABLE_HASH_OFFSET;
    view.metadata_tag = blob + DVM_BLOCK_META_TAG_OFFSET;

    if (view.block_count == 0 || view.block_count > DVM_BLOCK_MAX_COUNT ||
        view.plaintext_size == 0 ||
        view.plaintext_size > DVM_BLOCK_MAX_PLAINTEXT ||
        view.max_block_size == 0 ||
        view.max_block_size > DVM_BLOCK_MAX_BLOCK_SIZE ||
        view.max_block_size > view.plaintext_size)
        return DVM_BLOCK_ERROR_FORMAT;
    if (view.table_offset != DVM_BLOCK_HEADER_SIZE ||
        view.table_size != view.block_count * DVM_BLOCK_RECORD_SIZE ||
        view.data_offset != view.table_offset + view.table_size ||
        view.data_size != view.plaintext_size ||
        (uint64_t)view.data_offset + view.data_size != (uint64_t)blob_size)
        return DVM_BLOCK_ERROR_FORMAT;
    for (i = DVM_BLOCK_RESERVED_OFFSET; i < DVM_BLOCK_HEADER_SIZE; ++i) {
        if (blob[i] != 0)
            return DVM_BLOCK_ERROR_FORMAT;
    }

    view.table = blob + view.table_offset;
    view.data = blob + view.data_offset;
    if (!dvm_table_geometry_valid(&view, &data_size, &max_block_size) ||
        data_size != view.data_size || max_block_size != view.max_block_size)
        return DVM_BLOCK_ERROR_FORMAT;
    *out_view = view;
    return DVM_BLOCK_OK;
}

static DvmBlockStatus dvm_authenticate_metadata(
    const DvmBlockEnvelopeView *view, const uint8_t master_key[32])
{
    uint8_t table_hash[32];
    uint8_t material[DVM_BLOCK_MATERIAL_SIZE];
    uint8_t aad[DVM_AAD_DOMAIN_LEN + DVM_BLOCK_HEADER_SIZE];
    int ok;

    if (crypto_sha256(view->table, view->table_size, table_hash) != 0)
        return DVM_BLOCK_ERROR_AUTHENTICATION;
    if (!dvm_equal(table_hash, view->table_sha256, sizeof(table_hash))) {
        orion_secure_wipe(table_hash, sizeof(table_hash));
        return DVM_BLOCK_ERROR_AUTHENTICATION;
    }
    orion_secure_wipe(table_hash, sizeof(table_hash));
    if (!dvm_derive_material(master_key, view->salt,
                             DVM_META_INFO, DVM_DOMAIN_LEN,
                             view->program_id, 0, 0, 0, material))
        return DVM_BLOCK_ERROR_AUTHENTICATION;

    dvm_copy(aad, DVM_META_AAD_DOMAIN, DVM_AAD_DOMAIN_LEN);
    dvm_copy(aad + DVM_AAD_DOMAIN_LEN, view->blob,
             DVM_BLOCK_HEADER_SIZE);
    orion_secure_wipe(aad + DVM_AAD_DOMAIN_LEN +
                      DVM_BLOCK_META_TAG_OFFSET, DVM_BLOCK_TAG_SIZE);
    ok = crypto_aes256gcm_decrypt(
        material, material + DVM_BLOCK_MASTER_KEY_SIZE,
        NULL, 0, view->metadata_tag, NULL, aad, sizeof(aad)) == 0;
    orion_secure_wipe(material, sizeof(material));
    orion_secure_wipe(aad, sizeof(aad));
    return ok ? DVM_BLOCK_OK : DVM_BLOCK_ERROR_AUTHENTICATION;
}

DvmBlockStatus dvm_block_cache_init(DvmBlockCache *cache,
                                  const uint8_t *blob, size_t blob_size,
                                  const uint8_t master_key[32])
{
    DvmBlockStatus status;
    if (cache == NULL || master_key == NULL)
        return DVM_BLOCK_ERROR_ARGUMENT;
    dvm_block_cache_wipe(cache);
    status = dvm_block_envelope_parse(blob, blob_size, &cache->view);
    if (status != DVM_BLOCK_OK)
        return status;
    status = dvm_authenticate_metadata(&cache->view, master_key);
    if (status != DVM_BLOCK_OK) {
        dvm_block_cache_wipe(cache);
        return status;
    }
    cache->current_index = DVM_BLOCK_NO_BLOCK;
    return DVM_BLOCK_OK;
}

static uint32_t dvm_find_block(const DvmBlockEnvelopeView *view,
                               uint32_t code_offset)
{
    uint32_t low = 0;
    uint32_t high = view->block_count;

    while (low < high) {
        uint32_t middle = low + (high - low) / 2u;
        const uint8_t *record = view->table +
                                middle * DVM_BLOCK_RECORD_SIZE;
        uint32_t start = dvm_rd32(record);
        uint32_t size = dvm_rd32(record + 4u);
        if (code_offset < start) {
            high = middle;
        } else if (size == 0 || code_offset - start >= size) {
            low = middle + 1u;
        } else {
            return middle;
        }
    }
    return DVM_BLOCK_NO_BLOCK;
}

const uint8_t *dvm_block_cache_open(DvmBlockCache *cache,
                                    const uint8_t master_key[32],
                                    uint32_t code_offset,
                                    uint32_t *out_size)
{
    const uint8_t *record;
    uint32_t block_index;
    uint32_t start;
    uint32_t size;
    uint32_t offset;
    uint8_t material[DVM_BLOCK_MATERIAL_SIZE];
    uint8_t aad[DVM_BLOCK_AAD_SIZE];
    int ok;

    if (out_size != NULL)
        *out_size = 0;
    if (cache == NULL || master_key == NULL || out_size == NULL)
        return NULL;
    if (cache->view.blob == NULL)
        return NULL;
    /* As in the page cache, an already authenticated resident block is the
     * hot path and does not re-inspect the mutable table.  Table geometry is
     * rechecked below before faulting in a different block. */
    if (cache->current_index != DVM_BLOCK_NO_BLOCK &&
        code_offset >= cache->current_code_offset &&
        code_offset - cache->current_code_offset < cache->current_size) {
        *out_size = cache->current_size;
        return cache->window;
    }
    if (cache->view.block_count == 0 ||
        cache->view.block_count > DVM_BLOCK_MAX_COUNT) {
        dvm_evict(cache);
        return NULL;
    }
    block_index = dvm_find_block(&cache->view, code_offset);
    if (block_index == DVM_BLOCK_NO_BLOCK ||
        !dvm_open_record_geometry_valid(&cache->view, block_index)) {
        dvm_evict(cache);
        return NULL;
    }

    record = cache->view.table + block_index * DVM_BLOCK_RECORD_SIZE;
    start = dvm_rd32(record);
    size = dvm_rd32(record + 4u);
    offset = dvm_rd32(record + 8u);
    dvm_evict(cache);
    /* The environment word folds into every block key, unconditionally: a
     * nonzero measurement never opens a clean-sealed envelope, and there is
     * no branch on it here or anywhere else. */
    if (!dvm_derive_material(master_key, cache->view.salt,
                             DVM_BLOCK_INFO, DVM_DOMAIN_LEN,
                             cache->view.program_id, block_index, 1,
                             cache->env_word, material))
        return NULL;
    dvm_build_block_aad(&cache->view, block_index, start, size, offset, aad);
    ok = crypto_aes256gcm_decrypt(
        material, material + DVM_BLOCK_MASTER_KEY_SIZE,
        cache->view.blob + offset, size, record + 12u,
        cache->window, aad, sizeof(aad)) == 0;
    orion_secure_wipe(material, sizeof(material));
    orion_secure_wipe(aad, sizeof(aad));
    if (!ok) {
        dvm_evict(cache);
        return NULL;
    }
    cache->current_index = block_index;
    cache->current_code_offset = start;
    cache->current_size = size;
    *out_size = size;
    return cache->window;
}

int dvm_block_cache_read(DvmBlockCache *cache,
                         const uint8_t master_key[32],
                         uint32_t pc, uint8_t *out, uint32_t size)
{
    const uint8_t *block;
    uint32_t block_size;
    uint32_t within;

    if (cache == NULL || master_key == NULL || (out == NULL && size != 0))
        return -1;
    if (cache->view.blob == NULL || pc > cache->view.plaintext_size ||
        size > cache->view.plaintext_size - pc) {
        if (out != NULL)
            orion_secure_wipe(out, size);
        return -1;
    }
    if (size == 0)
        return 0;

    block = dvm_block_cache_open(cache, master_key, pc, &block_size);
    if (block == NULL) {
        orion_secure_wipe(out, size);
        return -1;
    }
    within = pc - cache->current_code_offset;
    if (within >= block_size || size > block_size - within) {
        orion_secure_wipe(out, size);
        return -1;
    }
    dvm_copy(out, block + within, size);
    return 0;
}

static uint64_t dvm_rotl64(uint64_t value, unsigned count)
{
    count &= 63u;
    return (value << count) | (value >> ((64u - count) & 63u));
}

static int dvm_chain_digest(const uint8_t seed[DVM_BLOCK_CHAIN_SEED_SIZE],
                            uint64_t previous,
                            const uint8_t *ciphertext, uint32_t size,
                            uint64_t *out)
{
    uint8_t input[DVM_BLOCK_CHAIN_SEED_SIZE + 1u + 8u + 8u];
    uint8_t digest[32];
    uint64_t folded = previous;
    uint32_t i;

    for (i = 0; i < size; ++i) {
        folded = dvm_rotl64(folded ^ (uint64_t)ciphertext[i], 7u);
        folded += DVM_BLOCK_CHAIN_GOLDEN;
    }
    dvm_copy(input, seed, DVM_BLOCK_CHAIN_SEED_SIZE);
    input[DVM_BLOCK_CHAIN_SEED_SIZE] = (uint8_t)'C';
    dvm_wr64(input + DVM_BLOCK_CHAIN_SEED_SIZE + 1u, previous);
    dvm_wr64(input + DVM_BLOCK_CHAIN_SEED_SIZE + 9u, folded);
    if (crypto_sha256(input, sizeof(input), digest) != 0) {
        orion_secure_wipe(input, sizeof(input));
        orion_secure_wipe(digest, sizeof(digest));
        return -1;
    }
    *out = dvm_rd64(digest);
    orion_secure_wipe(input, sizeof(input));
    orion_secure_wipe(digest, sizeof(digest));
    return 0;
}

uint64_t dvm_block_tape_fold(uint64_t tape, uint32_t block_index)
{
    return dvm_rotl64(tape ^ (uint64_t)block_index, 7u) +
           DVM_BLOCK_CHAIN_GOLDEN;
}

int dvm_block_precompute_chain(DvmBlockCache *cache)
{
    uint64_t running;
    uint32_t index;

    if (cache == NULL || cache->view.blob == NULL)
        return -1;
    orion_secure_wipe(cache->chain, sizeof(cache->chain));
    cache->chain_valid = 0;
    if (!dvm_table_geometry_valid(&cache->view, NULL, NULL))
        return -1;

    running = 0;
    for (index = 0; index < cache->view.block_count; ++index) {
        const uint8_t *record = cache->view.table +
                                index * DVM_BLOCK_RECORD_SIZE;
        uint32_t size = dvm_rd32(record + 4u);
        uint32_t offset = dvm_rd32(record + 8u);
        cache->chain[index] = running;
        if (dvm_chain_digest(cache->view.chain_seed, running,
                             cache->view.blob + offset, size,
                             &running) != 0) {
            orion_secure_wipe(cache->chain, sizeof(cache->chain));
            cache->chain_final = 0;
            return -1;
        }
    }
    cache->chain_final = running;
    cache->chain_valid = 1;
    return 0;
}

int dvm_block_chain_verify(const DvmBlockCache *cache, uint32_t block_index)
{
    const uint8_t *record;
    uint32_t size;
    uint32_t offset;
    uint64_t recomputed;
    uint64_t expected;

    if (cache == NULL || cache->view.blob == NULL || !cache->chain_valid ||
        block_index >= cache->view.block_count)
        return -1;
    record = cache->view.table + block_index * DVM_BLOCK_RECORD_SIZE;
    size = dvm_rd32(record + 4u);
    offset = dvm_rd32(record + 8u);
    if (dvm_chain_digest(cache->view.chain_seed, cache->chain[block_index],
                         cache->view.blob + offset, size,
                         &recomputed) != 0)
        return -1;
    expected = (block_index + 1u < cache->view.block_count)
               ? cache->chain[block_index + 1u]
               : cache->chain_final;
    return recomputed == expected ? 0 : -1;
}

void dvm_block_cache_wipe(DvmBlockCache *cache)
{
    if (cache != NULL) {
        orion_secure_wipe(cache, sizeof(*cache));
        cache->current_index = DVM_BLOCK_NO_BLOCK;
    }
}

void dvm_block_cache_close(DvmBlockCache *cache)
{
    dvm_block_cache_wipe(cache);
}
