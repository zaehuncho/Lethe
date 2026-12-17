/* Authenticated block-window ABI for selected-function Daedalus bytecode. */
#ifndef LETHE_BYTECODE_BLOCKS_H
#define LETHE_BYTECODE_BLOCKS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DVM_BLOCK_MAGIC_SIZE          4u
#define DVM_BLOCK_VERSION             1u
#define DVM_BLOCK_HEADER_SIZE         160u
#define DVM_BLOCK_RECORD_SIZE         28u
#define DVM_BLOCK_MAX_BLOCK_SIZE      (64u * 1024u)
#define DVM_BLOCK_MAX_COUNT           4096u
#define DVM_BLOCK_MAX_PLAINTEXT       (16u * 1024u * 1024u)
#define DVM_BLOCK_MAX_ENVELOPE_SIZE   (DVM_BLOCK_HEADER_SIZE + \
        DVM_BLOCK_MAX_COUNT * DVM_BLOCK_RECORD_SIZE + \
        DVM_BLOCK_MAX_PLAINTEXT)
#define DVM_BLOCK_MASTER_KEY_SIZE     32u
#define DVM_BLOCK_PROGRAM_ID_SIZE     16u
#define DVM_BLOCK_SALT_SIZE           16u
#define DVM_BLOCK_CHAIN_SEED_SIZE     16u
#define DVM_BLOCK_TAG_SIZE            16u
#define DVM_BLOCK_NO_BLOCK            UINT32_MAX

typedef enum DvmBlockStatus {
    DVM_BLOCK_OK = 0,
    DVM_BLOCK_ERROR_ARGUMENT = 1,
    DVM_BLOCK_ERROR_FORMAT = 2,
    DVM_BLOCK_ERROR_AUTHENTICATION = 3,
    DVM_BLOCK_ERROR_RANGE = 4,
    DVM_BLOCK_ERROR_BUFFER = 5
} DvmBlockStatus;

typedef struct DvmBlockEnvelopeView {
    const uint8_t *blob;
    size_t blob_size;
    uint32_t flags;
    uint32_t block_count;
    uint32_t plaintext_size;
    uint32_t max_block_size;
    const uint8_t *program_id;
    const uint8_t *salt;
    const uint8_t *chain_seed;
    const uint8_t *table;
    const uint8_t *data;
    const uint8_t *table_sha256;
    const uint8_t *metadata_tag;
    uint32_t table_offset;
    uint32_t table_size;
    uint32_t data_offset;
    uint32_t data_size;
} DvmBlockEnvelopeView;

/* One caller-owned window per active VM execution.  It never stores the master
 * key; the caller can reconstruct that key from key_scatter only on a miss and
 * wipe it immediately after this call returns. chain[i] is the path-independent
 * chain input for block i, as in rolling-v2 compute_chain; chain_final is the
 * fold after the last block (the "next link" the last block's entry check
 * verifies against).
 *
 * env_word is the per-execution environment measurement (docs/VM_REDESIGN.md,
 * Decision 5): every block key derivation folds it as the trailing u64le of
 * the HKDF info, unconditionally.  The owning VM measures it once per entry
 * and the copy lives here because the fault-in path reaches only this cache.
 * A clean environment reads zero, which is what the packer sealed with; any
 * nonzero measurement derives keys that cannot open the envelope -- there is
 * no branch on the value anywhere. */
typedef struct DvmBlockCache {
    DvmBlockEnvelopeView view;
    uint8_t window[DVM_BLOCK_MAX_BLOCK_SIZE];
    uint64_t chain[DVM_BLOCK_MAX_COUNT];
    uint64_t chain_final;
    uint64_t env_word;
    uint32_t current_index;
    uint32_t current_code_offset;
    uint32_t current_size;
    uint32_t chain_valid;
} DvmBlockCache;

/* Strict structural parse only.  Authentication happens during cache init. */
DvmBlockStatus dvm_block_envelope_parse(const uint8_t *blob, size_t blob_size,
                                      DvmBlockEnvelopeView *out_view);

/* Parse and authenticate the header plus complete block table. */
DvmBlockStatus dvm_block_cache_init(DvmBlockCache *cache,
                                  const uint8_t *blob, size_t blob_size,
                                  const uint8_t master_key[32]);

/* Find the canonical block containing code_offset, authenticate and decrypt it
 * on a miss, and return the start of the resident block.  Returns NULL when no
 * record covers the offset or on any format/authentication failure. */
const uint8_t *dvm_block_cache_open(DvmBlockCache *cache,
                                    const uint8_t master_key[32],
                                    uint32_t code_offset,
                                    uint32_t *out_size);

/* Read inside the resident block containing pc.  A read that would cross the
 * block boundary is a fault: out[0..size) is wiped and -1 is returned. */
int dvm_block_cache_read(DvmBlockCache *cache,
                         const uint8_t master_key[32],
                         uint32_t pc, uint8_t *out, uint32_t size);

/* Precompute chain[i] over each ciphertext block, in canonical record order:
 * chain[0]=0, chain[i]=digest(chain[i-1], ct_block[i-1]). */
int dvm_block_precompute_chain(DvmBlockCache *cache);

/* Carried-tape fold applied once per newly resident block:
 * tape = rotl64(tape ^ block_index, 7) + GOLDEN.  Same GOLDEN constant the
 * chain digest uses; the tape is a per-run attestation register (stage-1
 * plumbing for the VM, wiped with it). */
uint64_t dvm_block_tape_fold(uint64_t tape, uint32_t block_index);

/* Verify one chain link at block entry: recompute the digest over the
 * CURRENT ciphertext bytes of block `block_index`, seeded with the
 * precomputed chain input chain[block_index], and require it to reproduce
 * the next precomputed link (chain[block_index + 1], or chain_final for the
 * last block).  Path-independent and inductive: entering block i in any
 * order attests link i, so a ciphertext or chain-table byte patched after
 * precomputation faults the first entry of the corrupted block's link.
 * Returns 0 on match, -1 on any failure. */
int dvm_block_chain_verify(const DvmBlockCache *cache, uint32_t block_index);

/* Wipe the cached plaintext, chain state, and all parser state. */
void dvm_block_cache_wipe(DvmBlockCache *cache);
void dvm_block_cache_close(DvmBlockCache *cache);

#ifdef __cplusplus
}
#endif

#endif /* LETHE_BYTECODE_BLOCKS_H */
