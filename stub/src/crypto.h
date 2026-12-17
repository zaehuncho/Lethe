/*
 * Lethe stub crypto -- in-house SHA-256, HMAC/HKDF-SHA256 and AES-256-GCM
 * (crypto.c) for the runtime loader and the memory-guard module, plus the
 * process CSPRNG. No third-party crypto, and deliberately NOT the hash-pinned
 * libcrypto used by the host app's Ed25519 path. The only OS crypto the stub
 * binds is ProcessPrng (bcryptprimitives.dll, a KnownDLL) and, on the KR2
 * launch-bound path only, CNG from System32 (bootstrap/system_bcrypt.h).
 *
 * All functions return 0 on success, nonzero on failure.
 */
#ifndef LETHE_CRYPTO_H
#define LETHE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include "pack_info.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 one-shot: out[32] = SHA256(data[0..len)). */
int crypto_sha256(const void *data, size_t len, uint8_t out[32]);

/* HMAC-SHA256 over the concatenation m1 || m2 (either part may be empty).
 * The memory guard's keyed per-page tags use it to MAC a small header plus a
 * page in place, without copying the page. */
int crypto_hmac_sha256_2(const uint8_t *key, size_t key_len,
                         const void *m1, size_t m1_len,
                         const void *m2, size_t m2_len, uint8_t out[32]);

/* RFC 5869 HKDF-SHA256 (extract + expand). out_len bytes of key material. */
int crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len);

/* AES-256-GCM authenticated decrypt. Writes ct_len bytes to out_pt and returns
 * nonzero if the tag does not verify (out_pt must have room for ct_len bytes).
 * aad/aad_len supply additional authenticated data (may be NULL/0). */
int crypto_aes256gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *ct, size_t ct_len,
                             const uint8_t tag[16], uint8_t *out_pt,
                             const void *aad, size_t aad_len);

/* Two-pass AES-256-GCM for callers that must not materialize a whole plaintext
 * unit at once (memguard's first-touch section split). stream_begin verifies
 * the tag over the complete ciphertext FIRST and returns nonzero (state wiped,
 * nothing decrypted) on mismatch; only after a successful begin does
 * stream_xor yield CTR plaintext, in order, chunk by chunk. stream_end wipes
 * the expanded key and keystream. Same construction and AAD as
 * crypto_aes256gcm_decrypt, so the two are interchangeable per unit. */
typedef struct crypto_gcm_stream {
    uint32_t rk[60];     /* expanded AES-256 key schedule                     */
    uint8_t  ctr[16];    /* current counter block                             */
    uint8_t  ks[16];     /* keystream for ctr                                 */
    uint32_t used;       /* bytes of ks consumed (16 => refill)               */
} crypto_gcm_stream;

int  crypto_aes256gcm_stream_begin(crypto_gcm_stream *st, const uint8_t key[32],
                                   const uint8_t nonce[12],
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t tag[16],
                                   const void *aad, size_t aad_len);
void crypto_aes256gcm_stream_xor(crypto_gcm_stream *st, const uint8_t *in,
                                 uint8_t *out, size_t len);
void crypto_aes256gcm_stream_end(crypto_gcm_stream *st);

/* Incremental SHA-256 (the stub's own implementation; no OS call). Used by
 * the loader's image measurement, which runs before any IAT call. */
typedef struct crypto_sha256_stream {
    uint32_t st[8];
    uint8_t  buf[64];
    uint64_t total;
    size_t   n;
} crypto_sha256_stream;

void crypto_sha256_begin(crypto_sha256_stream *s);
void crypto_sha256_feed(crypto_sha256_stream *s, const void *data, size_t len);
void crypto_sha256_end(crypto_sha256_stream *s, uint8_t out[32]);

/* Keyed runtime-integrity MAC (RR-24/PK-3).
 *
 *   MAC = SHA256(key16 || len64le || bytes)[0:8],  len64le = byte length of
 *   the data as a little-endian uint64.
 *
 * Replaces the unkeyed CRC32 the memguard page check and the tamperguard
 * self-integrity check used to verify with. CRC32 is linear: an attacker who
 * patches protected bytes can fix the checksum up afterwards through four dead
 * bytes (the red-team forge), so detection required a keyed primitive. The key
 * is a per-boot CSPRNG output that lives only inside the locked, guard-page-
 * flanked monitor contexts; forgery now requires reading that memory first.
 *
 * crypto_integrity_mac returns the 64-bit tag (digest[0:8] little-endian).
 * crypto_integrity_verify returns 0 when the recomputed tag matches `expected`,
 * nonzero on mismatch; the comparison is a single 64-bit xor-fold -- no
 * byte-at-a-time early exit, so timing does not depend on the match length.
 * Neither function is a general-purpose MAC interface: the inputs are the
 * stub's own code/pages, never attacker-chosen oracle material (the same
 * SECURITY INVARIANT as the rest of this file). */
uint64_t crypto_integrity_mac(const uint8_t key[16], const void *data,
                              size_t len);
int crypto_integrity_verify(const uint8_t key[16], const void *data,
                            size_t len, uint64_t expected);

/* Derive the runtime AES key, binding it to the measured image:
 *   mask    = HKDF-SHA256(ikm  = measurement || shard_term,
 *                         salt = pi->kdf_salt,
 *                         info = hkdf_codehash (per-pack label))
 *   out_key = pi->aes_key_enc XOR mask
 * measurement is the loader's image measurement (pe_loader_measure: the whole
 * mapped stub .text plus the headers, TLS directory, import descriptors and
 * relocation table the Windows loader acts on). shard_term is the 32-byte
 * server shard (static VSG3) or its KR2 anchor fold, and NULL on a build
 * without a server shard. The measurement and the shard go through ONE HKDF,
 * so nobody without the shard can compute the mask for edited code: the
 * re-mask of aes_key_enc that the old XOR-of-masks binding allowed (red-team
 * RR-1/RR-2) needs the shard. Runs as DVM_PROG_DERIVE_KEY; mirrors
 * packer/container.py code_binding_mask byte for byte. */
int crypto_derive_key(const PackInfo *pi, const uint8_t measurement[32],
                      const uint8_t *shard_term, uint8_t out_key[32]);

/* Launch-bound (KR2) anchor fold: the value XORed into the unpack key in place
 * of the raw server shard.
 *   out = HKDF-SHA256(ikm = shard, salt = anchor_domain, info = release_pubkey)
 * anchor_domain is the per-pack g_lethe_markers.kr2_anchor_domain without its
 * NUL; release_pubkey is the baked 65-byte SEC1 key. The fold is one-way: a
 * shard and its fold under one release key say nothing about which shard
 * folds to the same value under another key (that is a preimage of HKDF), so
 * a swapped key cannot be compensated by choosing the released shard. Mirrors
 * packer/container.py kr2_anchor_fold byte for byte. */
int lethe_kr2_anchor_fold(const uint8_t *anchor_domain, size_t anchor_domain_len,
                          const uint8_t shard[32],
                          const uint8_t release_pubkey[65],
                          uint8_t out[32]);

/* --- per-unit subkey derivation (defense in depth) -------------------------
 * Distinct AES-256 subkeys derived from the master key that crypto_derive_key()
 * recovers, so recovering one unit's key never exposes the master key or the
 * other units. Mirror the Python builder byte-for-byte (packer/payload.py
 * _derive_section_key / _derive_meta_key; labels canonical in
 * packer/container.py). Return 0 on success, nonzero on failure. */

/* Per-section subkey:
 *   HKDF-SHA256(ikm = master_key, salt, info = "Lethe-v1-section" || rva_LE).
 * Pass the section's ORIGINAL RVA (SectionDesc.rva) -- the same value the builder
 * used and that is bound as the section's GCM AAD. */
int lethe_derive_section_key(const uint8_t master_key[32], const uint8_t salt[16],
                             uint32_t section_rva, uint8_t out_key[32]);

/* Metadata-envelope subkey:
 *   HKDF-SHA256(ikm = master_key, salt, info = "Lethe-v1-meta"). */
int lethe_derive_meta_key(const uint8_t master_key[32], const uint8_t salt[16],
                          uint8_t out_key[32]);

/* Secure zeroization (volatile; not optimized away). Wipe recovered master keys
 * and derived subkeys after use. */
void orion_secure_wipe(void *ptr, size_t len);

/* Fill buf[0..len) with cryptographically secure random bytes from ProcessPrng
 * (bcryptprimitives.dll, a KnownDLL). The stub imports it statically so the
 * dependency is resolved before DllMain; bcrypt.dll is never imported. */
int crypto_csprng(void *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LETHE_CRYPTO_H */
