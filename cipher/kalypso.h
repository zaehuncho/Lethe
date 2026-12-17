/*
 * kalypso.h -- Kalypso (C port): ChaCha20 with per-build constants and an
 * output-word permutation.
 *
 * The core is the RFC 8439 ChaCha block function (rotations 16/12/8/7; 20
 * rounds = ChaCha20). With the standard sigma and no word permutation the
 * output equals RFC 8439 ChaCha20: tests/test_kalypso.py checks this against
 * the RFC 8439 vectors and the `cryptography` library, and the C KAT in
 * kalypso.c checks the RFC 8439 s2.3.2 block vector.
 *
 * The per-build sigma and word permutation only vary the keystream layout per
 * build. They are recoverable from the build and add no security; a
 * non-standard sigma is outside ChaCha20's published analysis.
 *
 * ROLE: an inner obfuscation/diffusion layer. AES-256-GCM is the outer
 * authenticated layer and provides the security; Kalypso never stands alone as
 * the protection of a secret. In the stub it is the memory guard's page cipher
 * (ChaCha12, standard sigma, no permutation, per-page key, zero nonce).
 *
 * Freestanding: 32-bit add/rotate/xor only. No tables, no CRT. Per-build params
 * (sigma, word-perm) come from the builder; the core here takes them as inputs
 * so the stub needs no SHA at cipher time.
 */
#ifndef KALYPSO_H
#define KALYPSO_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KALYPSO_STD_SIGMA "expand 32-byte k"   /* 16 bytes, RFC 8439 constant */

/*
 * One 64-byte keystream block (RFC 8439 ChaCha layout).
 *   key[32], nonce[12], counter (u32), rounds (even; 20 = ChaCha20),
 *   sigma[16] (domain constant), out[64].
 */
void kalypso_chacha_block(const uint8_t key[32], uint32_t counter,
                     const uint8_t nonce[12], int rounds,
                     const uint8_t sigma[16], uint8_t out[64]);

/*
 * Stream encrypt/decrypt (symmetric). `word_perm` is a 16-entry permutation of
 * 0..15 applied to each block's output words (pass NULL or identity for
 * canonical ChaCha20). counter0 is the starting block counter.
 */
void kalypso_crypt(const uint8_t key[32], int rounds, const uint8_t sigma[16],
              const uint8_t word_perm[16], const uint8_t nonce[12],
              uint32_t counter0, const uint8_t *in, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KALYPSO_H */
