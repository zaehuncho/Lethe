/* ChaCha20-Poly1305 (RFC 8439) and HPKE base-mode open (RFC 9180) for the
 * suite the shard server seals grants with: DHKEM(X25519, HKDF-SHA256),
 * HKDF-SHA256, ChaCha20-Poly1305. */
#ifndef LETHE_BROKER_AEAD_H
#define LETHE_BROKER_AEAD_H

#include <stddef.h>
#include <stdint.h>

void chacha20_xor(uint8_t *out, const uint8_t *in, size_t length, const uint8_t key[32],
                  uint32_t counter, const uint8_t nonce[12]);
void poly1305(uint8_t tag[16], const uint8_t *message, size_t length, const uint8_t key[32]);

/* out = ciphertext || tag (length + 16). */
int chacha20poly1305_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *plaintext, size_t length);
/* in = ciphertext || tag; writes in_len - 16 bytes. Returns 0 only if the tag holds. */
int chacha20poly1305_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *in, size_t in_len);

/* sealed = enc (32) || ciphertext || tag; out gets sealed_len - 48 bytes. */
int hpke_open(uint8_t *out, const uint8_t *sealed, size_t sealed_len,
              const uint8_t recipient_private[32], const uint8_t *info, size_t info_len);

/* Test helper: seal with a caller-chosen ephemeral key (deterministic vectors). */
int hpke_seal_with_ephemeral(uint8_t *sealed, const uint8_t *plaintext, size_t length,
                             const uint8_t recipient_public[32],
                             const uint8_t ephemeral_private[32],
                             const uint8_t *info, size_t info_len);

#endif
