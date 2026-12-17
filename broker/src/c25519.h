/* Curve25519 arithmetic: Ed25519 signing (RFC 8032) and X25519 (RFC 7748).
 *
 * Derived from TweetNaCl (Bernstein, van Gastel, Janssen, Lange, Schwabe,
 * Smetsers; public domain). See THIRD_PARTY_NOTICES.md. Changes from the
 * original: SHA-512 comes from CNG (hash.c) instead of TweetNaCl's own, the
 * signing API is detached (signature only, message not copied), the key is
 * the 32-byte RFC 8032 seed, and all temporaries holding secret material are
 * wiped before return. Signature verification is not included: the broker
 * only signs.
 */
#ifndef LETHE_BROKER_C25519_H
#define LETHE_BROKER_C25519_H

#include <stddef.h>
#include <stdint.h>

/* RFC 8032 Ed25519: public key from a 32-byte seed. Returns 0 on success. */
int ed25519_public_key(uint8_t public_key[32], const uint8_t seed[32]);

/* RFC 8032 Ed25519 (pure, no context): 64-byte signature over message. */
int ed25519_sign(uint8_t signature[64], const uint8_t *message, size_t length,
                 const uint8_t seed[32]);

/* RFC 7748 X25519: out = scalar * point (u-coordinate). Returns 0 unless the
 * result is the all-zero value (small-order input), which callers must refuse. */
int x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);

/* X25519 public key for a private scalar (scalar * 9). */
int x25519_base(uint8_t out[32], const uint8_t scalar[32]);

#endif
