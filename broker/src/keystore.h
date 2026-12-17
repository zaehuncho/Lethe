/* Device keys under CNG key storage.
 *
 * Two persisted, non-exportable keys per registration, in the
 * "Microsoft Platform Crypto Provider" (the TPM) when one is usable,
 * otherwise in the "Microsoft Software Key Storage Provider" with a warning:
 *
 *   <name>-seal  RSA-2048, decrypt only. Encrypts the 32-byte Ed25519 device
 *                seed at rest (RSA-OAEP). The seed exists in clear only for
 *                the moment a request is signed, then is wiped.
 *   <name>-tls   ECDSA P-256, sign only. The mutual-TLS client key: the server
 *                issues the device certificate on it (tls_pubkey), and
 *                Schannel signs the handshake with it inside the KSP.
 *
 * Ed25519 itself cannot live in the TPM or be used by Schannel, which is why
 * the device key is sealed rather than held and the TLS key is separate. */
#ifndef LETHE_BROKER_KEYSTORE_H
#define LETHE_BROKER_KEYSTORE_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

typedef struct {
    int tpm;                     /* 1: Platform Crypto Provider; 0: software KSP */
    int sha1_padding;            /* RSA-OAEP hash: 0 = SHA-256, 1 = SHA-1 (older TPMs) */
    wchar_t seal_name[64];
    wchar_t tls_name[64];
} keystore;

/* force_software: skip the TPM (tests, or machines where it misbehaves). */
int ks_create(keystore *ks, int force_software);
const wchar_t *ks_provider(const keystore *ks);
int ks_seal_seed(const keystore *ks, const uint8_t seed[32], uint8_t *out, size_t cap,
                 size_t *out_len);
int ks_unseal_seed(const keystore *ks, const uint8_t *in, size_t length, uint8_t seed[32]);
int ks_tls_public(const keystore *ks, uint8_t sec1[65]);
/* A CERT_CONTEXT for a DER certificate whose private key is the TLS key. */
const void *ks_client_cert(const keystore *ks, const uint8_t *der, size_t length);
void ks_free_cert(const void *cert);
/* Delete both keys; 0 when they are gone (an absent key counts as gone). */
int ks_delete(const keystore *ks);

#endif
