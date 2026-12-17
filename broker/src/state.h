/* Broker state: what a registered device keeps between runs.
 *
 * Same fields as tools/shard_broker.py (server, pin_pem, telemetry,
 * license_id, envelope, rechallenge_token, issued_at, client_certificate),
 * except that the Ed25519 device key is never stored in the clear: it is
 * "device_key_sealed", encrypted under a non-exportable RSA key in the TPM
 * (or the software KSP). Added: the KSP key names, which provider holds them,
 * the device and TLS public keys, and the pinned CA PEM itself (so swapping
 * the file on disk cannot change what is pinned). The whole JSON document is
 * DPAPI-protected (user scope) in %LOCALAPPDATA%\LetheShardBroker. */
#ifndef LETHE_BROKER_STATE_H
#define LETHE_BROKER_STATE_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#include "codec.h"

#define STATE_FILE L"broker-native-state.bin"

typedef struct {
    char server[512];
    char pin_pem[1024];                /* path it was registered with (informational) */
    char *pin_pem_data;                /* PEM text: the pinned trust anchors */
    int telemetry;
    char license_id[64];
    uint8_t *envelope;
    size_t envelope_len;
    uint8_t rechallenge_token[32];
    int64_t issued_at;
    uint8_t *client_certificate;
    size_t client_certificate_len;
    uint8_t device_pubkey[32];
    uint8_t device_key_sealed[1024];
    size_t device_key_sealed_len;
    uint8_t tls_pubkey[65];
    char key_storage[16];              /* "tpm" | "software" */
    wchar_t seal_key_name[64];
    wchar_t tls_key_name[64];
    char seal_padding[16];             /* "oaep-sha256" | "oaep-sha1" */
} broker_state;

void state_init(broker_state *s);
void state_free(broker_state *s);
int state_to_json(sbuf *out, const broker_state *s);
int state_from_json(broker_state *s, const char *json, size_t length);

/* DPAPI file I/O. dir is created if needed; writes are atomic (temp + rename). */
int state_save(const wchar_t *dir, const broker_state *s);
int state_load(const wchar_t *dir, broker_state *s);
int state_exists(const wchar_t *dir);
int state_delete(const wchar_t *dir);
/* %LOCALAPPDATA%\LetheShardBroker (caller frees). */
wchar_t *state_default_dir(void);

#endif
