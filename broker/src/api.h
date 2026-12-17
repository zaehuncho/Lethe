/* The v3 client protocol, call for call with shard_server/client.py
 * (issue, rechallenge, migrate, grant, release, telemetry), always using the
 * TPM-bound TLS key form: issue/rechallenge/migrate send tls_pubkey signed by
 * the device key, and every authenticated call
 * presents the P-256 device certificate. */
#ifndef LETHE_BROKER_API_H
#define LETHE_BROKER_API_H

#include "codec.h"
#include "http.h"
#include "keystore.h"
#include "state.h"

typedef struct {
    http_client http;
    keystore ks;
    broker_state *state;          /* the credential lives here and is updated in place */
    hwid_vector vector;
} broker;

typedef struct {
    unsigned long status;         /* 0 for transport failures */
    int transport;                /* 1: no HTTP answer (network, TLS, pin) */
    char code[64];
    char message[256];
    long retry_after;
} api_error;

/* Fill b->ks names/provider from the state. */
void broker_keys_from_state(broker *b);

/* New device key: seed generated, public key derived, seed sealed under the
 * KSP and wiped. Fills state device_pubkey/device_key_sealed/tls_pubkey. */
int broker_new_device_key(broker *b);

int api_issue(broker *b, const char *license_id, api_error *err);
int api_rechallenge(broker *b, api_error *err);
int api_migrate(broker *b, const char *migration_token, api_error *err);
int api_grant(broker *b, const char *build_id, uint8_t shard[32], int *score, int *advised,
              api_error *err);
/* ``cfg`` carries the pack's launch sidecar values; NULL means a pre-variance
 * build, which speaks the legacy "VSH4"/"VSG4" + placeholder HKDF domains. */
int api_release(broker *b, const char *build_id, const uint8_t *hello, size_t hello_len,
                sbuf *frame, int *score, api_error *err, const launch_config *cfg);
int api_telemetry(broker *b, const telemetry_metrics *metrics, api_error *err);

void api_error_text(const api_error *err, char *out, size_t cap);

#endif
