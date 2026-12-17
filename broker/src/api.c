#include "api.h"

#include "aead.h"
#include "c25519.h"
#include "hash.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void broker_keys_from_state(broker *b)
{
    memset(&b->ks, 0, sizeof(b->ks));
    b->ks.tpm = strcmp(b->state->key_storage, "tpm") == 0;
    b->ks.sha1_padding = strcmp(b->state->seal_padding, "oaep-sha1") == 0;
    wcscpy_s(b->ks.seal_name, 64, b->state->seal_key_name);
    wcscpy_s(b->ks.tls_name, 64, b->state->tls_key_name);
}

int broker_new_device_key(broker *b)
{
    uint8_t seed[32];
    broker_state *s = b->state;
    int rc = -1;
    if (random_bytes(seed, sizeof(seed)) || ed25519_public_key(s->device_pubkey, seed)) {
        err_set("generating the device key failed");
        goto done;
    }
    if (ks_seal_seed(&b->ks, seed, s->device_key_sealed, sizeof(s->device_key_sealed),
                     &s->device_key_sealed_len))
        goto done;
    if (ks_tls_public(&b->ks, s->tls_pubkey)) goto done;
    strcpy_s(s->key_storage, sizeof(s->key_storage), b->ks.tpm ? "tpm" : "software");
    strcpy_s(s->seal_padding, sizeof(s->seal_padding),
             b->ks.sha1_padding ? "oaep-sha1" : "oaep-sha256");
    wcscpy_s(s->seal_key_name, 64, b->ks.seal_name);
    wcscpy_s(s->tls_key_name, 64, b->ks.tls_name);
    rc = 0;
done:
    secure_zero(seed, sizeof(seed));
    return rc;
}

/* The seed is in the clear only inside this function. */
static int device_sign(broker *b, const void *message, size_t length, uint8_t signature[64])
{
    uint8_t seed[32], public_key[32];
    int rc = -1;
    if (ks_unseal_seed(&b->ks, b->state->device_key_sealed, b->state->device_key_sealed_len,
                       seed))
        return -1;
    if (ed25519_public_key(public_key, seed) == 0
        && ct_equal(public_key, b->state->device_pubkey, 32)
        && ed25519_sign(signature, (const uint8_t *)message, length, seed) == 0)
        rc = 0;
    else
        err_set("the unsealed device key does not match the registered one");
    secure_zero(seed, sizeof(seed));
    return rc;
}

static void put_b64(sbuf *b, const char *name, const uint8_t *data, size_t length)
{
    sb_puts(b, ",\"");
    sb_puts(b, name);
    sb_puts(b, "\":\"");
    sb_b64(b, data, length);
    sb_putc(b, '"');
}

static void set_transport_error(api_error *err)
{
    memset(err, 0, sizeof(*err));
    err->transport = 1;
    err->retry_after = -1;
    strcpy_s(err->code, sizeof(err->code), "network_error");
    strncpy_s(err->message, sizeof(err->message), err_get(), _TRUNCATE);
}

/* POST JSON; on 200 hands back the body, otherwise fills err like ShardClientError. */
static int post(broker *b, const char *path, sbuf *body, int with_cert, http_response *response,
                api_error *err)
{
    const void *cert = NULL;
    int rc;
    memset(err, 0, sizeof(*err));
    err->retry_after = -1;
    if (body->failed) {
        err_set("out of memory");
        set_transport_error(err);
        return -1;
    }
    if (with_cert && b->state->client_certificate_len) {
        cert = ks_client_cert(&b->ks, b->state->client_certificate,
                              b->state->client_certificate_len);
        if (!cert) {
            set_transport_error(err);
            return -1;
        }
    }
    rc = http_request(&b->http, L"POST", path, body->data, body->len, cert, response);
    ks_free_cert(cert);
    if (rc) {
        set_transport_error(err);
        return -1;
    }
    if (response->status != 200) {
        err->status = response->status;
        err->retry_after = response->retry_after;
        if (json_get_string(response->body, response->body_len, "code", err->code,
                            sizeof(err->code)))
            strcpy_s(err->code, sizeof(err->code), "http_error");
        if (json_get_string(response->body, response->body_len, "message", err->message,
                            sizeof(err->message)))
            json_get_string(response->body, response->body_len, "error", err->message,
                            sizeof(err->message));
        http_response_free(response);
        return -1;
    }
    return 0;
}

static int malformed(api_error *err, const char *what)
{
    memset(err, 0, sizeof(*err));
    err->status = 200;
    err->retry_after = -1;
    strcpy_s(err->code, sizeof(err->code), "malformed_response");
    strncpy_s(err->message, sizeof(err->message), what, _TRUNCATE);
    return -1;
}

/* Store a fresh credential (issue / rechallenge / migrate response). */
static int store_credential(broker *b, http_response *r, api_error *err)
{
    broker_state *s = b->state;
    uint8_t envelope[1024], token[32], cert[8192];
    size_t envelope_len = 0, token_len = 0, cert_len = 0;
    char license[37];
    json_value v;
    int64_t issued_at = 0;
    if (json_get_b64(r->body, r->body_len, "envelope", envelope, sizeof(envelope), &envelope_len)
        || json_get_b64(r->body, r->body_len, "rechallenge_token", token, sizeof(token),
                        &token_len)
        || token_len != 32 || envelope_license_id(envelope, envelope_len, license))
        return malformed(err, "the credential response is malformed");
    if (json_member(r->body, r->body_len, "issued_at", &v) == 0 && v.type == JSON_NUMBER)
        json_int(&v, &issued_at);
    if (json_member(r->body, r->body_len, "client_certificate", &v) == 0
        && v.type == JSON_STRING
        && json_get_b64(r->body, r->body_len, "client_certificate", cert, sizeof(cert),
                        &cert_len))
        return malformed(err, "the client certificate is malformed");

    free(s->envelope);
    free(s->client_certificate);
    s->envelope = (uint8_t *)malloc(envelope_len);
    s->client_certificate = cert_len ? (uint8_t *)malloc(cert_len) : NULL;
    if (!s->envelope || (cert_len && !s->client_certificate)) return malformed(err, "out of memory");
    memcpy(s->envelope, envelope, envelope_len);
    s->envelope_len = envelope_len;
    if (cert_len) memcpy(s->client_certificate, cert, cert_len);
    s->client_certificate_len = cert_len;
    memcpy(s->rechallenge_token, token, 32);
    s->issued_at = issued_at;
    /* The canonical license ID is the envelope's (lowercase UUID), which is
     * what the server compares KR2 requests against. */
    strcpy_s(s->license_id, sizeof(s->license_id), license);
    secure_zero(token, sizeof(token));
    return 0;
}

static int signed_tls_fields(broker *b, sbuf *body, const char *operation,
                             const uint8_t nonce[32])
{
    sbuf transcript;
    uint8_t signature[64];
    int rc;
    sb_init(&transcript);
    tls_binding_transcript(&transcript, operation, b->state->device_pubkey, b->state->tls_pubkey,
                           nonce);
    rc = transcript.failed ? -1 : device_sign(b, transcript.data, transcript.len, signature);
    sb_free(&transcript);
    if (rc) return -1;
    put_b64(body, "tls_pubkey", b->state->tls_pubkey, 65);
    put_b64(body, "tls_signature", signature, 64);
    return 0;
}

int api_issue(broker *b, const char *license_id, api_error *err)
{
    sbuf body;
    uint8_t nonce[32], zero[32] = {0};
    http_response r;
    int rc;
    random_bytes(nonce, sizeof(nonce));
    sb_init(&body);
    sb_puts(&body, "{\"license_id\":");
    sb_json_string(&body, license_id);
    sb_puts(&body, ",\"hwid_vector\":");
    hwid_json(&body, &b->vector);
    put_b64(&body, "client_pubkey", b->state->device_pubkey, 32);
    put_b64(&body, "client_build_id", zero, 32);
    put_b64(&body, "nonce", nonce, 32);
    if (signed_tls_fields(b, &body, "issue", nonce)) {
        sb_free(&body);
        set_transport_error(err);
        return -1;
    }
    sb_putc(&body, '}');
    rc = post(b, "/api/shard/v3/issue", &body, 0, &r, err);
    sb_free(&body);
    if (rc) return -1;
    rc = store_credential(b, &r, err);
    http_response_free(&r);
    return rc;
}

int api_rechallenge(broker *b, api_error *err)
{
    sbuf body;
    uint8_t nonce[32];
    http_response r;
    int rc;
    random_bytes(nonce, sizeof(nonce));
    sb_init(&body);
    sb_puts(&body, "{\"rechallenge_token\":\"");
    sb_b64(&body, b->state->rechallenge_token, 32);
    sb_puts(&body, "\",\"hwid_vector\":");
    hwid_json(&body, &b->vector);
    put_b64(&body, "nonce", nonce, 32);
    if (signed_tls_fields(b, &body, "rechallenge", nonce)) {
        sb_free(&body);
        set_transport_error(err);
        return -1;
    }
    sb_putc(&body, '}');
    rc = post(b, "/api/shard/v3/rechallenge", &body, 1, &r, err);
    sb_free(&body);
    if (rc) return -1;
    rc = store_credential(b, &r, err);
    http_response_free(&r);
    return rc;
}

int api_migrate(broker *b, const char *migration_token, api_error *err)
{
    sbuf body;
    uint8_t nonce[32];
    http_response r;
    int rc;
    random_bytes(nonce, sizeof(nonce));
    sb_init(&body);
    sb_puts(&body, "{\"migration_token\":");
    sb_json_string(&body, migration_token);
    sb_puts(&body, ",\"new_hwid_vector\":");
    hwid_json(&body, &b->vector);
    put_b64(&body, "client_pubkey", b->state->device_pubkey, 32);
    put_b64(&body, "nonce", nonce, 32);
    if (signed_tls_fields(b, &body, "migrate", nonce)) {
        sb_free(&body);
        set_transport_error(err);
        return -1;
    }
    sb_putc(&body, '}');
    rc = post(b, "/api/shard/v3/migrate", &body, 0, &r, err);
    sb_free(&body);
    if (rc) return -1;
    rc = store_credential(b, &r, err);
    http_response_free(&r);
    return rc;
}

static int envelope_sha(broker *b, uint8_t out[32])
{
    return sha256(out, b->state->envelope, b->state->envelope_len);
}

int api_grant(broker *b, const char *build_id, uint8_t shard[32], int *score, int *advised,
              api_error *err)
{
    sbuf body, transcript;
    uint8_t recipient[32], recipient_pub[32], nonce[32], env_sha[32], hw_sha[32];
    uint8_t signature[64], info[64], sealed[256], opened[256];
    size_t info_len = 0, sealed_len = 0;
    int64_t timestamp = now_ms(), value = 0;
    http_response r;
    json_value v;
    int rc = -1, flag = 0;

    random_bytes(recipient, sizeof(recipient));          /* one X25519 key per request */
    random_bytes(nonce, sizeof(nonce));
    sb_init(&body);
    sb_init(&transcript);
    if (x25519_base(recipient_pub, recipient) || envelope_sha(b, env_sha)
        || hwid_hash(hw_sha, &b->vector)) {
        err_set("preparing the grant request failed");
        set_transport_error(err);
        goto done;
    }
    grant_transcript(&transcript, build_id, env_sha, hw_sha, recipient_pub, timestamp, nonce);
    if (transcript.failed || device_sign(b, transcript.data, transcript.len, signature)
        || grant_seal_info(info, &info_len, &transcript)) {
        set_transport_error(err);
        goto done;
    }
    sb_puts(&body, "{\"build_id\":");
    sb_json_string(&body, build_id);
    put_b64(&body, "envelope", b->state->envelope, b->state->envelope_len);
    sb_puts(&body, ",\"hwid_vector\":");
    hwid_json(&body, &b->vector);
    put_b64(&body, "recipient_pubkey", recipient_pub, 32);
    sb_puts(&body, ",\"timestamp_ms\":");
    sb_i64(&body, timestamp);
    put_b64(&body, "nonce", nonce, 32);
    put_b64(&body, "signature", signature, 64);
    sb_putc(&body, '}');
    if (post(b, "/api/shard/v3/grant", &body, 1, &r, err)) goto done;
    if (json_get_b64(r.body, r.body_len, "sealed_shard", sealed, sizeof(sealed), &sealed_len)
        || sealed_len != 32 + 32 + 16
        || hpke_open(opened, sealed, sealed_len, recipient, info, info_len)) {
        malformed(err, "the sealed shard does not open with this request's key");
        http_response_free(&r);
        goto done;
    }
    memcpy(shard, opened, 32);
    *score = 0;
    *advised = 0;
    if (json_member(r.body, r.body_len, "score", &v) == 0 && json_int(&v, &value) == 0)
        *score = (int)value;
    if (json_member(r.body, r.body_len, "rechallenge_advised", &v) == 0
        && json_bool(&v, &flag) == 0)
        *advised = flag;
    http_response_free(&r);
    rc = 0;
done:
    secure_zero(recipient, sizeof(recipient));
    secure_zero(opened, sizeof(opened));
    sb_free(&body);
    sb_free(&transcript);
    return rc;
}

int api_release(broker *b, const char *build_id, const uint8_t *hello, size_t hello_len,
                sbuf *frame, int *score, api_error *err, const launch_config *cfg)
{
    static const uint8_t legacy_hello[4] = {'V', 'S', 'H', '4'};
    static const uint8_t legacy_grant[4] = {'V', 'S', 'G', '4'};
    const uint8_t *hello_magic = cfg ? cfg->hello_magic : legacy_hello;
    const uint8_t *grant_magic = cfg ? cfg->grant_magic : legacy_grant;
    sbuf body, transcript, request;
    const uint8_t *client_key, *challenge;
    uint8_t build_raw[32], device_id[32], nonce[32], env_sha[32], hw_sha[32], req_sha[32];
    uint8_t signature[64], response[4096];
    size_t response_len = 0;
    int64_t timestamp = now_ms(), value = 0;
    http_response r;
    json_value v;
    int rc = -1;

    sb_init(&body);
    sb_init(&transcript);
    sb_init(&request);
    random_bytes(nonce, sizeof(nonce));
    if (parse_hello(hello, hello_len, hello_magic, &client_key, &challenge)) {
        err_set("the child did not send a VSH4 launch hello");
        set_transport_error(err);
        goto done;
    }
    if (hex_decode(build_raw, 32, NULL, build_id, 64) || kr2_device_id(device_id, b->state->device_pubkey)
        || kr2_encode_request(&request, build_raw, b->state->license_id, device_id, challenge,
                              client_key, (uint64_t)(timestamp / 1000))
        || sha256(req_sha, request.data, request.len) || envelope_sha(b, env_sha)
        || hwid_hash(hw_sha, &b->vector)) {
        err_set("building the KR2 request failed");
        set_transport_error(err);
        goto done;
    }
    release_transcript(&transcript, build_id, env_sha, hw_sha, req_sha, timestamp, nonce);
    if (transcript.failed || device_sign(b, transcript.data, transcript.len, signature)) {
        set_transport_error(err);
        goto done;
    }
    sb_puts(&body, "{\"build_id\":");
    sb_json_string(&body, build_id);
    put_b64(&body, "envelope", b->state->envelope, b->state->envelope_len);
    sb_puts(&body, ",\"hwid_vector\":");
    hwid_json(&body, &b->vector);
    put_b64(&body, "kr2_request", (const uint8_t *)request.data, request.len);
    sb_puts(&body, ",\"timestamp_ms\":");
    sb_i64(&body, timestamp);
    put_b64(&body, "nonce", nonce, 32);
    put_b64(&body, "signature", signature, 64);
    if (cfg) {
        /* Per-pack KR2 HKDF domains; the server seals with exactly these. */
        put_b64(&body, "kr2_salt_domain", cfg->kr2_salt_domain,
                sizeof(cfg->kr2_salt_domain));
        put_b64(&body, "kr2_info_domain", cfg->kr2_info_domain,
                sizeof(cfg->kr2_info_domain));
    }
    sb_putc(&body, '}');
    if (post(b, "/api/shard/v3/release", &body, 1, &r, err)) goto done;
    if (json_get_b64(r.body, r.body_len, "kr2_response", response, sizeof(response),
                     &response_len)
        || response_len == 0
        || grant_frame(frame, (const uint8_t *)request.data, request.len,
                       response, response_len, grant_magic)) {
        malformed(err, "the release response is malformed");
        http_response_free(&r);
        goto done;
    }
    *score = -1;
    if (json_member(r.body, r.body_len, "score", &v) == 0 && json_int(&v, &value) == 0)
        *score = (int)value;
    http_response_free(&r);
    rc = 0;
done:
    sb_free(&body);
    sb_free(&transcript);
    sb_free(&request);
    return rc;
}

int api_telemetry(broker *b, const telemetry_metrics *metrics, api_error *err)
{
    sbuf body, transcript;
    uint8_t nonce[32], env_sha[32], signature[64];
    int64_t timestamp = now_ms();
    http_response r;
    int rc = -1;
    sb_init(&body);
    sb_init(&transcript);
    random_bytes(nonce, sizeof(nonce));
    if (envelope_sha(b, env_sha)) {
        set_transport_error(err);
        goto done;
    }
    telemetry_transcript(&transcript, env_sha, timestamp, nonce, metrics);
    if (transcript.failed || device_sign(b, transcript.data, transcript.len, signature)) {
        set_transport_error(err);
        goto done;
    }
    sb_puts(&body, "{\"envelope\":\"");
    sb_b64(&body, b->state->envelope, b->state->envelope_len);
    sb_puts(&body, "\",\"timestamp_ms\":");
    sb_i64(&body, timestamp);
    put_b64(&body, "nonce", nonce, 32);
    sb_puts(&body, ",\"metrics\":");
    telemetry_metrics_json(&body, metrics);
    put_b64(&body, "signature", signature, 64);
    sb_putc(&body, '}');
    if (post(b, "/api/shard/v3/telemetry", &body, 1, &r, err)) goto done;
    http_response_free(&r);
    rc = 0;
done:
    sb_free(&body);
    sb_free(&transcript);
    return rc;
}

void api_error_text(const api_error *err, char *out, size_t cap)
{
    if (err->transport)
        snprintf(out, cap, "%s", err->message);
    else
        snprintf(out, cap, "HTTP %lu %s: %s", err->status, err->code, err->message);
}
