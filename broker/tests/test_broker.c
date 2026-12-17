/* CTest unit tests for the native broker. Vectors come from the RFCs and from
 * the Python reference implementation (tests/gen_vectors.py -> vectors.h). */
#include "aead.h"
#include "c25519.h"
#include "codec.h"
#include "hash.h"
#include "launch.h"
#include "state.h"
#include "util.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vectors.h"

static int failures;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                          \
        }                                                                        \
    } while (0)

#define CHECK_MEM(a, b, n) CHECK(memcmp((a), (b), (n)) == 0)

/* ------------------------------------------------------------------------ */
static void ed25519_case(const unsigned char *sk, const unsigned char *pk,
                         const unsigned char *msg, size_t msg_len, const unsigned char *sig)
{
    uint8_t public_key[32], signature[64];
    CHECK(ed25519_public_key(public_key, sk) == 0);
    CHECK_MEM(public_key, pk, 32);
    CHECK(ed25519_sign(signature, msg, msg_len, sk) == 0);
    CHECK_MEM(signature, sig, 64);
}

static void test_ed25519(void)
{
    ed25519_case(ED_SK1, ED_PK1, ED_MSG1, ED_MSG1_len, ED_SIG1);
    ed25519_case(ED_SK2, ED_PK2, ED_MSG2, ED_MSG2_len, ED_SIG2);
    ed25519_case(ED_SK3, ED_PK3, ED_MSG3, ED_MSG3_len, ED_SIG3);
    ed25519_case(ED_SK4, ED_PK4, ED_MSG4, ED_MSG4_len, ED_SIG4);
    ed25519_case(ED_SK5, ED_PK5, ED_MSG5, ED_MSG5_len, ED_SIG5);
}

static void test_x25519(void)
{
    uint8_t out[32], zero[32] = {0};
    CHECK(x25519(out, X_SCALAR, X_U) == 0);
    CHECK_MEM(out, X_OUT, 32);
    CHECK(x25519_base(out, X_PRIV2) == 0);
    CHECK_MEM(out, X_PUB2, 32);
    /* A small-order point gives the all-zero output, which must be refused. */
    CHECK(x25519(out, X_SCALAR, zero) != 0);
}

static void aead_case(const unsigned char *key, const unsigned char *nonce,
                      const unsigned char *aad, size_t aad_len, const unsigned char *pt,
                      size_t pt_len, const unsigned char *ct, size_t ct_len)
{
    uint8_t buf[256], back[256];
    CHECK(ct_len == pt_len + 16);
    CHECK(chacha20poly1305_seal(buf, key, nonce, aad, aad_len, pt, pt_len) == 0);
    CHECK_MEM(buf, ct, ct_len);
    CHECK(chacha20poly1305_open(back, key, nonce, aad, aad_len, ct, ct_len) == 0);
    CHECK(pt_len == 0 || memcmp(back, pt, pt_len) == 0);
    memcpy(buf, ct, ct_len);
    buf[ct_len - 1] ^= 1;
    CHECK(chacha20poly1305_open(back, key, nonce, aad, aad_len, buf, ct_len) != 0);
}

#define AEAD(i) aead_case(CP_KEY##i, CP_NONCE##i, CP_AAD##i, CP_AAD##i##_len, \
                          CP_PT##i, CP_PT##i##_len, CP_CT##i, CP_CT##i##_len)

static void test_aead(void)
{
    /* Generated zero-length arrays are emitted as {0} with _len = 0. */
    AEAD(1); AEAD(2); AEAD(3); AEAD(4); AEAD(5); AEAD(6); AEAD(7); AEAD(8);
}

static void test_hpke(void)
{
    uint8_t out[64], sealed[128], eph[32], pub[32];
    CHECK(hpke_open(out, HPKE_SEALED, HPKE_SEALED_len, HPKE_SK, HPKE_INFO, HPKE_INFO_len) == 0);
    CHECK(HPKE_SEALED_len == 32 + HPKE_PT_len + 16);
    CHECK_MEM(out, HPKE_PT, HPKE_PT_len);
    /* Wrong info (another transcript) or a flipped byte fails. */
    CHECK(hpke_open(out, HPKE_SEALED, HPKE_SEALED_len, HPKE_SK, HPKE_INFO, HPKE_INFO_len - 1) != 0);
    memcpy(sealed, HPKE_SEALED, HPKE_SEALED_len);
    sealed[40] ^= 0x80;
    CHECK(hpke_open(out, sealed, HPKE_SEALED_len, HPKE_SK, HPKE_INFO, HPKE_INFO_len) != 0);
    /* Native seal -> native open round trip. */
    CHECK(random_bytes(eph, 32) == 0);
    CHECK(x25519_base(pub, HPKE_SK) == 0);
    CHECK(hpke_seal_with_ephemeral(sealed, HPKE_PT, 32, pub, eph, (const uint8_t *)"i", 1) == 0);
    CHECK(hpke_open(out, sealed, 80, HPKE_SK, (const uint8_t *)"i", 1) == 0);
    CHECK_MEM(out, HPKE_PT, 32);
}

static void test_codec(void)
{
    sbuf b;
    uint8_t raw[64];
    size_t n;
    char text[64];
    json_value v;
    int64_t i64;
    int flag;
    static const char doc[] =
        " {\"a\":\"x\\\"y\\u00e9\\ud83d\\ude00\",\"n\":-42,\"t\":true,\"z\":null,"
        "\"o\":{\"k\":[1,2,{\"q\":\"}\"}]},\"b\":\"AAEC\"} ";

    sb_init(&b);
    sb_b64(&b, (const uint8_t *)"\x00\x01\x02\xff", 4);
    CHECK(strcmp(sb_cstr(&b), "AAEC/w==") == 0);
    CHECK(b64_decode(raw, sizeof(raw), &n, b.data, b.len) == 0 && n == 4 && raw[3] == 0xff);
    CHECK(b64_decode(raw, sizeof(raw), &n, "AAE=AAEC", 8) != 0);       /* padding in the middle */
    CHECK(b64_decode(raw, sizeof(raw), &n, "AA*C", 4) != 0);
    CHECK(b64_decode(raw, sizeof(raw), &n, "AAE", 3) != 0);
    sb_free(&b);

    sb_init(&b);
    sb_json_string(&b, "a\"\\\n\x01\x7f\xc3\xa9\xf0\x9f\x98\x80");
    CHECK(strcmp(sb_cstr(&b), "\"a\\\"\\\\\\n\\u0001\\u007f\\u00e9\\ud83d\\ude00\"") == 0);
    sb_free(&b);

    CHECK(json_member(doc, strlen(doc), "a", &v) == 0 && v.type == JSON_STRING);
    CHECK(json_string(&v, text, sizeof(text)) == 0);
    CHECK(strcmp(text, "x\"y\xc3\xa9\xf0\x9f\x98\x80") == 0);
    CHECK(json_member(doc, strlen(doc), "n", &v) == 0 && json_int(&v, &i64) == 0 && i64 == -42);
    CHECK(json_member(doc, strlen(doc), "t", &v) == 0 && json_bool(&v, &flag) == 0 && flag == 1);
    CHECK(json_member(doc, strlen(doc), "z", &v) == 0 && v.type == JSON_NULL);
    CHECK(json_member(doc, strlen(doc), "o", &v) == 0 && v.type == JSON_OBJECT);
    CHECK(json_member(doc, strlen(doc), "q", &v) == 0 && v.type == JSON_MISSING); /* nested only */
    CHECK(json_get_b64(doc, strlen(doc), "b", raw, sizeof(raw), &n) == 0 && n == 3);
    CHECK(json_member("{\"a\":1", 6, "a", &v) != 0);
    CHECK(json_member("{\"a\":1}x", 8, "a", &v) != 0);
    CHECK(json_member("[1]", 3, "a", &v) != 0);

    sb_init(&b);
    sb_i64(&b, 0);
    sb_putc(&b, ' ');
    sb_i64(&b, INT64_MIN);
    CHECK(strcmp(sb_cstr(&b), "0 -9223372036854775808") == 0);
    sb_free(&b);
}

static void test_frames(void)
{
    const uint8_t *key, *challenge;
    uint8_t device_id[32], frame[40];
    sbuf b;

    CHECK(parse_hello(HELLO, HELLO_len, (const uint8_t *)"VSH4", &key, &challenge) == 0);
    CHECK(key == HELLO + 8 && challenge == HELLO + 73);
    CHECK(parse_hello(HELLO, HELLO_len - 1, (const uint8_t *)"VSH4", &key, &challenge) != 0);
    {
        uint8_t bad[HELLO_SIZE];
        memcpy(bad, HELLO, HELLO_SIZE);
        bad[4] = 3;
        CHECK(parse_hello(bad, HELLO_SIZE, (const uint8_t *)"VSH4", &key, &challenge) != 0);
    }
    CHECK(kr2_device_id(device_id, DEVICE_PUB) == 0);
    CHECK_MEM(device_id, KR2_DEVICE_ID, 32);

    sb_init(&b);
    CHECK(kr2_encode_request(&b, BUILD_ID_RAW, "0f8b5a3e-2c1d-4e5f-8a9b-0c1d2e3f4a5b", device_id,
                             challenge, key, 1800000123ull) == 0);
    CHECK(b.len == KR2_REQUEST_len);
    CHECK_MEM(b.data, KR2_REQUEST, KR2_REQUEST_len);
    sb_free(&b);
    sb_init(&b);
    CHECK(kr2_encode_request(&b, BUILD_ID_RAW, "bad id!", device_id, challenge, key, 1) != 0);
    CHECK(kr2_encode_request(&b, BUILD_ID_RAW, "-leading", device_id, challenge, key, 1) != 0);
    sb_free(&b);

    sb_init(&b);
    CHECK(grant_frame(&b, KR2_REQUEST, KR2_REQUEST_len, KR2_RESPONSE, KR2_RESPONSE_len,
                      (const uint8_t *)"VSG4") == 0);
    CHECK(b.len == VSG4_FRAME_len);
    CHECK_MEM(b.data, VSG4_FRAME, VSG4_FRAME_len);
    sb_free(&b);

    vsg3_frame(frame, HPKE_PT, (const uint8_t *)"VSG3");
    CHECK(VSG3_FRAME_len == 40);
    CHECK_MEM(frame, VSG3_FRAME, 40);
}

static void check_sbuf(sbuf *b, const unsigned char *expected, size_t length)
{
    CHECK(b->len == length);
    CHECK(b->len == length && memcmp(b->data, expected, length) == 0);
    if (b->len != length || memcmp(b->data, expected, length) != 0)
        fprintf(stderr, "  got: %.*s\n", (int)b->len, b->data);
    sb_free(b);
}

static void test_transcripts(void)
{
    sbuf b;
    uint8_t info[64];
    size_t n;
    telemetry_metrics metrics;

    sb_init(&b);
    grant_transcript(&b, T_BUILD_ID, T_ENV_SHA, T_HWID_SHA, T_RECIPIENT, 1800000000123LL, T_NONCE);
    CHECK(grant_seal_info(info, &n, &b) == 0 && n == T_SEAL_INFO_len);
    CHECK_MEM(info, T_SEAL_INFO, T_SEAL_INFO_len);
    check_sbuf(&b, T_GRANT, T_GRANT_len);

    sb_init(&b);
    release_transcript(&b, T_BUILD_ID, T_ENV_SHA, T_HWID_SHA, T_REQ_SHA, 1800000000456LL, T_NONCE);
    check_sbuf(&b, T_RELEASE, T_RELEASE_len);

    sb_init(&b);
    tls_binding_transcript(&b, "issue", DEVICE_PUB, T_TLS_PUB, T_NONCE);
    check_sbuf(&b, T_BINDING, T_BINDING_len);

    metrics.launch_latency_ms = 42;
    metrics.hwid_score = 100;
    metrics.rechallenge_reason = "none";
    metrics.launch_outcome = "ok";
    sb_init(&b);
    telemetry_transcript(&b, T_ENV_SHA, 1800000000789LL, T_NONCE, &metrics);
    check_sbuf(&b, T_TELEMETRY, T_TELEMETRY_len);

    metrics.launch_latency_ms = -1;
    metrics.hwid_score = -1;
    metrics.rechallenge_reason = "expired";
    sb_init(&b);
    telemetry_transcript(&b, T_ENV_SHA, 7, T_NONCE, &metrics);
    check_sbuf(&b, T_TELEMETRY_SHORT, T_TELEMETRY_SHORT_len);
}

static void test_build(void)
{
    char id[65], license[37];
    uint8_t uuid[16];
    CHECK(pe_content_id(id, PE_SIGNED, PE_SIGNED_len) == 0);
    CHECK(strcmp(id, PE_SIGNED_ID) == 0);
    CHECK(pe_content_id(id, PE_UNSIGNED, PE_UNSIGNED_len) == 0);
    CHECK(strcmp(id, PE_UNSIGNED_ID) == 0);
    CHECK(pe_content_id(id, PE_UNSIGNED, 0x60) != 0);
    CHECK(pe_content_id(id, (const uint8_t *)"ZM", 2) != 0);
    {
        /* R3-S-1: a certificate table that does not end the file, or that
         * covers section data, would leave loaded bytes out of the ID. */
        static uint8_t forged[sizeof(PE_SIGNED)];
        const size_t secdir = 0x98 + 0x70 + 32;
        memcpy(forged, PE_SIGNED, PE_SIGNED_len);
        forged[secdir] = 0x80; forged[secdir + 1] = 0x03;          /* 0x380, 0x40: mid-file */
        CHECK(pe_content_id(id, forged, PE_SIGNED_len) != 0);
        memcpy(forged, PE_SIGNED, PE_SIGNED_len);
        forged[secdir] = 0xC4;                                     /* 0x3C4: unaligned */
        forged[secdir + 4] = 0x3C;
        CHECK(pe_content_id(id, forged, PE_SIGNED_len) != 0);
        memcpy(forged, PE_SIGNED, PE_SIGNED_len);
        forged[0x188 + 16 + 1] = 0x03;                             /* section raw size 0x300 */
        CHECK(pe_content_id(id, forged, PE_SIGNED_len) != 0);
    }

    CHECK(envelope_license_id(ENVELOPE, ENVELOPE_len, license) == 0);
    CHECK(strcmp(license, ENVELOPE_LICENSE) == 0);
    CHECK(envelope_license_id(ENVELOPE, ENVELOPE_len - 1, license) != 0);

    CHECK(parse_uuid(uuid, "{6F1C2B3A-4D5E-4F60-8192-A3B4C5D6E7F8}") == 0);
    format_uuid(license, uuid);
    CHECK(strcmp(license, "6f1c2b3a-4d5e-4f60-8192-a3b4c5d6e7f8") == 0);
    CHECK(parse_uuid(uuid, "6f1c2b3a-4d5e-4f60-8192-a3b4c5d6e7f") != 0);
}

typedef struct {
    const char *cpu, *mb, *os, *drive, *mac;
    const unsigned char *packed, *hash;
    const char *json;
} hwid_case;

static void test_hwid(void)
{
    static const hwid_case cases[] = {HWID_TABLE};
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hwid_vector v;
        uint8_t packed[HWID_VECTOR_BYTES], digest[32];
        sbuf b;
        CHECK(hwid_from_strings(&v, cases[i].cpu, cases[i].mb, cases[i].os, cases[i].drive,
                                cases[i].mac) == 0);
        hwid_packed(&v, packed);
        CHECK_MEM(packed, cases[i].packed, HWID_VECTOR_BYTES);
        CHECK(hwid_hash(digest, &v) == 0);
        CHECK_MEM(digest, cases[i].hash, 32);
        sb_init(&b);
        hwid_json(&b, &v);
        CHECK(strcmp(sb_cstr(&b), cases[i].json) == 0);
        if (strcmp(sb_cstr(&b), cases[i].json) != 0)
            fprintf(stderr, "  case %u: %s\n", (unsigned)i, sb_cstr(&b));
        sb_free(&b);
    }
}

static void test_state(void)
{
    broker_state s, back;
    sbuf b;
    state_init(&s);
    strcpy_s(s.server, sizeof(s.server), "https://localhost:8443");
    strcpy_s(s.pin_pem, sizeof(s.pin_pem), "C:\\ca \"x\".pem");
    s.pin_pem_data = _strdup("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    s.telemetry = 1;
    strcpy_s(s.license_id, sizeof(s.license_id), "6f1c2b3a-4d5e-4f60-8192-a3b4c5d6e7f8");
    s.envelope = (uint8_t *)malloc(3);
    memcpy(s.envelope, "\x01\x02\x03", 3);
    s.envelope_len = 3;
    memset(s.rechallenge_token, 0xAB, 32);
    s.issued_at = 1800000000000LL;
    memset(s.device_pubkey, 0x11, 32);
    s.device_key_sealed_len = 4;
    memcpy(s.device_key_sealed, "\xde\xad\xbe\xef", 4);
    strcpy_s(s.key_storage, sizeof(s.key_storage), "tpm");
    wcscpy_s(s.seal_key_name, 64, L"LetheBroker-0011-seal");
    wcscpy_s(s.tls_key_name, 64, L"LetheBroker-0011-tls");
    strcpy_s(s.seal_padding, sizeof(s.seal_padding), "oaep-sha256");

    sb_init(&b);
    CHECK(state_to_json(&b, &s) == 0);
    state_init(&back);
    CHECK(state_from_json(&back, b.data, b.len) == 0);
    CHECK(strcmp(back.server, s.server) == 0);
    CHECK(strcmp(back.pin_pem, s.pin_pem) == 0);
    CHECK(back.pin_pem_data && strcmp(back.pin_pem_data, s.pin_pem_data) == 0);
    CHECK(back.telemetry == 1);
    CHECK(strcmp(back.license_id, s.license_id) == 0);
    CHECK(back.envelope_len == 3 && memcmp(back.envelope, s.envelope, 3) == 0);
    CHECK_MEM(back.rechallenge_token, s.rechallenge_token, 32);
    CHECK(back.issued_at == s.issued_at);
    CHECK(back.client_certificate_len == 0);
    CHECK_MEM(back.device_pubkey, s.device_pubkey, 32);
    CHECK(back.device_key_sealed_len == 4 && memcmp(back.device_key_sealed, "\xde\xad\xbe\xef", 4) == 0);
    CHECK(wcscmp(back.seal_key_name, s.seal_key_name) == 0);
    CHECK(wcscmp(back.tls_key_name, s.tls_key_name) == 0);
    CHECK(strcmp(back.key_storage, "tpm") == 0);
    CHECK(strcmp(back.seal_padding, "oaep-sha256") == 0);
    /* No field carries the raw device key. */
    CHECK(strstr(sb_cstr(&b), "\"device_key\"") == NULL);
    sb_free(&b);
    state_free(&s);
    state_free(&back);
}

/* ------------------------------------------------------------------------ */
static wchar_t g_temp[MAX_PATH];

static const wchar_t *temp_dir(void)
{
    if (!g_temp[0]) {
        wchar_t base[MAX_PATH];
        GetTempPathW(MAX_PATH, base);
        swprintf(g_temp, MAX_PATH, L"%sbroker_tests_%lu", base, GetCurrentProcessId());
        CreateDirectoryW(g_temp, NULL);
    }
    return g_temp;
}

static void temp_path(wchar_t out[MAX_PATH], const wchar_t *name)
{
    swprintf(out, MAX_PATH, L"%s\\%s", temp_dir(), name);
}

static void write_temp(const wchar_t *name, const void *data, size_t length)
{
    wchar_t path[MAX_PATH];
    HANDLE file;
    DWORD written = 0;
    temp_path(path, name);
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file == INVALID_HANDLE_VALUE) return;
    CHECK(WriteFile(file, data, (DWORD)length, &written, NULL) && written == length);
    CloseHandle(file);
}

#define SIDECAR_FIELDS "\"vsg3\":\"01020304\",\"hello\":\"05060708\",\"grant\":\"090a0b0c\"," \
    "\"kr2_salt_domain\":\"1111111111111111111111111111111111111111\"," \
    "\"kr2_info_domain\":\"22222222222222222222222222222222222222222222222222222222222222222222\""

static int load_sidecar(const char *text, launch_config *cfg)
{
    wchar_t path[MAX_PATH];
    write_temp(L"cfg.json", text, strlen(text));
    temp_path(path, L"cfg.json");
    return launch_config_load(path, L"unused.exe", cfg);
}

/* RT-16 / RT-38: the sidecar is required, capped, and read the same way as
 * packer/launch_config.py (no duplicate names, an exact mode). */
static void test_sidecar(void)
{
    launch_config cfg;
    wchar_t exe[MAX_PATH], path[MAX_PATH];
    char *big;
    size_t big_len = LAUNCH_CONFIG_MAX + 1, n;

    CHECK(load_sidecar("{\"v\":1,\"mode\":\"kr2\"," SIDECAR_FIELDS "}", &cfg) == 1);
    CHECK(cfg.mode == LAUNCH_CFG_KR2 && memcmp(cfg.hello_magic, "\x05\x06\x07\x08", 4) == 0);
    CHECK(load_sidecar("{\"mode\":\"static\"," SIDECAR_FIELDS "}", &cfg) == 1);
    CHECK(cfg.mode == LAUNCH_CFG_STATIC);

    /* Probing <exe>.vsg.json: absent is 0 (the caller refuses), present loads. */
    temp_path(exe, L"app.exe");
    CHECK(launch_config_load(NULL, exe, &cfg) == 0);
    write_temp(L"app.exe.vsg.json", "{\"mode\":\"static\"," SIDECAR_FIELDS "}",
               strlen("{\"mode\":\"static\"," SIDECAR_FIELDS "}"));
    CHECK(launch_config_load(NULL, exe, &cfg) == 1);
    /* A named config that does not exist is an error, not "absent". */
    temp_path(path, L"elsewhere.json");
    CHECK(launch_config_load(path, exe, &cfg) == -1);
    CHECK(strstr(err_get(), "does not exist") != NULL);

    /* Duplicate names (first-wins here, last-wins in Python) are refused. */
    CHECK(load_sidecar("{\"mode\":\"static\",\"mode\":\"kr2\"," SIDECAR_FIELDS "}", &cfg) == -1);
    CHECK(load_sidecar("{\"mode\":\"kr2\"," SIDECAR_FIELDS ",\"vsg3\":\"0a0b0c0d\"}", &cfg) == -1);
    /* An escaped name could hide a duplicate; an escaped or NUL-padded mode
     * would read as kr2 here and be refused by Python. */
    CHECK(load_sidecar("{\"mode\":\"static\",\"mo\\u0064e\":\"kr2\"," SIDECAR_FIELDS "}",
                       &cfg) == -1);
    CHECK(load_sidecar("{\"mode\":\"kr2\\u0000\"," SIDECAR_FIELDS "}", &cfg) == -1);
    CHECK(load_sidecar("{\"mode\":\"k\\u0072\\u0032\"," SIDECAR_FIELDS "}", &cfg) == -1);
    CHECK(load_sidecar("{\"mode\":\"kr2\"}", &cfg) == -1);

    /* Larger than 64 KiB: refused before it is read into memory. */
    big = (char *)malloc(big_len);
    CHECK(big != NULL);
    if (big) {
        n = (size_t)sprintf_s(big, big_len, "{\"mode\":\"static\"," SIDECAR_FIELDS "}");
        memset(big + n, ' ', big_len - n);
        write_temp(L"big.json", big, big_len);
        temp_path(path, L"big.json");
        CHECK(launch_config_load(path, exe, &cfg) == -1);
        write_temp(L"big.json", big, big_len - 1);              /* exactly 64 KiB is fine */
        CHECK(launch_config_load(path, exe, &cfg) == 1);
        free(big);
    }

#define KEYS_UNIQUE(text) json_keys_unique((text), strlen(text))
    CHECK(KEYS_UNIQUE("{\"a\":1,\"b\":{\"a\":2},\"c\":[1]}") == 0);  /* nested: not ours */
    CHECK(KEYS_UNIQUE(" { } ") == 0);
    CHECK(KEYS_UNIQUE("{\"a\":1,\"a\":1}") == -1);
    CHECK(KEYS_UNIQUE("{\"ab\":1,\"a\":1,\"b\":2,\"ab\":3}") == -1);
    CHECK(KEYS_UNIQUE("{\"a\":1,\"b\\u0061\":1}") == -1);
    CHECK(KEYS_UNIQUE("[]") == -1);
    CHECK(KEYS_UNIQUE("{\"a\":1} x") == -1);
#undef KEYS_UNIQUE
}

/* ------------------------------------------------------------------------ */
static int no_fetch(void *context, const uint8_t *hello, size_t hello_len, sbuf *frame)
{
    (void)hello; (void)hello_len; (void)frame;
    *(int *)context = 1;
    return -1;
}

typedef struct {
    launch_image *image;
    const wchar_t *exe;
    wchar_t *args[2];
    uint8_t *frame;
    unsigned long code;
    int rc;
} static_run;

static DWORD WINAPI run_static(void *argument)
{
    static_run *run = (static_run *)argument;
    run->rc = launch_static(run->image, run->exe, run->args, 2, run->frame, 40, &run->code);
    return 0;
}

/* RT-35: the EXE cannot change between measurement and launch. RT-18: the
 * frame is wiped before the broker waits for the child. RT-38: a child that
 * never says hello is stopped. The child is this test binary (child-* modes). */
static void test_launch(void)
{
    launch_image image;
    uint8_t *data = NULL, frame[40], zero[40] = {0};
    size_t length = 0, i;
    wchar_t path[MAX_PATH], moved[MAX_PATH], self[MAX_PATH], event_name[64];
    wchar_t *silent_args[1] = {L"child-silent"};
    HANDLE file, thread, event;
    unsigned long code = 0;
    DWORD start;
    int fetched = 0, wiped = 0;
    static_run run;

    write_temp(L"locked.bin", "MZ measured", 11);
    temp_path(path, L"locked.bin");
    temp_path(moved, L"moved.bin");
    CHECK(launch_image_open(&image, path, &data, &length) == 0);
    CHECK(length == 11 && data && memcmp(data, "MZ measured", 11) == 0);
    CHECK(image.path && wcsncmp(image.path, L"\\\\?\\", 4) != 0
          && wcsstr(image.path, L"locked.bin") != NULL);
    free(data);
    file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file == INVALID_HANDLE_VALUE);                  /* no rewrite */
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    CHECK(!MoveFileExW(path, moved, 0));                  /* no swap by rename */
    CHECK(!DeleteFileW(path));
    launch_image_close(&image);
    launch_image_close(&image);                           /* idempotent */
    CHECK(MoveFileExW(path, moved, 0));                   /* released */

    GetModuleFileNameW(NULL, self, MAX_PATH);

    /* A child that never sends its hello is stopped after the timeout. */
    CHECK(launch_image_open(&image, self, &data, &length) == 0);
    free(data);
    start = GetTickCount();
    CHECK(launch_bound(&image, self, silent_args, 1, no_fetch, &fetched, 500, &code) == -1);
    CHECK(GetTickCount() - start < 15000);
    CHECK(strstr(err_get(), "no launch hello") != NULL);
    CHECK(!fetched);
    CHECK(image.file == NULL);                            /* released at CreateProcess */

    /* The frame is wiped while the child is still running. */
    swprintf(event_name, 64, L"broker_tests_release_%lu", GetCurrentProcessId());
    event = CreateEventW(NULL, TRUE, FALSE, event_name);
    for (i = 0; i < sizeof(frame); i++) frame[i] = (uint8_t)(i + 1);
    CHECK(launch_image_open(&image, self, &data, &length) == 0);
    free(data);
    memset(&run, 0, sizeof(run));
    run.image = &image;
    run.exe = self;
    run.args[0] = L"child-wait";
    run.args[1] = event_name;
    run.frame = frame;
    thread = CreateThread(NULL, 0, run_static, &run, 0, NULL);
    CHECK(thread != NULL);
    for (start = GetTickCount(); GetTickCount() - start < 15000; Sleep(10)) {
        if (memcmp((const void *)frame, zero, sizeof(frame)) == 0) {
            wiped = 1;
            break;
        }
    }
    CHECK(wiped);
    CHECK(WaitForSingleObject(thread, 0) == WAIT_TIMEOUT); /* still waiting for the child */
    SetEvent(event);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    CloseHandle(event);
    CHECK(run.rc == 0 && run.code == 40);                 /* the child read the whole frame */
}

static int child_main(int argc, char **argv)
{
    if (strcmp(argv[1], "child-silent") == 0) {
        Sleep(60000);
        return 0;
    }
    if (strcmp(argv[1], "child-wait") == 0 && argc > 2) {
        uint8_t buf[256];
        DWORD got = 0, total = 0;
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE), event;
        while (ReadFile(in, buf, sizeof(buf), &got, NULL) && got) total += got;
        event = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (!event || WaitForSingleObject(event, 20000) != WAIT_OBJECT_0) return 99;
        return (int)total;
    }
    return 98;
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } tests[] = {
        {"ed25519", test_ed25519}, {"x25519", test_x25519}, {"aead", test_aead},
        {"hpke", test_hpke}, {"codec", test_codec}, {"frames", test_frames},
        {"transcripts", test_transcripts}, {"build", test_build}, {"hwid", test_hwid},
        {"state", test_state}, {"sidecar", test_sidecar}, {"launch", test_launch},
    };
    size_t i;
    int ran = 0;
    if (argc > 1 && strncmp(argv[1], "child-", 6) == 0) return child_main(argc, argv);
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        tests[i].fn();
        ran++;
        printf("%-12s %s\n", tests[i].name, failures ? "FAILED so far" : "ok");
    }
    if (g_temp[0]) {
        WIN32_FIND_DATAW found;
        wchar_t pattern[MAX_PATH], path[MAX_PATH];
        HANDLE search;
        temp_path(pattern, L"*");
        search = FindFirstFileW(pattern, &found);
        if (search != INVALID_HANDLE_VALUE) {
            do {
                temp_path(path, found.cFileName);
                if (!(found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(path);
            } while (FindNextFileW(search, &found));
            FindClose(search);
        }
        RemoveDirectoryW(g_temp);
    }
    if (!ran) {
        fprintf(stderr, "unknown test %s\n", argc > 1 ? argv[1] : "");
        return 2;
    }
    return failures ? 1 : 0;
}
