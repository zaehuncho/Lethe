/* Fuzz harness for every parser the broker pipe feeds the stub on a customer's
 * machine:
 *
 *   stub/src/broker_frames.c      lethe_vsg3_parse / lethe_vsg3_read
 *                                 lethe_vsg4_parse / lethe_pipe_read_to_eof
 *   bootstrap/key_release_protocol.c
 *                                 kr2_parse_request / response / grant / transcript
 *   bootstrap/key_release_crypto.c
 *                                 kr2_cng_open_release_share, kr2_crypto_build_transcript
 *
 * Two builds share LetheFuzzOne():
 *   - LETHE_LIBFUZZER: a libFuzzer target (MSVC /fsanitize=fuzzer,address).
 *     The KR2 vector files come from LETHE_FUZZ_VECTORS (a directory holding
 *     key_release_v2.txt and key_release_crypto_v2.txt) or the compiled-in
 *     default.
 *   - otherwise: a deterministic, seeded mutation driver (CTest / pytest):
 *       broker_frames_fuzz <vector-dir> [iterations] [seed] [--write-corpus DIR]
 *
 * Properties checked on every input (abort() on violation, so both libFuzzer
 * and the driver report it as a crash; ASan reports any memory error):
 *   - no parser reads outside the input (ASan) or returns a slice outside it;
 *   - a parse that succeeds is re-checked against the frame's own invariants;
 *   - kr2_cng_open_release_share never succeeds with a share other than the
 *     authentic vector share, and leaves the output zeroed on every failure;
 *   - the pipe readers accept exactly the bytes written, refuse oversize input
 *     and trailing bytes, and agree with the pure parsers.
 */
#define _CRT_SECURE_NO_WARNINGS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "broker_frames.h"
#include "key_release_crypto.h"
#include "key_release_protocol.h"

#define GRANT_MAX (LETHE_VSG4_HEADER_SIZE + KR2_MAX_REQUEST_SIZE + KR2_MAX_RESPONSE_SIZE)
#define MAX_INPUT 8192u
#define PIPE_BUFFER 65536u

typedef struct fuzz_vectors {
    uint8_t request[KR2_MAX_REQUEST_SIZE];
    size_t request_size;
    uint8_t response[KR2_MAX_RESPONSE_SIZE];
    size_t response_size;
    uint8_t transcript[KR2_MAX_TRANSCRIPT_SIZE];
    size_t transcript_size;
    uint8_t client_private[KR2_P256_SCALAR_SIZE];
    size_t client_private_size;
    uint8_t signing_public[KR2_EPHEMERAL_KEY_SIZE];
    size_t signing_public_size;
    uint8_t share[KR2_RELEASE_SHARE_SIZE];
    size_t share_size;
    uint8_t bad_tag[KR2_MAX_RESPONSE_SIZE];
    size_t bad_tag_size;
    uint8_t bad_server[KR2_MAX_RESPONSE_SIZE];
    size_t bad_server_size;
    /* Structural-only vectors (unsigned models). */
    uint8_t model_request[KR2_MAX_REQUEST_SIZE];
    size_t model_request_size;
    uint8_t model_response[KR2_MAX_RESPONSE_SIZE];
    size_t model_response_size;
    uint8_t model_transcript[KR2_MAX_TRANSCRIPT_SIZE];
    size_t model_transcript_size;
    uint64_t trusted_epoch;
} fuzz_vectors;

static fuzz_vectors g_vec;
static unsigned long long g_accepts[8];

static void fuzz_fail(const char *what)
{
    fprintf(stderr, "broker frame fuzz: PROPERTY VIOLATION: %s\n", what);
    fflush(stderr);
    abort();
}

#define REQUIRE(cond, what) do { if (!(cond)) fuzz_fail(what); } while (0)

static int in_bounds(const uint8_t *base, size_t size, kr2_slice s)
{
    if (s.size == 0)
        return 1;
    return s.data >= base && s.data <= base + size &&
           s.size <= (size_t)(base + size - s.data);
}

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

/* ---- vectors ------------------------------------------------------------ */

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, uint8_t *out, size_t capacity, size_t *size)
{
    size_t len = strlen(hex);
    while (len && (hex[len - 1] == '\n' || hex[len - 1] == '\r'))
        --len;
    if (len % 2 || len / 2 > capacity)
        return 1;
    for (size_t i = 0; i < len / 2; ++i) {
        int hi = hex_value(hex[2 * i]), lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return 1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *size = len / 2;
    return 0;
}

typedef struct vector_slot {
    const char *name;
    uint8_t *data;
    size_t capacity;
    size_t *size;
} vector_slot;

static int load_vector_file(const char *path, const vector_slot *slots, size_t count)
{
    static char line[KR2_MAX_TRANSCRIPT_SIZE * 2 + 256];
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "broker frame fuzz: cannot open %s\n", path);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (line[0] == '#' || !eq)
            continue;
        *eq = 0;
        for (size_t i = 0; i < count; ++i) {
            if (strcmp(line, slots[i].name) == 0 &&
                decode_hex(eq + 1, slots[i].data, slots[i].capacity, slots[i].size)) {
                fclose(f);
                fprintf(stderr, "broker frame fuzz: bad vector %s in %s\n", line, path);
                return 1;
            }
        }
    }
    fclose(f);
    return 0;
}

static int load_vectors(const char *dir)
{
    char path[MAX_PATH];
    kr2_response_view response;
    uint8_t share[KR2_RELEASE_SHARE_SIZE];
    const vector_slot model[] = {
        {"request", g_vec.model_request, sizeof(g_vec.model_request), &g_vec.model_request_size},
        {"response", g_vec.model_response, sizeof(g_vec.model_response), &g_vec.model_response_size},
        {"transcript", g_vec.model_transcript, sizeof(g_vec.model_transcript), &g_vec.model_transcript_size},
    };
    const vector_slot crypto[] = {
        {"request", g_vec.request, sizeof(g_vec.request), &g_vec.request_size},
        {"response", g_vec.response, sizeof(g_vec.response), &g_vec.response_size},
        {"transcript", g_vec.transcript, sizeof(g_vec.transcript), &g_vec.transcript_size},
        {"client_private", g_vec.client_private, sizeof(g_vec.client_private), &g_vec.client_private_size},
        {"signing_public", g_vec.signing_public, sizeof(g_vec.signing_public), &g_vec.signing_public_size},
        {"share", g_vec.share, sizeof(g_vec.share), &g_vec.share_size},
        {"response_bad_tag_signed", g_vec.bad_tag, sizeof(g_vec.bad_tag), &g_vec.bad_tag_size},
        {"response_invalid_server_signed", g_vec.bad_server, sizeof(g_vec.bad_server), &g_vec.bad_server_size},
    };

    snprintf(path, sizeof(path), "%s/key_release_v2.txt", dir);
    if (load_vector_file(path, model, sizeof(model) / sizeof(model[0])))
        return 1;
    snprintf(path, sizeof(path), "%s/key_release_crypto_v2.txt", dir);
    if (load_vector_file(path, crypto, sizeof(crypto) / sizeof(crypto[0])))
        return 1;
    if (!g_vec.request_size || !g_vec.response_size || !g_vec.model_request_size ||
        g_vec.client_private_size != KR2_P256_SCALAR_SIZE ||
        g_vec.signing_public_size != KR2_EPHEMERAL_KEY_SIZE ||
        g_vec.share_size != KR2_RELEASE_SHARE_SIZE) {
        fprintf(stderr, "broker frame fuzz: vector files are incomplete\n");
        return 1;
    }
    if (kr2_parse_response(g_vec.response, g_vec.response_size, &response) != KR2_OK) {
        fprintf(stderr, "broker frame fuzz: vector response does not parse\n");
        return 1;
    }
    g_vec.trusted_epoch = response.grant.issued_at;
    /* Sanity: the authentic vector must open, or the harness proves nothing. */
    if (kr2_cng_open_release_share(g_vec.request, g_vec.request_size,
                                   g_vec.response, g_vec.response_size,
                                   g_vec.client_private, KR2_P256_SCALAR_SIZE,
                                   g_vec.signing_public, KR2_EPHEMERAL_KEY_SIZE,
                                   g_vec.trusted_epoch, share, sizeof(share)) != KR2_CRYPTO_OK ||
        memcmp(share, g_vec.share, sizeof(share)) != 0) {
        fprintf(stderr, "broker frame fuzz: authentic vector does not open\n");
        return 1;
    }
    return 0;
}

/* ---- properties ---------------------------------------------------------- */

static void check_request(const uint8_t *data, size_t size)
{
    kr2_request_view v;
    memset(&v, 0xcc, sizeof(v));
    if (kr2_parse_request(data, size, &v) != KR2_OK)
        return;
    ++g_accepts[0];
    REQUIRE(size <= KR2_MAX_REQUEST_SIZE, "request accepted above its maximum");
    REQUIRE(in_bounds(data, size, v.build_id) && v.build_id.size == KR2_BUILD_ID_SIZE &&
            in_bounds(data, size, v.license_id) && v.license_id.size >= 1 &&
            v.license_id.size <= KR2_MAX_LICENSE_ID_SIZE &&
            in_bounds(data, size, v.device_id) && v.device_id.size == KR2_DEVICE_ID_SIZE &&
            in_bounds(data, size, v.challenge) && v.challenge.size == KR2_CHALLENGE_SIZE &&
            in_bounds(data, size, v.client_ephemeral_key) &&
            v.client_ephemeral_key.size == KR2_EPHEMERAL_KEY_SIZE &&
            v.client_ephemeral_key.data[0] == 0x04,
            "request slices escape the frame or break their sizes");
    REQUIRE(v.requested_at <= 0x7fffffffffffffffULL, "request time out of range");
}

static void check_grant_view(const uint8_t *data, size_t size, const kr2_grant_view *g)
{
    REQUIRE(in_bounds(data, size, g->build_id) && g->build_id.size == KR2_BUILD_ID_SIZE &&
            in_bounds(data, size, g->license_id) &&
            in_bounds(data, size, g->device_id) && g->device_id.size == KR2_DEVICE_ID_SIZE &&
            in_bounds(data, size, g->challenge) && g->challenge.size == KR2_CHALLENGE_SIZE &&
            in_bounds(data, size, g->client_ephemeral_key) &&
            in_bounds(data, size, g->server_ephemeral_key) &&
            in_bounds(data, size, g->launch_id) && g->launch_id.size == KR2_LAUNCH_ID_SIZE &&
            in_bounds(data, size, g->ciphertext_nonce) &&
            g->ciphertext_nonce.size == KR2_AEAD_NONCE_SIZE &&
            in_bounds(data, size, g->ciphertext) && g->ciphertext.size >= 16 &&
            g->ciphertext.size <= KR2_MAX_CIPHERTEXT_SIZE,
            "grant slices escape the frame or break their sizes");
    REQUIRE(g->expires_at > g->issued_at &&
            g->expires_at - g->issued_at <= KR2_MAX_GRANT_LIFETIME_SECONDS,
            "grant lifetime out of range");
}

static void check_grant(const uint8_t *data, size_t size)
{
    kr2_grant_view g;
    if (kr2_parse_grant(data, size, &g) != KR2_OK)
        return;
    ++g_accepts[1];
    REQUIRE(size <= KR2_MAX_GRANT_SIZE, "grant accepted above its maximum");
    check_grant_view(data, size, &g);
}

static void check_response(const uint8_t *data, size_t size)
{
    kr2_response_view r;
    if (kr2_parse_response(data, size, &r) != KR2_OK)
        return;
    ++g_accepts[2];
    REQUIRE(size <= KR2_MAX_RESPONSE_SIZE, "response accepted above its maximum");
    REQUIRE(in_bounds(data, size, r.grant_frame) && in_bounds(data, size, r.signature) &&
            r.signature.size == KR2_SIGNATURE_SIZE, "response slices escape the frame");
    check_grant_view(r.grant_frame.data, r.grant_frame.size, &r.grant);
}

static void check_transcript(const uint8_t *data, size_t size)
{
    kr2_transcript_view t;
    if (kr2_parse_transcript(data, size, &t) != KR2_OK)
        return;
    ++g_accepts[3];
    REQUIRE(in_bounds(data, size, t.request_frame) && in_bounds(data, size, t.grant_frame),
            "transcript slices escape the frame");
    REQUIRE(kr2_validate_binding(&t.request, &t.grant) == KR2_OK,
            "transcript accepted without binding");
}

static void check_open(const uint8_t *request, size_t request_size,
                       const uint8_t *response, size_t response_size)
{
    uint8_t share[KR2_RELEASE_SHARE_SIZE];
    kr2_crypto_status status;
    memset(share, 0xa5, sizeof(share));
    status = kr2_cng_open_release_share(request, request_size, response, response_size,
                                        g_vec.client_private, KR2_P256_SCALAR_SIZE,
                                        g_vec.signing_public, KR2_EPHEMERAL_KEY_SIZE,
                                        g_vec.trusted_epoch, share, sizeof(share));
    if (status == KR2_CRYPTO_OK) {
        ++g_accepts[4];
        /* Only the server's signature makes a grant openable. A mutated frame
         * that still opens must therefore carry the authentic share. */
        REQUIRE(memcmp(share, g_vec.share, sizeof(share)) == 0,
                "open_release_share accepted a forged share");
    } else {
        REQUIRE(all_zero(share, sizeof(share)), "failed open leaked output bytes");
    }
}

static void check_build_transcript(const uint8_t *request, size_t request_size,
                                   const uint8_t *grant, size_t grant_size)
{
    static uint8_t out[KR2_MAX_TRANSCRIPT_SIZE];
    size_t out_size = 0;
    if (kr2_crypto_build_transcript(request, request_size, grant, grant_size,
                                    out, sizeof(out), &out_size) == KR2_CRYPTO_OK) {
        kr2_transcript_view t;
        REQUIRE(out_size <= sizeof(out), "transcript overflowed");
        REQUIRE(kr2_parse_transcript(out, out_size, &t) == KR2_OK,
                "built transcript does not parse back");
    }
}

static void check_vsg3(const uint8_t *data, size_t size)
{
    uint8_t shard[32];
    memset(shard, 0x5a, sizeof(shard));
    if (lethe_vsg3_parse(data, size, shard, (const uint8_t *)"VSG3") == 0) {
        ++g_accepts[5];
        REQUIRE(size == LETHE_VSG3_FRAME_SIZE && memcmp(data, "VSG3\x03\x00\x20\x00", 8) == 0 &&
                memcmp(shard, data + 8, 32) == 0, "VSG3 accepted a malformed frame");
    }
}

static void check_vsg4(const uint8_t *data, size_t size)
{
    lethe_vsg4_view v;
    kr2_request_view request;
    if (lethe_vsg4_parse(data, size, &v, (const uint8_t *)"VSG4") != 0)
        return;
    ++g_accepts[6];
    REQUIRE(v.request == data + LETHE_VSG4_HEADER_SIZE &&
            v.response == v.request + v.request_size &&
            LETHE_VSG4_HEADER_SIZE + v.request_size + v.response_size == size &&
            v.request_size <= KR2_MAX_REQUEST_SIZE &&
            v.response_size <= KR2_MAX_RESPONSE_SIZE, "VSG4 split is inconsistent");
    /* What launch_release.c does next. */
    if (kr2_parse_request(v.request, v.request_size, &request) == KR2_OK)
        check_open(v.request, v.request_size, v.response, v.response_size);
}

/* ---- real pipes ----------------------------------------------------------- */

static int feed_pipe(const uint8_t *data, size_t size, HANDLE *read_end)
{
    HANDLE r = NULL, w = NULL;
    DWORD wrote = 0;
    if (!CreatePipe(&r, &w, NULL, PIPE_BUFFER))
        fuzz_fail("CreatePipe failed");
    if (size && (!WriteFile(w, data, (DWORD)size, &wrote, NULL) || wrote != size))
        fuzz_fail("pipe write failed");
    CloseHandle(w);
    *read_end = r;
    return 0;
}

static void check_pipes(const uint8_t *data, size_t size)
{
    static uint8_t grant[GRANT_MAX];
    uint8_t shard[32], parsed[32];
    DWORD got = 0;
    HANDLE r;
    int rc, expected;

    if (size > PIPE_BUFFER / 2)
        return;
    feed_pipe(data, size, &r);
    memset(shard, 0x5a, sizeof(shard));   /* so "zeroed on failure" is really checked */
    rc = lethe_vsg3_read(r, shard, (const uint8_t *)"VSG3");
    CloseHandle(r);
    expected = lethe_vsg3_parse(data, size, parsed, (const uint8_t *)"VSG3");
    REQUIRE((rc == 0) == (expected == 0), "lethe_vsg3_read disagrees with lethe_vsg3_parse");
    if (rc == 0)
        REQUIRE(memcmp(shard, parsed, 32) == 0, "lethe_vsg3_read returned a different shard");
    else
        REQUIRE(all_zero(shard, sizeof(shard)), "lethe_vsg3_read leaked a failed shard");

    feed_pipe(data, size, &r);
    rc = lethe_pipe_read_to_eof(r, grant, (DWORD)sizeof(grant), &got);
    CloseHandle(r);
    if (size <= sizeof(grant)) {
        REQUIRE(rc == 0 && got == size && (size == 0 || memcmp(grant, data, size) == 0),
                "lethe_pipe_read_to_eof lost or changed bytes");
    } else {
        REQUIRE(rc != 0, "lethe_pipe_read_to_eof accepted an oversized frame");
    }
}

/* ---- entry ----------------------------------------------------------------- */

static void LetheFuzzOne(const uint8_t *data, size_t size, int with_pipes)
{
    /* A heap copy of exactly ``size`` bytes so ASan sees any read past it. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        fuzz_fail("out of memory");
    if (size)
        memcpy(copy, data, size);

    check_vsg3(copy, size);
    check_vsg4(copy, size);
    check_request(copy, size);
    check_grant(copy, size);
    check_response(copy, size);
    check_transcript(copy, size);
    /* The input as each half of a launch, paired with the authentic other half. */
    check_open(g_vec.request, g_vec.request_size, copy, size);
    check_open(copy, size, g_vec.response, g_vec.response_size);
    {
        kr2_response_view r;
        if (kr2_parse_response(g_vec.response, g_vec.response_size, &r) == KR2_OK)
            check_build_transcript(copy, size, r.grant_frame.data, r.grant_frame.size);
    }
    if (with_pipes)
        check_pipes(copy, size);
    free(copy);
}

#ifdef LETHE_LIBFUZZER

#ifndef LETHE_FUZZ_VECTOR_DIR
#define LETHE_FUZZ_VECTOR_DIR "tests/vectors"
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *dir = getenv("LETHE_FUZZ_VECTORS");
    (void)argc;
    (void)argv;
    if (load_vectors(dir && *dir ? dir : LETHE_FUZZ_VECTOR_DIR))
        abort();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > MAX_INPUT)
        return 0;
    LetheFuzzOne(data, size, 1);
    return 0;
}

#else /* deterministic mutation driver */

typedef struct seed_input {
    uint8_t data[MAX_INPUT];
    size_t size;
} seed_input;

static seed_input g_seeds[16];
static size_t g_seed_count;
static size_t g_vsg4_seed;
static uint64_t g_rng;

static uint64_t next_u64(void)
{
    /* splitmix64: deterministic across compilers and runs. */
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static size_t below(size_t n) { return n ? (size_t)(next_u64() % n) : 0; }

static void add_seed(const uint8_t *data, size_t size)
{
    if (g_seed_count < sizeof(g_seeds) / sizeof(g_seeds[0]) && size <= MAX_INPUT) {
        memcpy(g_seeds[g_seed_count].data, data, size);
        g_seeds[g_seed_count].size = size;
        ++g_seed_count;
    }
}

static size_t vsg4_frame(uint8_t *out, const uint8_t *req, size_t req_len,
                         const uint8_t *resp, size_t resp_len)
{
    memcpy(out, "VSG4\x04\x00", 6);
    out[6] = (uint8_t)req_len; out[7] = (uint8_t)(req_len >> 8);
    out[8] = (uint8_t)resp_len; out[9] = (uint8_t)(resp_len >> 8);
    memcpy(out + 10, req, req_len);
    memcpy(out + 10 + req_len, resp, resp_len);
    return 10 + req_len + resp_len;
}

static void build_seeds(void)
{
    static uint8_t frame[MAX_INPUT];
    size_t n;
    kr2_response_view r;

    add_seed(g_vec.request, g_vec.request_size);
    add_seed(g_vec.response, g_vec.response_size);
    add_seed(g_vec.transcript, g_vec.transcript_size);
    add_seed(g_vec.bad_tag, g_vec.bad_tag_size);
    add_seed(g_vec.bad_server, g_vec.bad_server_size);
    add_seed(g_vec.model_request, g_vec.model_request_size);
    add_seed(g_vec.model_response, g_vec.model_response_size);
    add_seed(g_vec.model_transcript, g_vec.model_transcript_size);
    if (kr2_parse_response(g_vec.response, g_vec.response_size, &r) == KR2_OK)
        add_seed(r.grant_frame.data, r.grant_frame.size);
    memcpy(frame, "VSG3\x03\x00\x20\x00", 8);
    memcpy(frame + 8, g_vec.share, 32);
    add_seed(frame, LETHE_VSG3_FRAME_SIZE);
    n = vsg4_frame(frame, g_vec.request, g_vec.request_size,
                   g_vec.response, g_vec.response_size);
    g_vsg4_seed = g_seed_count;
    add_seed(frame, n);
    n = vsg4_frame(frame, g_vec.request, g_vec.request_size,
                   g_vec.bad_tag, g_vec.bad_tag_size);
    add_seed(frame, n);
}

static const uint32_t k_interesting32[] = {
    0u, 1u, 2u, 4u, 5u, 12u, 16u, 32u, 64u, 65u, 127u, 128u, 255u, 256u,
    1023u, 1024u, 1025u, 2047u, 2048u, 2304u, 4096u, 0x7fffu, 0x8000u,
    0xffffu, 0x10000u, 0x7fffffffu, 0x80000000u, 0xfffffffeu, 0xffffffffu
};
static const uint8_t k_interesting8[] = {0, 1, 2, 3, 4, 5, 6, 11, 12, 0x7f, 0x80, 0xfe, 0xff};

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static size_t mutate(uint8_t *buf, size_t size)
{
    size_t rounds = 1 + below(6);
    for (size_t r = 0; r < rounds; ++r) {
        size_t op = below(12);
        size_t pos = below(size ? size : 1);
        switch (op) {
        case 0: case 1:                                  /* bit flip */
            if (size) buf[pos] ^= (uint8_t)(1u << below(8));
            break;
        case 2:                                          /* random byte */
            if (size) buf[pos] = (uint8_t)next_u64();
            break;
        case 3:                                          /* interesting byte */
            if (size) buf[pos] = k_interesting8[below(sizeof(k_interesting8))];
            break;
        case 4: case 5:                                  /* length field */
            if (size >= 4) {
                /* KR2 lengths sit at 8 (body) and after each 1-byte tag; VSG4 at 6/8 (LE u16). */
                size_t at = below(size - 3);
                if (below(3) == 0 && size >= 12)
                    at = below(2) ? 8 : 6;
                put_be32(buf + at, k_interesting32[below(sizeof(k_interesting32) / 4)]);
            }
            break;
        case 6:                                          /* truncate */
            size = below(size + 1);
            break;
        case 7: {                                        /* insert bytes */
            size_t count = 1 + below(64);
            if (size + count > MAX_INPUT) break;
            memmove(buf + pos + count, buf + pos, size - pos);
            for (size_t i = 0; i < count; ++i) buf[pos + i] = (uint8_t)next_u64();
            size += count;
            break;
        }
        case 8: {                                        /* delete bytes */
            size_t count = 1 + below(64);
            if (pos + count > size) count = size - pos;
            memmove(buf + pos, buf + pos + count, size - pos - count);
            size -= count;
            break;
        }
        case 9: {                                        /* duplicate a chunk */
            size_t from = below(size ? size : 1), count = 1 + below(128);
            if (!size || from + count > size || size + count > MAX_INPUT) break;
            memmove(buf + pos + count, buf + pos, size - pos);
            memmove(buf + pos, buf + (from < pos ? from : from + count), count);
            size += count;
            break;
        }
        case 10: {                                       /* splice another seed */
            const seed_input *s = &g_seeds[below(g_seed_count)];
            size_t from = below(s->size ? s->size : 1), count = below(s->size - from + 1);
            if (pos + count > MAX_INPUT) count = MAX_INPUT - pos;
            memcpy(buf + pos, s->data + from, count);
            if (pos + count > size) size = pos + count;
            break;
        }
        default:                                         /* extend with random tail */
            if (size + 16 <= MAX_INPUT) {
                for (size_t i = 0; i < 16; ++i) buf[size + i] = (uint8_t)next_u64();
                size += 16;
            }
            break;
        }
    }
    return size;
}

static int write_corpus(const char *dir)
{
    char path[MAX_PATH];
    CreateDirectoryA(dir, NULL);
    for (size_t i = 0; i < g_seed_count; ++i) {
        FILE *f;
        snprintf(path, sizeof(path), "%s/seed-%02u.bin", dir, (unsigned)i);
        f = fopen(path, "wb");
        if (!f || fwrite(g_seeds[i].data, 1, g_seeds[i].size, f) != g_seeds[i].size) {
            if (f) fclose(f);
            return 1;
        }
        fclose(f);
    }
    printf("wrote %u seeds to %s\n", (unsigned)g_seed_count, dir);
    return 0;
}

int main(int argc, char **argv)
{
    static uint8_t buf[MAX_INPUT];
    unsigned long long iterations = 200000ULL, i;
    unsigned long long seed = 0x4c4554484546555aULL;   /* "LETHEFUZ" */
    const char *corpus_dir = NULL;
    int positional = 0;
    const char *env;

    for (int a = 1; a < argc; ++a) {
        if (strcmp(argv[a], "--write-corpus") == 0 && a + 1 < argc) {
            corpus_dir = argv[++a];
        } else if (positional == 0) {
            if (load_vectors(argv[a])) return 2;
            ++positional;
        } else if (positional == 1) {
            iterations = strtoull(argv[a], NULL, 0); ++positional;
        } else {
            seed = strtoull(argv[a], NULL, 0); ++positional;
        }
    }
    if (positional == 0) {
        fprintf(stderr, "usage: %s <vector-dir> [iterations] [seed] [--write-corpus DIR]\n", argv[0]);
        return 2;
    }
    env = getenv("LETHE_FUZZ_ITERATIONS");
    if (positional < 2 && env && *env)
        iterations = strtoull(env, NULL, 0);
    g_rng = seed;
    build_seeds();
    if (corpus_dir)
        return write_corpus(corpus_dir);

    /* Every seed unmutated first, then every prefix of the VSG4 seed. */
    for (size_t s = 0; s < g_seed_count; ++s)
        LetheFuzzOne(g_seeds[s].data, g_seeds[s].size, 1);
    REQUIRE(g_accepts[4] >= 1, "authentic seed did not open");
    for (size_t n = 0; n <= g_seeds[g_vsg4_seed].size; ++n)
        LetheFuzzOne(g_seeds[g_vsg4_seed].data, n, (n % 64) == 0);

    for (i = 0; i < iterations; ++i) {
        const seed_input *s = &g_seeds[below(g_seed_count)];
        size_t size;
        memcpy(buf, s->data, s->size);
        size = mutate(buf, s->size);
        LetheFuzzOne(buf, size, (i % 32) == 0);
    }
    printf("broker frame fuzz: PASS (%llu mutated cases, seed 0x%llx; accepted "
           "request=%llu grant=%llu response=%llu transcript=%llu open=%llu "
           "vsg3=%llu vsg4=%llu)\n",
           iterations, seed, g_accepts[0], g_accepts[1], g_accepts[2], g_accepts[3],
           g_accepts[4], g_accepts[5], g_accepts[6]);
    return 0;
}

#endif
