/* Launch-bound server shard: per-launch KR2 release over stdio. See the header. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
/* CNG (ECDH key pair) is bound at run time from System32 only: the packed
   EXE must not import bcrypt.dll, which a copy planted next to it would
   satisfy (system_bcrypt.h, red-team RR-3). */
#include "system_bcrypt.h"
#include <stddef.h>
#include <stdint.h>

#include "launch_release.h"
#include "broker_frames.h"
#include "crypto.h"
#include "key_release_crypto.h"
#include "key_release_protocol.h"
#include "markers.h"

#define HELLO_BODY   (KR2_EPHEMERAL_KEY_SIZE + KR2_CHALLENGE_SIZE)   /* 97  */
#define HELLO_SIZE   (8u + HELLO_BODY)                               /* 105 */
#define GRANT_MAX    (10u + KR2_MAX_REQUEST_SIZE + KR2_MAX_RESPONSE_SIZE)
#define FRAME_VER    4u
#define UNIX_EPOCH_AS_FILETIME 116444736000000000ULL

#pragma pack(push, 1)
typedef struct Kr2Anchor {
    uint8_t magic[8];              /* "LKR2ANCH" -- located and patched by the packer */
    uint8_t release_pubkey[65];    /* uncompressed SEC1 P-256 release signing key */
    uint8_t reserved[7];
} Kr2Anchor;                       /* 80 bytes (packer/container.py KR2_ANCHOR_SIZE) */
#pragma pack(pop)
typedef char _lethe_assert_kr2_anchor[(sizeof(Kr2Anchor) == 80) ? 1 : -1];

/* Initialized (non-zero) so it lands in .data, where the packer scans for it.
 * The packer rewrites the whole struct: random cover bytes over the magic
 * (g_lethe_markers.kr2_anchor_tag) plus this pack's release public key. The
 * magic is never read at runtime; it exists to locate the struct only. */
volatile Kr2Anchor g_kr2_anchor = { { 'L','K','R','2','A','N','C','H' } };

typedef struct {
    BCRYPT_ECCKEY_BLOB header;
    uint8_t x[32];
    uint8_t y[32];
    uint8_t d[32];
} p256_private_blob;

static void lr_zero(void *p, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)p;
    while (n--) *d++ = 0;
}

static int lr_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static int pipe_handle(DWORD which, HANDLE *out)
{
    HANDLE h = GetStdHandle(which);
    if (h == NULL || h == INVALID_HANDLE_VALUE || GetFileType(h) != FILE_TYPE_PIPE)
        return 1;
    *out = h;
    return 0;
}

static int write_all(HANDLE h, const uint8_t *data, DWORD size)
{
    DWORD done = 0, wrote;
    while (done < size) {
        wrote = 0;
        if (!WriteFile(h, data + done, size - done, &wrote, NULL) || wrote == 0)
            return 1;
        done += wrote;
    }
    return 0;
}

static uint64_t unix_seconds(void)
{
    FILETIME ft;
    ULARGE_INTEGER t;
    GetSystemTimeAsFileTime(&ft);
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    if (t.QuadPart < UNIX_EPOCH_AS_FILETIME)
        return 0;
    return (t.QuadPart - UNIX_EPOCH_AS_FILETIME) / 10000000ULL;
}

static int make_ephemeral(p256_private_blob *blob)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    ULONG written = 0;
    int result = 1;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0) != 0)
        return 1;
    if (BCryptGenerateKeyPair(alg, &key, 256, 0) != 0 ||
        BCryptFinalizeKeyPair(key, 0) != 0 ||
        BCryptExportKey(key, NULL, BCRYPT_ECCPRIVATE_BLOB, (PUCHAR)blob,
                        (ULONG)sizeof(*blob), &written, 0) != 0 ||
        written != sizeof(*blob) || blob->header.cbKey != 32)
        goto done;
    result = 0;
done:
    if (key) BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (result) lr_zero(blob, sizeof(*blob));
    return result;
}

int lethe_launch_release(uint8_t fold[32])
{
    HANDLE in = NULL, out = NULL;
    p256_private_blob blob;
    uint8_t hello[HELLO_SIZE];
    uint8_t pubkey[65];
    uint8_t anchor_domain[LETHE_MARKER_KR2_ANCHOR_DOMAIN_LEN - 1];
    uint8_t shard[32];
    static uint8_t grant[GRANT_MAX];      /* static: keep the large frame off the stack */
    DWORD grant_size = 0;
    kr2_request_view request;
    lethe_vsg4_view frame;
    int result = 1;

    lr_zero(fold, 32);
    lr_zero(shard, sizeof(shard));
    lr_zero(&blob, sizeof(blob));
    if (pipe_handle(STD_INPUT_HANDLE, &in) || pipe_handle(STD_OUTPUT_HANDLE, &out))
        return 1;

    for (size_t i = 0; i < 65; ++i) pubkey[i] = g_kr2_anchor.release_pubkey[i];
    if (pubkey[0] != 0x04)
        goto done;                       /* unpatched stub: no release key baked in */
    /* The per-pack anchor domain (marker block), without its NUL. */
    for (size_t i = 0; i < sizeof(anchor_domain); ++i)
        anchor_domain[i] = g_lethe_markers.kr2_anchor_domain[i];

    /* 1. Fresh P-256 key and challenge for this launch only. */
    if (make_ephemeral(&blob))
        goto done;
    for (size_t i = 0; i < 4; ++i)
        hello[i] = g_lethe_markers.kr2_hello_magic[i];
    hello[4] = FRAME_VER; hello[5] = 0;
    hello[6] = (uint8_t)HELLO_BODY; hello[7] = 0;
    hello[8] = 0x04;
    for (size_t i = 0; i < 32; ++i) {
        hello[9 + i] = blob.x[i];
        hello[41 + i] = blob.y[i];
    }
    if (crypto_csprng(hello + 8 + KR2_EPHEMERAL_KEY_SIZE, KR2_CHALLENGE_SIZE) != 0)
        goto done;
    if (write_all(out, hello, (DWORD)sizeof(hello)))
        goto done;

    /* 2. The broker's single VSG4 frame, then EOF. */
    /* "VSG4" | u16 ver | u16 req_len | u16 resp_len | request | response,
       split by lethe_vsg4_parse (broker_frames.c, fuzzed in fuzz/native). */
    if (lethe_pipe_read_to_eof(in, grant, (DWORD)sizeof(grant), &grant_size) ||
        lethe_vsg4_parse(grant, grant_size, &frame,
                         (const uint8_t *)g_lethe_markers.kr2_grant_magic) != 0)
        goto done;
    {
        const uint8_t *req = frame.request, *resp = frame.response;
        size_t req_len = frame.request_size, resp_len = frame.response_size;

        /* 3. The request must be the one built from *this* launch's hello. */
        if (kr2_parse_request(req, req_len, &request) != KR2_OK ||
            request.client_ephemeral_key.size != KR2_EPHEMERAL_KEY_SIZE ||
            request.challenge.size != KR2_CHALLENGE_SIZE ||
            !lr_equal(request.client_ephemeral_key.data, hello + 8, KR2_EPHEMERAL_KEY_SIZE) ||
            !lr_equal(request.challenge.data, hello + 8 + KR2_EPHEMERAL_KEY_SIZE,
                      KR2_CHALLENGE_SIZE))
            goto done;

        /* 4. Verify the server's signature, the lifetime, then open the shard. */
        if (kr2_cng_open_release_share(req, req_len, resp, resp_len, blob.d, 32,
                                       pubkey, sizeof(pubkey), unix_seconds(),
                                       shard, 32) != KR2_CRYPTO_OK)
            goto done;
    }

    /* 5. Bind the baked key one-way: the caller folds HKDF(shard, domain, key),
       never the shard itself, so a swapped key needs a preimage, not an XOR. */
    if (lethe_kr2_anchor_fold(anchor_domain, sizeof(anchor_domain), shard,
                              pubkey, fold) != 0)
        goto done;
    result = 0;

done:
    lr_zero(&blob, sizeof(blob));
    lr_zero(hello, sizeof(hello));
    lr_zero(grant, sizeof(grant));
    lr_zero(shard, sizeof(shard));
    if (result)
        lr_zero(fold, 32);
    return result;
}
