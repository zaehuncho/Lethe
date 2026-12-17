/*
 * Lethe stub crypto -- pure-C implementations of crypto.h.
 *
 * SHA-256 (FIPS 180-4), HMAC-SHA256, HKDF-SHA256 (RFC 5869), AES-256 (FIPS 197),
 * and AES-256-GCM decrypt (NIST SP 800-38D) are implemented here from scratch so
 * the stub uses no system crypto for its decrypt path -- there is no
 * BCryptDecrypt / BCryptHash to inline-hook. Entropy is the one exception: it
 * comes from ProcessPrng in bcryptprimitives.dll, the documented user-mode
 * per-process CSPRNG behind CNG's system-preferred RNG. In the stub it
 * is a static import (LETHE_CSPRNG_STATIC_PROCESS_PRNG), so the Windows loader
 * resolves it before a packed DLL enters StubDllMain (no LoadLibrary under the
 * loader lock), and bcryptprimitives.dll is a KnownDLL, mapped from
 * \KnownDlls and never from the application folder. bcrypt.dll is not a
 * KnownDLL: the stub must not import it, or a bcrypt.dll planted next to the
 * packed EXE would load before the stub runs (red-team RR-3).
 *
 * Freestanding / no-CRT: byte loops, small fixed stack buffers, xzero/xcopy and
 * the SecureZeroMemory macro only. All key material is volatile-wiped after use.
 *
 * AES-256-GCM has two interchangeable engines, chosen once from CPUID: the
 * CPU's AES-NI + PCLMULQDQ instructions (compiler intrinsics: constant-time and
 * still no OS crypto API to hook), and a portable T-table AES + 4-bit-table
 * GHASH fallback for CPUs without them. Both authenticate the complete AAD and
 * ciphertext before writing any plaintext; tests/test_stub_crypto_native.py pins
 * both against the Python reference implementation.
 *
 * SECURITY INVARIANT -- NO ATTACKER-CONTROLLED INPUTS.
 * Every input to these routines is build-time / internal: keys are per-build
 * (crypto_derive_key binds them to the measured image + PackInfo), and the
 * ciphertext / salt / nonce / AAD all come from the container the Lethe builder
 * produced and shipped inside this same binary. There is NO runtime interface by
 * which an attacker can submit chosen ciphertexts and observe decrypt success or
 * timing, so the classic padding / chosen-ciphertext / timing oracles do not
 * apply -- which is exactly why these compact, not-constant-time implementations
 * are acceptable. If a future change EVER routes a customer- or network-supplied
 * blob through crypto_aes256gcm_decrypt / crypto_hkdf_sha256 / crypto_sha256,
 * that assumption is void: such a path needs a constant-time review and must
 * authenticate (verify the GCM tag) BEFORE acting on any recovered plaintext.
 */
#include "crypto.h"

#include <windows.h>
#include <intrin.h>   /* __cpuid, AES-NI, PCLMULQDQ, SSSE3 intrinsics */
#include <stdint.h>
#include <stddef.h>

#include "daedalus_vm.h"
#include "daedalus_programs.h"
#include "markers.h"


static void xzero(void *p, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) d[i] = 0;
}

static void xcopy(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

typedef struct {
    uint32_t st[8];
    uint8_t  buf[64];
    uint64_t total;
    size_t   n;
} sha256_ctx;

static uint32_t ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/* ---- CPU feature selection ----------------------------------------------
 * Hardware engines are compiler intrinsics for CPU instructions (no OS crypto
 * API, nothing to hook). LETHE_CRYPTO_FORCE_PORTABLE (native KAT builds only)
 * pins the portable code so both engines stay covered by the same vectors. */
#define CRYPTO_HW_AES 1u   /* AES-NI + PCLMULQDQ + SSSE3 */
#define CRYPTO_HW_SHA 2u   /* SHA-NI + SSSE3 + SSE4.1   */

static uint32_t crypto_cpu_features(void)
{
#ifdef LETHE_CRYPTO_FORCE_PORTABLE
    return 0;
#else
    /* Bit 31 marks "probed". A racing first probe from two threads stores the
     * same value, so no synchronization is needed. */
    static volatile LONG probed = 0;
    LONG state = probed;
    if (state == 0) {
        int regs[4];
        int max_leaf;
        uint32_t features = 0;
        __cpuid(regs, 0);
        max_leaf = regs[0];
        if (max_leaf >= 1) {
            const int aes = (1 << 1) | (1 << 9) | (1 << 25);  /* PCLMUL SSSE3 AES */
            const int sse = (1 << 9) | (1 << 19);              /* SSSE3 SSE4.1    */
            int ecx;
            __cpuid(regs, 1);
            ecx = regs[2];
            if ((ecx & aes) == aes)
                features |= CRYPTO_HW_AES;
            if (max_leaf >= 7 && (ecx & sse) == sse) {
                __cpuidex(regs, 7, 0);
                if (regs[1] & (1 << 29))                       /* EBX.SHA         */
                    features |= CRYPTO_HW_SHA;
            }
        }
        state = (LONG)(features | 0x80000000u);
        probed = state;
    }
    return (uint32_t)state & (CRYPTO_HW_AES | CRYPTO_HW_SHA);
#endif
}

static void sha256_compress(uint32_t st[8], const uint8_t b[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = st[0], b0 = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b0; b0 = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b0; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    SecureZeroMemory(w, sizeof(w));   /* rep stosb; not elided */
}

/* SHA-NI compression of `blocks` consecutive 64-byte blocks (Intel SHA
 * extensions: the state is kept as ABEF/CDGH lanes, four rounds per
 * QROUND, message schedule via SHA256MSG1/MSG2). */
#define SHANI_QROUND(msg, kidx)                                               \
    do {                                                                      \
        __m128i w_ = _mm_add_epi32((msg),                                     \
            _mm_loadu_si128((const __m128i *)&SHA256_K[(kidx)]));             \
        st1 = _mm_sha256rnds2_epu32(st1, st0, w_);                            \
        st0 = _mm_sha256rnds2_epu32(st0, st1, _mm_shuffle_epi32(w_, 0x0E));   \
    } while (0)
#define SHANI_SCHED(next, cur, prev)                                          \
    (next) = _mm_sha256msg2_epu32(                                            \
        _mm_add_epi32((next), _mm_alignr_epi8((cur), (prev), 4)), (cur))
#define SHANI_MSG1(a, b) (a) = _mm_sha256msg1_epu32((a), (b))

static void sha256_blocks_shani(uint32_t st[8], const uint8_t *p, size_t blocks)
{
    const __m128i bswap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i tmp = _mm_loadu_si128((const __m128i *)&st[0]);
    __m128i st1 = _mm_loadu_si128((const __m128i *)&st[4]);
    __m128i st0, save0, save1, m0, m1, m2, m3;

    tmp = _mm_shuffle_epi32(tmp, 0xB1);              /* CDAB */
    st1 = _mm_shuffle_epi32(st1, 0x1B);              /* EFGH */
    st0 = _mm_alignr_epi8(tmp, st1, 8);              /* ABEF */
    st1 = _mm_blend_epi16(st1, tmp, 0xF0);           /* CDGH */

    while (blocks--) {
        save0 = st0;
        save1 = st1;
        m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 0)), bswap);
        m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16)), bswap);
        m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 32)), bswap);
        m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 48)), bswap);

        SHANI_QROUND(m0, 0);
        SHANI_QROUND(m1, 4);  SHANI_MSG1(m0, m1);
        SHANI_QROUND(m2, 8);  SHANI_MSG1(m1, m2);
        SHANI_QROUND(m3, 12); SHANI_SCHED(m0, m3, m2); SHANI_MSG1(m2, m3);
        SHANI_QROUND(m0, 16); SHANI_SCHED(m1, m0, m3); SHANI_MSG1(m3, m0);
        SHANI_QROUND(m1, 20); SHANI_SCHED(m2, m1, m0); SHANI_MSG1(m0, m1);
        SHANI_QROUND(m2, 24); SHANI_SCHED(m3, m2, m1); SHANI_MSG1(m1, m2);
        SHANI_QROUND(m3, 28); SHANI_SCHED(m0, m3, m2); SHANI_MSG1(m2, m3);
        SHANI_QROUND(m0, 32); SHANI_SCHED(m1, m0, m3); SHANI_MSG1(m3, m0);
        SHANI_QROUND(m1, 36); SHANI_SCHED(m2, m1, m0); SHANI_MSG1(m0, m1);
        SHANI_QROUND(m2, 40); SHANI_SCHED(m3, m2, m1); SHANI_MSG1(m1, m2);
        SHANI_QROUND(m3, 44); SHANI_SCHED(m0, m3, m2); SHANI_MSG1(m2, m3);
        SHANI_QROUND(m0, 48); SHANI_SCHED(m1, m0, m3); SHANI_MSG1(m3, m0);
        SHANI_QROUND(m1, 52); SHANI_SCHED(m2, m1, m0);
        SHANI_QROUND(m2, 56); SHANI_SCHED(m3, m2, m1);
        SHANI_QROUND(m3, 60);

        st0 = _mm_add_epi32(st0, save0);
        st1 = _mm_add_epi32(st1, save1);
        p += 64;
    }

    tmp = _mm_shuffle_epi32(st0, 0x1B);              /* FEBA */
    st1 = _mm_shuffle_epi32(st1, 0xB1);              /* DCHG */
    st0 = _mm_blend_epi16(tmp, st1, 0xF0);           /* DCBA */
    st1 = _mm_alignr_epi8(st1, tmp, 8);              /* HGFE */
    _mm_storeu_si128((__m128i *)&st[0], st0);
    _mm_storeu_si128((__m128i *)&st[4], st1);
}

static void sha256_blocks(uint32_t st[8], const uint8_t *p, size_t blocks)
{
    if (crypto_cpu_features() & CRYPTO_HW_SHA) {
        sha256_blocks_shani(st, p, blocks);
        return;
    }
    while (blocks--) {
        sha256_compress(st, p);
        p += 64;
    }
}

static void sha256_init(sha256_ctx *c)
{
    c->st[0] = 0x6a09e667; c->st[1] = 0xbb67ae85;
    c->st[2] = 0x3c6ef372; c->st[3] = 0xa54ff53a;
    c->st[4] = 0x510e527f; c->st[5] = 0x9b05688c;
    c->st[6] = 0x1f83d9ab; c->st[7] = 0x5be0cd19;
    c->total = 0;
    c->n = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *p, size_t len)
{
    c->total += len;
    if (c->n) {
        size_t take = 64 - c->n;
        if (take > len) take = len;
        xcopy(c->buf + c->n, p, take);
        c->n += take; p += take; len -= take;
        if (c->n < 64)
            return;
        sha256_blocks(c->st, c->buf, 1);
        c->n = 0;
    }
    if (len >= 64) {                 /* whole blocks straight from the input */
        size_t blocks = len / 64;
        sha256_blocks(c->st, p, blocks);
        p += blocks * 64;
        len -= blocks * 64;
    }
    if (len) {
        xcopy(c->buf, p, len);
        c->n = len;
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8;
    c->buf[c->n++] = 0x80;
    if (c->n > 56) {
        while (c->n < 64) c->buf[c->n++] = 0;
        sha256_blocks(c->st, c->buf, 1);
        c->n = 0;
    }
    while (c->n < 56) c->buf[c->n++] = 0;
    for (int i = 0; i < 8; i++)
        c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_blocks(c->st, c->buf, 1);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(c->st[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->st[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->st[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->st[i]);
    }
}

int crypto_sha256(const void *data, size_t len, uint8_t out[32])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, (const uint8_t *)data, len);
    sha256_final(&c, out);
    xzero(&c, sizeof(c));
    return 0;
}

typedef char crypto_sha256_stream_matches_ctx[
    (sizeof(crypto_sha256_stream) == sizeof(sha256_ctx)) ? 1 : -1];

void crypto_sha256_begin(crypto_sha256_stream *s)
{
    sha256_init((sha256_ctx *)(void *)s);
}

void crypto_sha256_feed(crypto_sha256_stream *s, const void *data, size_t len)
{
    if (len)
        sha256_update((sha256_ctx *)(void *)s, (const uint8_t *)data, len);
}

void crypto_sha256_end(crypto_sha256_stream *s, uint8_t out[32])
{
    sha256_final((sha256_ctx *)(void *)s, out);
    xzero(s, sizeof(*s));
}

/* SHA256(key16 || len64le || data)[0:8]. The explicit length word separates
 * the key/header framing from the data for any length, so no pair of distinct
 * (len, data) inputs can collapse onto one padded input stream. */
uint64_t crypto_integrity_mac(const uint8_t key[16], const void *data,
                              size_t len)
{
    crypto_sha256_stream s;
    uint8_t digest[32];
    uint8_t lenle[8];
    uint64_t mac = 0;
    int i;

    for (i = 0; i < 8; i++)
        lenle[i] = (uint8_t)((uint64_t)len >> (8 * i));

    crypto_sha256_begin(&s);
    crypto_sha256_feed(&s, key, 16);
    crypto_sha256_feed(&s, lenle, 8);
    crypto_sha256_feed(&s, data, len);
    crypto_sha256_end(&s, digest);

    for (i = 0; i < 8; i++)
        mac |= (uint64_t)digest[i] << (8 * i);
    xzero(digest, sizeof(digest));
    return mac;
}

int crypto_integrity_verify(const uint8_t key[16], const void *data,
                            size_t len, uint64_t expected)
{
    uint64_t actual = crypto_integrity_mac(key, data, len);
    /* One whole-width xor compare: no per-byte early exit, so the timing is
     * independent of how many leading tag bytes match. */
    return (actual ^ expected) != 0 ? 1 : 0;
}

static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    sha256_ctx c;

    xzero(k, sizeof(k));
    if (key_len > 64) {
        if (crypto_sha256(key, key_len, k)) return 1;
    } else {
        xcopy(k, key, key_len);
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    sha256_init(&c);
    sha256_update(&c, ipad, 64);
    sha256_update(&c, msg, msg_len);
    sha256_final(&c, inner);

    sha256_init(&c);
    sha256_update(&c, opad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);

    xzero(k, sizeof(k));
    xzero(ipad, sizeof(ipad));
    xzero(opad, sizeof(opad));
    xzero(inner, sizeof(inner));
    xzero(&c, sizeof(c));
    return 0;
}

int crypto_hmac_sha256_2(const uint8_t *key, size_t key_len,
                         const void *m1, size_t m1_len,
                         const void *m2, size_t m2_len, uint8_t out[32])
{
    uint8_t k[64], pad[64], inner[32];
    sha256_ctx c;

    if (!key || !out || (!m1 && m1_len) || (!m2 && m2_len)) return 1;
    xzero(k, sizeof(k));
    if (key_len > 64) {
        if (crypto_sha256(key, key_len, k)) return 1;
    } else {
        xcopy(k, key, key_len);
    }
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&c);
    sha256_update(&c, pad, 64);
    if (m1_len) sha256_update(&c, (const uint8_t *)m1, m1_len);
    if (m2_len) sha256_update(&c, (const uint8_t *)m2, m2_len);
    sha256_final(&c, inner);

    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha256_init(&c);
    sha256_update(&c, pad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);

    xzero(k, sizeof(k));
    xzero(pad, sizeof(pad));
    xzero(inner, sizeof(inner));
    xzero(&c, sizeof(c));
    return 0;
}

int crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len)
{
    if (info_len > 256) return 1;
    if (out_len > 255u * 32) return 1;

    uint8_t prk[32];
    if (hmac_sha256(salt, salt_len, ikm, ikm_len, prk)) return 1;

    uint8_t t[32];
    uint8_t buf[32 + 256 + 1];
    size_t  t_len = 0, done = 0;
    uint8_t counter = 1;

    while (done < out_len) {
        size_t p = 0;
        xcopy(buf + p, t, t_len);       p += t_len;
        xcopy(buf + p, info, info_len); p += info_len;
        buf[p++] = counter;
        if (hmac_sha256(prk, 32, buf, p, t)) {
            xzero(prk, sizeof(prk));
            xzero(t, sizeof(t));
            xzero(buf, sizeof(buf));
            return 1;
        }
        t_len = 32;

        size_t n = (out_len - done < 32) ? (out_len - done) : 32;
        xcopy(out + done, t, n);
        done += n;
        counter++;
    }
    xzero(prk, sizeof(prk));
    xzero(t, sizeof(t));
    xzero(buf, sizeof(buf));
    return 0;
}

static const uint8_t AES_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t AES_RCON[8] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40
};

/* AES forward T-table (FIPS 197 SubBytes+MixColumns folded per input byte):
 * AES_TE0[x] = S[x]*{02} || S[x] || S[x] || S[x]*{03}, big-endian. The other
 * three column tables are byte rotations of this one. Generated from AES_SBOX
 * (tests/test_stub_crypto_native.py recomputes and pins it). */
static const uint32_t AES_TE0[256] = {
    0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d, 0xfff2f20d, 0xd66b6bbd,
    0xde6f6fb1, 0x91c5c554, 0x60303050, 0x02010103, 0xce6767a9, 0x562b2b7d,
    0xe7fefe19, 0xb5d7d762, 0x4dababe6, 0xec76769a, 0x8fcaca45, 0x1f82829d,
    0x89c9c940, 0xfa7d7d87, 0xeffafa15, 0xb25959eb, 0x8e4747c9, 0xfbf0f00b,
    0x41adadec, 0xb3d4d467, 0x5fa2a2fd, 0x45afafea, 0x239c9cbf, 0x53a4a4f7,
    0xe4727296, 0x9bc0c05b, 0x75b7b7c2, 0xe1fdfd1c, 0x3d9393ae, 0x4c26266a,
    0x6c36365a, 0x7e3f3f41, 0xf5f7f702, 0x83cccc4f, 0x6834345c, 0x51a5a5f4,
    0xd1e5e534, 0xf9f1f108, 0xe2717193, 0xabd8d873, 0x62313153, 0x2a15153f,
    0x0804040c, 0x95c7c752, 0x46232365, 0x9dc3c35e, 0x30181828, 0x379696a1,
    0x0a05050f, 0x2f9a9ab5, 0x0e070709, 0x24121236, 0x1b80809b, 0xdfe2e23d,
    0xcdebeb26, 0x4e272769, 0x7fb2b2cd, 0xea75759f, 0x1209091b, 0x1d83839e,
    0x582c2c74, 0x341a1a2e, 0x361b1b2d, 0xdc6e6eb2, 0xb45a5aee, 0x5ba0a0fb,
    0xa45252f6, 0x763b3b4d, 0xb7d6d661, 0x7db3b3ce, 0x5229297b, 0xdde3e33e,
    0x5e2f2f71, 0x13848497, 0xa65353f5, 0xb9d1d168, 0x00000000, 0xc1eded2c,
    0x40202060, 0xe3fcfc1f, 0x79b1b1c8, 0xb65b5bed, 0xd46a6abe, 0x8dcbcb46,
    0x67bebed9, 0x7239394b, 0x944a4ade, 0x984c4cd4, 0xb05858e8, 0x85cfcf4a,
    0xbbd0d06b, 0xc5efef2a, 0x4faaaae5, 0xedfbfb16, 0x864343c5, 0x9a4d4dd7,
    0x66333355, 0x11858594, 0x8a4545cf, 0xe9f9f910, 0x04020206, 0xfe7f7f81,
    0xa05050f0, 0x783c3c44, 0x259f9fba, 0x4ba8a8e3, 0xa25151f3, 0x5da3a3fe,
    0x804040c0, 0x058f8f8a, 0x3f9292ad, 0x219d9dbc, 0x70383848, 0xf1f5f504,
    0x63bcbcdf, 0x77b6b6c1, 0xafdada75, 0x42212163, 0x20101030, 0xe5ffff1a,
    0xfdf3f30e, 0xbfd2d26d, 0x81cdcd4c, 0x180c0c14, 0x26131335, 0xc3ecec2f,
    0xbe5f5fe1, 0x359797a2, 0x884444cc, 0x2e171739, 0x93c4c457, 0x55a7a7f2,
    0xfc7e7e82, 0x7a3d3d47, 0xc86464ac, 0xba5d5de7, 0x3219192b, 0xe6737395,
    0xc06060a0, 0x19818198, 0x9e4f4fd1, 0xa3dcdc7f, 0x44222266, 0x542a2a7e,
    0x3b9090ab, 0x0b888883, 0x8c4646ca, 0xc7eeee29, 0x6bb8b8d3, 0x2814143c,
    0xa7dede79, 0xbc5e5ee2, 0x160b0b1d, 0xaddbdb76, 0xdbe0e03b, 0x64323256,
    0x743a3a4e, 0x140a0a1e, 0x924949db, 0x0c06060a, 0x4824246c, 0xb85c5ce4,
    0x9fc2c25d, 0xbdd3d36e, 0x43acacef, 0xc46262a6, 0x399191a8, 0x319595a4,
    0xd3e4e437, 0xf279798b, 0xd5e7e732, 0x8bc8c843, 0x6e373759, 0xda6d6db7,
    0x018d8d8c, 0xb1d5d564, 0x9c4e4ed2, 0x49a9a9e0, 0xd86c6cb4, 0xac5656fa,
    0xf3f4f407, 0xcfeaea25, 0xca6565af, 0xf47a7a8e, 0x47aeaee9, 0x10080818,
    0x6fbabad5, 0xf0787888, 0x4a25256f, 0x5c2e2e72, 0x381c1c24, 0x57a6a6f1,
    0x73b4b4c7, 0x97c6c651, 0xcbe8e823, 0xa1dddd7c, 0xe874749c, 0x3e1f1f21,
    0x964b4bdd, 0x61bdbddc, 0x0d8b8b86, 0x0f8a8a85, 0xe0707090, 0x7c3e3e42,
    0x71b5b5c4, 0xcc6666aa, 0x904848d8, 0x06030305, 0xf7f6f601, 0x1c0e0e12,
    0xc26161a3, 0x6a35355f, 0xae5757f9, 0x69b9b9d0, 0x17868691, 0x99c1c158,
    0x3a1d1d27, 0x279e9eb9, 0xd9e1e138, 0xebf8f813, 0x2b9898b3, 0x22111133,
    0xd26969bb, 0xa9d9d970, 0x078e8e89, 0x339494a7, 0x2d9b9bb6, 0x3c1e1e22,
    0x15878792, 0xc9e9e920, 0x87cece49, 0xaa5555ff, 0x50282878, 0xa5dfdf7a,
    0x038c8c8f, 0x59a1a1f8, 0x09898980, 0x1a0d0d17, 0x65bfbfda, 0xd7e6e631,
    0x844242c6, 0xd06868b8, 0x824141c3, 0x299999b0, 0x5a2d2d77, 0x1e0f0f11,
    0x7bb0b0cb, 0xa85454fc, 0x6dbbbbd6, 0x2c16163a,
};

typedef struct { uint32_t rk[60]; } aes256_ctx;

static uint32_t rd32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static uint64_t rd64be(const uint8_t *p)
{
    return ((uint64_t)rd32be(p) << 32) | rd32be(p + 4);
}

static void wr64be(uint8_t *p, uint64_t v)
{
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4, (uint32_t)v);
}

static uint32_t aes_subword(uint32_t w)
{
    return ((uint32_t)AES_SBOX[(w >> 24) & 0xff] << 24) |
           ((uint32_t)AES_SBOX[(w >> 16) & 0xff] << 16) |
           ((uint32_t)AES_SBOX[(w >> 8) & 0xff] << 8) |
           (uint32_t)AES_SBOX[w & 0xff];
}

static uint32_t aes_rotword(uint32_t w)
{
    return (w << 8) | (w >> 24);
}

static void aes256_key_expand(aes256_ctx *ctx, const uint8_t key[32])
{
    uint32_t *w = ctx->rk;
    for (int i = 0; i < 8; i++)
        w[i] = rd32be(key + 4 * i);
    for (int i = 8; i < 60; i++) {
        uint32_t t = w[i - 1];
        if (i % 8 == 0)
            t = aes_subword(aes_rotword(t)) ^ ((uint32_t)AES_RCON[i / 8] << 24);
        else if (i % 8 == 4)
            t = aes_subword(t);
        w[i] = w[i - 8] ^ t;
    }
}

#define AES_ROR8(x)  (((x) >> 8) | ((x) << 24))
#define AES_ROR16(x) (((x) >> 16) | ((x) << 16))
#define AES_ROR24(x) (((x) >> 24) | ((x) << 8))
#define AES_TROUND(a, b, c, d, k)                                   \
    (AES_TE0[(a) >> 24] ^ AES_ROR8(AES_TE0[((b) >> 16) & 0xff]) ^   \
     AES_ROR16(AES_TE0[((c) >> 8) & 0xff]) ^                         \
     AES_ROR24(AES_TE0[(d) & 0xff]) ^ (k))
#define AES_LROUND(a, b, c, d, k)                                   \
    ((((uint32_t)AES_SBOX[(a) >> 24] << 24) |                       \
      ((uint32_t)AES_SBOX[((b) >> 16) & 0xff] << 16) |              \
      ((uint32_t)AES_SBOX[((c) >> 8) & 0xff] << 8) |                \
      (uint32_t)AES_SBOX[(d) & 0xff]) ^ (k))

/* Portable AES-256 block encryption: 32-bit T-table rounds over the existing
 * big-endian key schedule. Not constant-time; see the SECURITY INVARIANT above
 * (no attacker-chosen inputs reach this code). */
static void aes256_encrypt_block(const aes256_ctx *ctx, const uint8_t in[16],
                                 uint8_t out[16])
{
    const uint32_t *rk = ctx->rk;
    uint32_t s0 = rd32be(in) ^ rk[0];
    uint32_t s1 = rd32be(in + 4) ^ rk[1];
    uint32_t s2 = rd32be(in + 8) ^ rk[2];
    uint32_t s3 = rd32be(in + 12) ^ rk[3];
    uint32_t t0, t1, t2, t3;

    for (int round = 1; round < 14; round++) {
        rk += 4;
        t0 = AES_TROUND(s0, s1, s2, s3, rk[0]);
        t1 = AES_TROUND(s1, s2, s3, s0, rk[1]);
        t2 = AES_TROUND(s2, s3, s0, s1, rk[2]);
        t3 = AES_TROUND(s3, s0, s1, s2, rk[3]);
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;
    wr32be(out,      AES_LROUND(s0, s1, s2, s3, rk[0]));
    wr32be(out + 4,  AES_LROUND(s1, s2, s3, s0, rk[1]));
    wr32be(out + 8,  AES_LROUND(s2, s3, s0, s1, rk[2]));
    wr32be(out + 12, AES_LROUND(s3, s0, s1, s2, rk[3]));
}

/* Portable GHASH: Shoup's 4-bit table method. The 16-entry table holds the
 * GF(2^128) multiples of H by every 4-bit value in GCM's reflected bit order;
 * GHASH_LAST4 folds the four bits shifted out of each step back in. */
typedef struct { uint64_t hh[16]; uint64_t hl[16]; } ghash_table;

static const uint16_t GHASH_LAST4[16] = {
    0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
    0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
};

static void ghash_table_init(ghash_table *t, const uint8_t h[16])
{
    uint64_t vh = rd64be(h);
    uint64_t vl = rd64be(h + 8);
    int i, j;

    t->hh[0] = 0;
    t->hl[0] = 0;
    t->hh[8] = vh;          /* index 0b1000 is the GF(2^128) unit */
    t->hl[8] = vl;
    for (i = 4; i > 0; i >>= 1) {
        uint64_t reduce = (vl & 1u) ? UINT64_C(0xe100000000000000) : 0u;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ reduce;
        t->hh[i] = vh;
        t->hl[i] = vl;
    }
    for (i = 2; i <= 8; i *= 2) {
        vh = t->hh[i];
        vl = t->hl[i];
        for (j = 1; j < i; j++) {
            t->hh[i + j] = vh ^ t->hh[j];
            t->hl[i + j] = vl ^ t->hl[j];
        }
    }
}

/* X <- X * H */
static void ghash_mult(const ghash_table *t, uint8_t x[16])
{
    uint64_t zh, zl;
    uint8_t rem;
    int i;

    zh = t->hh[x[15] & 0x0f];
    zl = t->hl[x[15] & 0x0f];
    for (i = 15; i >= 0; i--) {
        uint8_t lo = (uint8_t)(x[i] & 0x0f);
        uint8_t hi = (uint8_t)(x[i] >> 4);
        if (i != 15) {
            rem = (uint8_t)(zl & 0x0f);
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ ((uint64_t)GHASH_LAST4[rem] << 48);
            zh ^= t->hh[lo];
            zl ^= t->hl[lo];
        }
        rem = (uint8_t)(zl & 0x0f);
        zl = (zh << 60) | (zl >> 4);
        zh = (zh >> 4) ^ ((uint64_t)GHASH_LAST4[rem] << 48);
        zh ^= t->hh[hi];
        zl ^= t->hl[hi];
    }
    wr64be(x, zh);
    wr64be(x + 8, zl);
}

static void ghash_update(uint8_t S[16], const ghash_table *t,
                         const uint8_t *p, size_t len)
{
    size_t i = 0;
    while (i + 16 <= len) {
        for (int k = 0; k < 16; k++) S[k] ^= p[i + k];
        ghash_mult(t, S);
        i += 16;
    }
    if (i < len) {
        for (size_t k = 0; k < len - i; k++) S[k] ^= p[i + k];
        ghash_mult(t, S);
    }
}

static void gcm_length_block(uint8_t lb[16], size_t aad_len, size_t ct_len)
{
    wr64be(lb, (uint64_t)aad_len * 8u);
    wr64be(lb + 8, (uint64_t)ct_len * 8u);
}

static int gcm_decrypt_portable(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t tag[16], uint8_t *out_pt,
                                const uint8_t *aad, size_t aad_len)
{
    aes256_ctx aes;
    ghash_table table;
    uint8_t H[16], J0[16], S[16], lb[16], ekj0[16], ctr[16], ks[16];
    uint8_t diff = 0;
    int rc = 1;

    aes256_key_expand(&aes, key);
    xzero(H, 16);
    aes256_encrypt_block(&aes, H, H);
    ghash_table_init(&table, H);

    xcopy(J0, nonce, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;

    /* Authenticate everything before producing any plaintext. */
    xzero(S, 16);
    ghash_update(S, &table, aad, aad_len);
    ghash_update(S, &table, ct, ct_len);
    gcm_length_block(lb, aad_len, ct_len);
    ghash_update(S, &table, lb, 16);

    aes256_encrypt_block(&aes, J0, ekj0);
    for (int k = 0; k < 16; k++) diff |= (uint8_t)((S[k] ^ ekj0[k]) ^ tag[k]);

    if (diff == 0) {
        size_t off = 0;
        xcopy(ctr, J0, 16);
        while (off < ct_len) {
            for (int b = 15; b >= 12; b--) { if (++ctr[b]) break; }
            aes256_encrypt_block(&aes, ctr, ks);
            size_t n = ct_len - off;
            if (n > 16) n = 16;
            for (size_t j = 0; j < n; j++) out_pt[off + j] = ct[off + j] ^ ks[j];
            off += n;
        }
        rc = 0;
    }

    xzero(&aes, sizeof(aes));
    xzero(&table, sizeof(table));
    xzero(H, sizeof(H));
    xzero(ekj0, sizeof(ekj0));
    xzero(J0, sizeof(J0));
    xzero(S, sizeof(S));
    xzero(ctr, sizeof(ctr));
    xzero(ks, sizeof(ks));
    return rc;
}

/* ---- AES-NI + PCLMULQDQ path -------------------------------------------
 * Same algorithm and the same authenticate-before-decrypt order, executed with
 * the CPU's AES and carry-less-multiply instructions (constant-time, and no
 * system crypto API is involved, so there is still nothing to hook). Chosen at
 * run time from CPUID (crypto_cpu_features); CPUs without AES/PCLMULQDQ/SSSE3
 * use the portable path. */

static int crypto_hw_available(void)
{
    return (crypto_cpu_features() & CRYPTO_HW_AES) != 0;
}

static __m128i aesni_expand_a(__m128i t1, __m128i t2)
{
    __m128i t4;
    t2 = _mm_shuffle_epi32(t2, 0xff);
    t4 = _mm_slli_si128(t1, 4); t1 = _mm_xor_si128(t1, t4);
    t4 = _mm_slli_si128(t4, 4); t1 = _mm_xor_si128(t1, t4);
    t4 = _mm_slli_si128(t4, 4); t1 = _mm_xor_si128(t1, t4);
    return _mm_xor_si128(t1, t2);
}

static __m128i aesni_expand_b(__m128i t1, __m128i t3)
{
    __m128i t2, t4;
    t4 = _mm_aeskeygenassist_si128(t1, 0x00);
    t2 = _mm_shuffle_epi32(t4, 0xaa);
    t4 = _mm_slli_si128(t3, 4); t3 = _mm_xor_si128(t3, t4);
    t4 = _mm_slli_si128(t4, 4); t3 = _mm_xor_si128(t3, t4);
    t4 = _mm_slli_si128(t4, 4); t3 = _mm_xor_si128(t3, t4);
    return _mm_xor_si128(t3, t2);
}

#define AESNI_EXPAND_PAIR(i, rcon)                                    \
    do {                                                              \
        t2 = _mm_aeskeygenassist_si128(t3, (rcon));                   \
        t1 = aesni_expand_a(t1, t2); rk[(i)] = t1;                    \
        t3 = aesni_expand_b(t1, t3); rk[(i) + 1] = t3;                \
    } while (0)

static void aesni_key_expand(__m128i rk[15], const uint8_t key[32])
{
    __m128i t1 = _mm_loadu_si128((const __m128i *)key);
    __m128i t3 = _mm_loadu_si128((const __m128i *)(key + 16));
    __m128i t2;
    rk[0] = t1;
    rk[1] = t3;
    AESNI_EXPAND_PAIR(2, 0x01);
    AESNI_EXPAND_PAIR(4, 0x02);
    AESNI_EXPAND_PAIR(6, 0x04);
    AESNI_EXPAND_PAIR(8, 0x08);
    AESNI_EXPAND_PAIR(10, 0x10);
    AESNI_EXPAND_PAIR(12, 0x20);
    t2 = _mm_aeskeygenassist_si128(t3, 0x40);
    rk[14] = aesni_expand_a(t1, t2);
}

static __m128i aesni_encrypt(const __m128i rk[15], __m128i b)
{
    b = _mm_xor_si128(b, rk[0]);
    for (int r = 1; r < 14; r++)
        b = _mm_aesenc_si128(b, rk[r]);
    return _mm_aesenclast_si128(b, rk[14]);
}

/* GF(2^128) multiply of byte-reflected operands (Intel CLMUL white paper,
 * "Carry-Less Multiplication and Its Usage for Computing the GCM Mode",
 * algorithm with shift-left-by-one and two-phase reduction). */
static __m128i ghash_clmul(__m128i a, __m128i b)
{
    __m128i t2, t3, t4, t5, t6, t7, t8, t9;
    t3 = _mm_clmulepi64_si128(a, b, 0x00);
    t4 = _mm_clmulepi64_si128(a, b, 0x10);
    t5 = _mm_clmulepi64_si128(a, b, 0x01);
    t6 = _mm_clmulepi64_si128(a, b, 0x11);
    t4 = _mm_xor_si128(t4, t5);
    t5 = _mm_slli_si128(t4, 8);
    t4 = _mm_srli_si128(t4, 8);
    t3 = _mm_xor_si128(t3, t5);
    t6 = _mm_xor_si128(t6, t4);
    t7 = _mm_srli_epi32(t3, 31);
    t8 = _mm_srli_epi32(t6, 31);
    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    t9 = _mm_srli_si128(t7, 12);
    t8 = _mm_slli_si128(t8, 4);
    t7 = _mm_slli_si128(t7, 4);
    t3 = _mm_or_si128(t3, t7);
    t6 = _mm_or_si128(t6, t8);
    t6 = _mm_or_si128(t6, t9);
    t7 = _mm_slli_epi32(t3, 31);
    t8 = _mm_slli_epi32(t3, 30);
    t9 = _mm_slli_epi32(t3, 25);
    t7 = _mm_xor_si128(t7, t8);
    t7 = _mm_xor_si128(t7, t9);
    t8 = _mm_srli_si128(t7, 4);
    t7 = _mm_slli_si128(t7, 12);
    t3 = _mm_xor_si128(t3, t7);
    t2 = _mm_srli_epi32(t3, 1);
    t4 = _mm_srli_epi32(t3, 2);
    t5 = _mm_srli_epi32(t3, 7);
    t2 = _mm_xor_si128(t2, t4);
    t2 = _mm_xor_si128(t2, t5);
    t2 = _mm_xor_si128(t2, t8);
    t3 = _mm_xor_si128(t3, t2);
    return _mm_xor_si128(t6, t3);
}

static __m128i gcm_bswap(__m128i v)
{
    const __m128i mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7,
                                      8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(v, mask);
}

static __m128i gcm_load_partial(const uint8_t *p, size_t n)
{
    uint8_t block[16];
    __m128i v;
    xzero(block, sizeof(block));
    xcopy(block, p, n);
    v = _mm_loadu_si128((const __m128i *)block);
    xzero(block, sizeof(block));
    return v;
}

/* S <- GHASH_H(S, data); hp[0..3] = H, H^2, H^3, H^4 (reflected). Four-block
 * strides multiply by independent powers so the CLMULs overlap; the result is
 * identical to the serial Horner form because GF(2^128) multiply is linear. */
static __m128i ghash_hw_update(__m128i S, const __m128i hp[4],
                               const uint8_t *p, size_t len)
{
    size_t i = 0;
    while (i + 64 <= len) {
        __m128i x0 = gcm_bswap(_mm_loadu_si128((const __m128i *)(p + i)));
        __m128i x1 = gcm_bswap(_mm_loadu_si128((const __m128i *)(p + i + 16)));
        __m128i x2 = gcm_bswap(_mm_loadu_si128((const __m128i *)(p + i + 32)));
        __m128i x3 = gcm_bswap(_mm_loadu_si128((const __m128i *)(p + i + 48)));
        S = _mm_xor_si128(
                _mm_xor_si128(ghash_clmul(_mm_xor_si128(S, x0), hp[3]),
                              ghash_clmul(x1, hp[2])),
                _mm_xor_si128(ghash_clmul(x2, hp[1]),
                              ghash_clmul(x3, hp[0])));
        i += 64;
    }
    while (i + 16 <= len) {
        __m128i x = gcm_bswap(_mm_loadu_si128((const __m128i *)(p + i)));
        S = ghash_clmul(_mm_xor_si128(S, x), hp[0]);
        i += 16;
    }
    if (i < len) {
        __m128i x = gcm_bswap(gcm_load_partial(p + i, len - i));
        S = ghash_clmul(_mm_xor_si128(S, x), hp[0]);
    }
    return S;
}

static __m128i gcm_counter_block(uint32_t n0, uint32_t n1, uint32_t n2,
                                 uint32_t counter)
{
    return _mm_set_epi32((int)_byteswap_ulong(counter), (int)n2, (int)n1,
                         (int)n0);
}

static int gcm_decrypt_hw(const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *ct, size_t ct_len,
                          const uint8_t tag[16], uint8_t *out_pt,
                          const uint8_t *aad, size_t aad_len)
{
    __m128i rk[15];
    __m128i hp[4];
    __m128i S, ekj0, check;
    uint8_t lb[16], verdict[16];
    uint8_t diff = 0;
    uint32_t n0, n1, n2, counter;
    int rc = 1;

    aesni_key_expand(rk, key);
    hp[0] = gcm_bswap(aesni_encrypt(rk, _mm_setzero_si128()));
    hp[1] = ghash_clmul(hp[0], hp[0]);
    hp[2] = ghash_clmul(hp[1], hp[0]);
    hp[3] = ghash_clmul(hp[2], hp[0]);

    n0 = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) |
         ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    n1 = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) |
         ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    n2 = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) |
         ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

    /* Authenticate everything before producing any plaintext. */
    S = _mm_setzero_si128();
    S = ghash_hw_update(S, hp, aad, aad_len);
    S = ghash_hw_update(S, hp, ct, ct_len);
    gcm_length_block(lb, aad_len, ct_len);
    S = ghash_hw_update(S, hp, lb, 16);

    ekj0 = aesni_encrypt(rk, gcm_counter_block(n0, n1, n2, 1u));
    check = _mm_xor_si128(_mm_xor_si128(gcm_bswap(S), ekj0),
                          _mm_loadu_si128((const __m128i *)tag));
    _mm_storeu_si128((__m128i *)verdict, check);
    for (int k = 0; k < 16; k++) diff |= verdict[k];

    if (diff == 0) {
        size_t off = 0;
        counter = 2u;
        while (off + 64 <= ct_len) {
            __m128i b0 = _mm_xor_si128(gcm_counter_block(n0, n1, n2, counter), rk[0]);
            __m128i b1 = _mm_xor_si128(gcm_counter_block(n0, n1, n2, counter + 1u), rk[0]);
            __m128i b2 = _mm_xor_si128(gcm_counter_block(n0, n1, n2, counter + 2u), rk[0]);
            __m128i b3 = _mm_xor_si128(gcm_counter_block(n0, n1, n2, counter + 3u), rk[0]);
            for (int r = 1; r < 14; r++) {
                b0 = _mm_aesenc_si128(b0, rk[r]);
                b1 = _mm_aesenc_si128(b1, rk[r]);
                b2 = _mm_aesenc_si128(b2, rk[r]);
                b3 = _mm_aesenc_si128(b3, rk[r]);
            }
            b0 = _mm_aesenclast_si128(b0, rk[14]);
            b1 = _mm_aesenclast_si128(b1, rk[14]);
            b2 = _mm_aesenclast_si128(b2, rk[14]);
            b3 = _mm_aesenclast_si128(b3, rk[14]);
            _mm_storeu_si128((__m128i *)(out_pt + off), _mm_xor_si128(
                b0, _mm_loadu_si128((const __m128i *)(ct + off))));
            _mm_storeu_si128((__m128i *)(out_pt + off + 16), _mm_xor_si128(
                b1, _mm_loadu_si128((const __m128i *)(ct + off + 16))));
            _mm_storeu_si128((__m128i *)(out_pt + off + 32), _mm_xor_si128(
                b2, _mm_loadu_si128((const __m128i *)(ct + off + 32))));
            _mm_storeu_si128((__m128i *)(out_pt + off + 48), _mm_xor_si128(
                b3, _mm_loadu_si128((const __m128i *)(ct + off + 48))));
            counter += 4u;
            off += 64;
        }
        while (off < ct_len) {
            uint8_t ks[16];
            size_t n = ct_len - off;
            if (n > 16) n = 16;
            _mm_storeu_si128((__m128i *)ks, aesni_encrypt(
                rk, gcm_counter_block(n0, n1, n2, counter)));
            for (size_t j = 0; j < n; j++) out_pt[off + j] = ct[off + j] ^ ks[j];
            xzero(ks, sizeof(ks));
            counter += 1u;
            off += n;
        }
        rc = 0;
    }

    xzero(rk, sizeof(rk));
    xzero(hp, sizeof(hp));
    xzero(verdict, sizeof(verdict));
    return rc;
}

#ifdef LETHE_CRYPTO_TEST_HOOKS
/* Native KAT harness only (never defined for the stub): which engines run
 * (bit 0 = AES-NI/PCLMULQDQ GCM, bit 1 = SHA-NI). */
int crypto_test_gcm_engine(void)
{
    return (int)crypto_cpu_features();
}
#endif

int crypto_aes256gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *ct, size_t ct_len,
                             const uint8_t tag[16], uint8_t *out_pt,
                             const void *aad, size_t aad_len)
{
    if (crypto_hw_available())
        return gcm_decrypt_hw(key, nonce, ct, ct_len, tag, out_pt,
                              (const uint8_t *)aad, aad_len);
    return gcm_decrypt_portable(key, nonce, ct, ct_len, tag, out_pt,
                                (const uint8_t *)aad, aad_len);
}

/* The stream state stores the portable key schedule in place. */
typedef char crypto_gcm_stream_rk_fits[
    (sizeof(aes256_ctx) <= sizeof(((crypto_gcm_stream *)0)->rk)) ? 1 : -1];

/* GHASH(H, aad, ct) || lengths, then compare E(J0) ^ S with the tag. The
 * authentication pass uses the carry-less-multiply path when the CPU has it;
 * the keystream always comes from the portable AES so the state stays a plain
 * key schedule that stream_end can wipe. */
int crypto_aes256gcm_stream_begin(crypto_gcm_stream *st, const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t tag[16],
                                  const void *aad, size_t aad_len)
{
    aes256_ctx *aes = (aes256_ctx *)(void *)st->rk;
    uint8_t H[16], S[16], lb[16], ekj0[16];
    const uint8_t *ap = (const uint8_t *)aad;
    uint8_t diff = 0;

    aes256_key_expand(aes, key);
    xzero(H, 16);
    aes256_encrypt_block(aes, H, H);
    xcopy(st->ctr, nonce, 12);
    st->ctr[12] = 0; st->ctr[13] = 0; st->ctr[14] = 0; st->ctr[15] = 1;
    gcm_length_block(lb, aad_len, ct_len);

    if (crypto_hw_available()) {
        __m128i hp[4];
        __m128i acc = _mm_setzero_si128();
        hp[0] = gcm_bswap(_mm_loadu_si128((const __m128i *)H));
        hp[1] = ghash_clmul(hp[0], hp[0]);
        hp[2] = ghash_clmul(hp[1], hp[0]);
        hp[3] = ghash_clmul(hp[2], hp[0]);
        acc = ghash_hw_update(acc, hp, ap, aad_len);
        acc = ghash_hw_update(acc, hp, ct, ct_len);
        acc = ghash_hw_update(acc, hp, lb, 16);
        _mm_storeu_si128((__m128i *)S, gcm_bswap(acc));
        xzero(hp, sizeof(hp));
    } else {
        ghash_table table;
        ghash_table_init(&table, H);
        xzero(S, 16);
        ghash_update(S, &table, ap, aad_len);
        ghash_update(S, &table, ct, ct_len);
        ghash_update(S, &table, lb, 16);
        xzero(&table, sizeof(table));
    }
    aes256_encrypt_block(aes, st->ctr, ekj0);
    for (int k = 0; k < 16; k++) diff |= (uint8_t)((S[k] ^ ekj0[k]) ^ tag[k]);

    xzero(H, sizeof(H));
    xzero(S, sizeof(S));
    xzero(ekj0, sizeof(ekj0));
    st->used = 16;   /* no keystream buffered; first xor advances to J0+1 */
    if (diff != 0) {
        crypto_aes256gcm_stream_end(st);
        return 1;
    }
    return 0;
}

void crypto_aes256gcm_stream_xor(crypto_gcm_stream *st, const uint8_t *in,
                                 uint8_t *out, size_t len)
{
    const aes256_ctx *aes = (const aes256_ctx *)(const void *)st->rk;
    size_t i;
    for (i = 0; i < len; ++i) {
        if (st->used >= 16) {
            for (int b = 15; b >= 12; b--) { if (++st->ctr[b]) break; }
            aes256_encrypt_block(aes, st->ctr, st->ks);
            st->used = 0;
        }
        out[i] = (uint8_t)(in[i] ^ st->ks[st->used++]);
    }
}

void crypto_aes256gcm_stream_end(crypto_gcm_stream *st)
{
    if (st)
        xzero(st, sizeof(*st));
}

#ifdef LETHE_CSPRNG_STATIC_PROCESS_PRNG
/* The stub: bound by the loader through the import library generated from
   stub/src/bcryptprimitives.def (stub/CMakeLists.txt). */
__declspec(dllimport) BOOL WINAPI ProcessPrng(PBYTE pbData, SIZE_T cbData);
#define LETHE_PROCESS_PRNG ProcessPrng
#else
/* Native test harnesses that compile this file without the stub's link set:
   the same function, bound at run time from System32 only. */
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif
typedef BOOL (WINAPI *LetheProcessPrngFn)(PBYTE, SIZE_T);
static LetheProcessPrngFn lethe_process_prng(void)
{
    static LetheProcessPrngFn s_fn;
    if (!s_fn) {
        HMODULE m = LoadLibraryExW(L"bcryptprimitives.dll", NULL,
                                   LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (m)
            *(FARPROC *)&s_fn = GetProcAddress(m, "ProcessPrng");
    }
    return s_fn;
}
#define LETHE_PROCESS_PRNG(p, n) \
    (lethe_process_prng() ? lethe_process_prng()((p), (n)) : FALSE)
#endif

int crypto_csprng(void *buf, size_t len)
{
    if ((!buf && len != 0) || len > 0xffffffffu)
        return 1;
    if (len == 0)
        return 0;
    return LETHE_PROCESS_PRNG((PBYTE)buf, (SIZE_T)len) ? 0 : 1;
}

int crypto_derive_key(const PackInfo *pi, const uint8_t measurement[32],
                      const uint8_t *shard_term, uint8_t out_key[32])
{
    uint8_t ikm[64];
    uint64_t vm_args[4];
    size_t ikm_len = 32;
    int rc;

    if (!pi || !measurement || !out_key)
        return 1;
    xcopy(ikm, measurement, 32);
    if (shard_term) {
        xcopy(ikm + 32, shard_term, 32);
        ikm_len = 64;
    }
    vm_args[0] = (uint64_t)(uintptr_t)pi;
    vm_args[1] = (uint64_t)(uintptr_t)ikm;
    vm_args[2] = (uint64_t)ikm_len;
    vm_args[3] = (uint64_t)(uintptr_t)out_key;
    rc = daedalus_vm_exec(DVM_PROG_DERIVE_KEY, DVM_PROG_DERIVE_KEY_SIZE,
                          vm_args, 4);
    xzero(ikm, sizeof(ikm));
    if (rc != 0)
        xzero(out_key, 32);
    return rc != 0;
}

int lethe_kr2_anchor_fold(const uint8_t *anchor_domain, size_t anchor_domain_len,
                          const uint8_t shard[32],
                          const uint8_t release_pubkey[65],
                          uint8_t out[32])
{
    if (!out)
        return 1;
    if (!anchor_domain || anchor_domain_len == 0 || !shard || !release_pubkey ||
        crypto_hkdf_sha256(shard, 32, anchor_domain, anchor_domain_len,
                           release_pubkey, 65, out, 32) != 0) {
        xzero(out, 32);
        return 1;
    }
    return 0;
}

int lethe_derive_section_key(const uint8_t master_key[32],
                             const uint8_t salt[16],
                             uint32_t section_rva,
                             uint8_t out_key[32])
{
    uint8_t info[LETHE_MARKER_HKDF_SECTION_LEN + 4];
    xcopy(info, (const uint8_t *)g_lethe_markers.hkdf_section,
          LETHE_MARKER_HKDF_SECTION_LEN);
    info[LETHE_MARKER_HKDF_SECTION_LEN + 0] = (uint8_t)(section_rva        & 0xFF);
    info[LETHE_MARKER_HKDF_SECTION_LEN + 1] = (uint8_t)((section_rva >>  8) & 0xFF);
    info[LETHE_MARKER_HKDF_SECTION_LEN + 2] = (uint8_t)((section_rva >> 16) & 0xFF);
    info[LETHE_MARKER_HKDF_SECTION_LEN + 3] = (uint8_t)((section_rva >> 24) & 0xFF);
    int ok = crypto_hkdf_sha256(master_key, 32, salt, 16,
                                info, sizeof(info), out_key, 32);
    SecureZeroMemory(info, sizeof(info));
    return ok;
}

int lethe_derive_meta_key(const uint8_t master_key[32],
                          const uint8_t salt[16],
                          uint8_t out_key[32])
{
    return crypto_hkdf_sha256(master_key, 32, salt, 16,
                              (const uint8_t *)g_lethe_markers.hkdf_meta,
                              LETHE_MARKER_HKDF_META_LEN,
                              out_key, 32);
}

void orion_secure_wipe(void *ptr, size_t len)
{
    SecureZeroMemory(ptr, len);
}
