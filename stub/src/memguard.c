/*
 * Lethe stub -- memguard.c
 *
 * Implements memguard_enabled() and memguard_install() from stub_hooks.h: the
 * OPT-IN (LETHE_FLAG_MEMGUARD) Vectored-Exception-Handler on-demand decryptor.
 * Off by default; enabled per-image by the builder's --memory-guard flag.
 *
 * GOAL: executable pages remain encrypted until first use; with the opt-in
 * eviction policy (LETHE_FLAG_MEMGUARD_EVICT) idle pages are re-encrypted again,
 * so the resident plaintext set is bounded by recent use rather than growing
 * monotonically to the whole image.
 *
 * -------------------------------------------------------------------------
 * v4 SCHEME -- race-free per-page activation, derived page keys, streamed split
 * -------------------------------------------------------------------------
 * The container stores each guarded (executable) section as ONE AES-256-GCM
 * blob (compressed then encrypted as a unit; the GCM tag covers the whole
 * section). After the first fault into a section everything is managed at PAGE
 * granularity with a cheap, reversible per-page stream cipher:
 *
 *   Section states:  SEC_ENCRYPTED -> SEC_SPLIT
 *   Page states:     PG_UNINIT -> PG_XOR_ENC <-> PG_ACTIVE
 *
 * memguard_install():
 *   - Snapshots the per-section AES descriptors into an OWN VirtualAlloc'd,
 *     VirtualLock'd region flanked by NOACCESS guard pages ("guard the guard").
 *   - Keeps NO per-page key table. A page key is derived on demand as
 *     HKDF-SHA256(master, salt = per-run page salt, info = label || page index)
 *     from the scattered master key (key_scatter.c), used once, and wiped. A
 *     memory snapshot therefore holds no contiguous page-key material.
 *   - With LETHE_FLAG_MEMGUARD_BIND the per-run page salt is stored masked by an
 *     integrity witness: a keyed hash of the stub's own .text (plus, with
 *     LETHE_FLAG_ANTIDEBUG, the live debugger-attach state) computed at install.
 *     Every derivation recomputes the witness, so a patched stub or an attached
 *     debugger yields wrong page keys, the activation CRC fails, and the process
 *     is terminated -- the environment is folded into the key, not a branch.
 *   - Registers a FIRST-chance VEH (index 1) so it runs before debugger handlers.
 *   - Verifies the ntdll exception-dispatch path is not inline-hooked.
 *   - Marks every guarded section PAGE_NOACCESS.
 *
 * On the FIRST fault into a guarded section (SEC_ENCRYPTED), the VEH STREAMS the
 * section: it first verifies the GCM tag over the stored ciphertext (no plaintext
 * produced), then CTR-decrypts and inflates it in small chunks. Each page is
 * relocated, CRC-baselined, encrypted under its derived key and written to its
 * NOACCESS page as soon as it is complete. Only a bounded window (the 32 KiB
 * inflate dictionary plus one pending burst) of plaintext ever exists at once,
 * in a locked scratch region that is wiped afterwards -- the whole section is
 * never plaintext. The stored AES blob is wiped once the section has split.
 *
 * On any later fault into a SEC_SPLIT section the page is PG_XOR_ENC: the VEH
 * derives its key, decrypts just that page in place, verifies its CRC against
 * the baseline (tamper check), and sets it RX.
 *
 * Without LETHE_FLAG_MEMGUARD_EVICT the default is
 * race-free monotonic per-page activation: a resident page is never rewritten.
 * Re-encrypting native code is only done by the cooperative sweep: idle pages
 * first go NOACCESS with their plaintext untouched (a touch restores RX, no
 * content change); pages still untouched a sweep later are re-encrypted with
 * the thread start gate closed, every other thread suspended and its Rip read,
 * the guard lock TRY-acquired only once everything is frozen, and only pages no
 * thread sits inside re-armed. Every in-place transition that a concurrent
 * reader could observe (the section split, activation of pages read as data,
 * re-encryption) runs with the rest of the process frozen. See
 * docs/MEMGUARD_CYCLING_DESIGN.md.
 *
 * -------------------------------------------------------------------------
 * RESIDUAL LIMITATIONS
 * -------------------------------------------------------------------------
 * Pages a program executes are plaintext while resident; eviction bounds that
 * set to recently used pages, it does not hide hot code. The scattered master
 * key stays resident while memguard runs (pages must be re-derivable); an
 * analyst who reverses the scatter and the derivation can decrypt cold pages
 * from a snapshot. A data read of a guarded page by one thread that lands
 * exactly inside another thread's single-page activation window can observe
 * the page mid-transition; the window is one 4 KiB decrypt.
 *
 * Freestanding / no-CRT: Win32 (kernel32) + MSVC intrinsics + crypto.c /
 * miniz.c / kalypso.c symbols.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>     /* CreateToolhelp32Snapshot / Thread32First|Next   */
#include <intrin.h>
#include <stddef.h>
#include <stdint.h>

#include "stub_hooks.h"
#include "crypto.h"       /* HKDF, AES-256-GCM (streamed), crypto_csprng      */
#include "key_scatter.h"  /* key_scatter_get (scattered master key)          */
#include "miniz.h"        /* tinfl_decompress, mz_crc32                       */
#ifdef MEMGUARD_KALYPSO
#include "kalypso.h"  /* Kalypso hot-path cipher (replaces XOR pad)  */
#endif

#include "stub_intrin.h"

/* Native stress builds can deterministically exercise the mandatory key-page
 * lock failure without changing the production ABI or adding a runtime hook. */
#if defined(LETHE_MEMGUARD_TEST_FAIL_VIRTUAL_LOCK)
#define VirtualLock(address, size) ((void)(address), (void)(size), FALSE)
#endif
#include "lock_quota.h"

/* --- tunables ------------------------------------------------------------ */
#define MG_PAGE_SIZE              4096u  /* x64 page (named MG_* to be safe)  */
#define MG_IN_CHUNK               4096u  /* ciphertext bytes decrypted per step */
#define MG_RELOC_LOOKAHEAD        8u     /* a DIR64 slot may straddle a page    */
#define MG_PENDING_CAP  (TINFL_LZ_DICT_SIZE + MG_PAGE_SIZE + 64u)

/* Automatic eviction policy (LETHE_FLAG_MEMGUARD_EVICT). */
#define MG_AUTO_INTERVAL_MS       1000u  /* sweep cadence (jittered +-10%)       */
#define MG_AUTO_INTERVAL_MIN_MS   100u
#define MG_AUTO_INTERVAL_MAX_MS   60000u
#define MG_AUTO_IDLE_FACTOR       3u     /* idle threshold = factor * interval   */
#define MG_AUTO_SLEW_MIN          16u
#define MG_AUTO_SLEW_MAX          512u

/* Section state (managed under g_lock). */
#define SEC_ENCRYPTED  0L   /* stored bytes still AES-encrypted; pages NOACCESS */
#define SEC_SPLIT      1L   /* section inflated + broken into XOR-guarded pages  */
#define SEC_FAILED     2L   /* section transition failed; forward future faults */

/* Per-page state. */
#define PG_UNINIT      0L   /* section not yet decrypted (initial)              */
#define PG_XOR_ENC     1L   /* page XOR-encrypted in place; NOACCESS            */
#define PG_ACTIVE      2L   /* page plaintext + immutable RX                   */
#define PG_TRANSITION  3L   /* locked transition; never service as resident      */
#define PG_FAILED      4L   /* protection/data state cannot be safely recovered  */
#define PG_SOFT        5L   /* idle: plaintext but NOACCESS; a touch restores RX
                               with no content change (clock "second chance")  */

typedef LONG (NTAPI *MgNtQip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef struct GuardPage {
    uint8_t      *va;          /* page base (image_base + rva + page*4096)      */
    uint32_t      size;        /* valid bytes in this page (<= MG_PAGE_SIZE)    */
    uint32_t      sec_index;   /* owning section index                          */
    uint32_t      crc;         /* CRC32 of plaintext (baseline, set at split)   */
    volatile LONG state;       /* PG_* state above                              */
    /* GetTickCount64() of the last PG_ACTIVE transition (0 while PG_UNINIT or
     * PG_XOR_ENC). Updated with InterlockedExchange64 inside the VEH so the
     * cooperative sweep can decide which active pages are idle enough to
     * re-arm. One cache-line write per activation; zero hot-path cost. */
    volatile LONG64 last_touch;
    /* Sticky: the page is read as DATA (it took a read fault, or it carries
     * DIR64 fixups -- pointer tables in code). Its decrypting activations run
     * with every other thread frozen, so no concurrent reader can observe the
     * in-place transition. */
    volatile LONG   data_page;
    /* Sweep epoch in which the page entered PG_SOFT. */
    volatile LONG   soft_epoch;
} GuardPage;

typedef struct GuardSection {
    uint8_t      *va;               /* image_base + rva (decrypt target)        */
    uint8_t      *stored;           /* image_base + stored_rva (ciphertext src) */
    uint32_t      rva;              /* original section RVA (GCM AAD)           */
    uint32_t      virtual_size;
    uint32_t      stored_size;      /* compressed+encrypted byte count          */
    uint32_t      uncompressed_size;
    uint32_t      first_page;       /* index of this section's first GuardPage   */
    uint32_t      page_count;
    uint32_t      characteristics;  /* reserved; guarded set is exec -> RX       */
    volatile LONG state;            /* SEC_ENCRYPTED / SEC_SPLIT                 */
    uint8_t       nonce[12];
    uint8_t       tag[16];
} GuardSection;

/* Locked scratch for one streamed section split. Holds at most the inflate
 * dictionary plus one pending output burst of plaintext; wiped after use. */
typedef struct MgSplitScratch {
    crypto_gcm_stream  gcm;
    tinfl_decompressor inflator;
    uint8_t            master[32];
    uint8_t            salt[32];
    uint8_t            key[32];
    uint8_t            in[MG_IN_CHUNK];
    uint8_t            dict[TINFL_LZ_DICT_SIZE];
    uint8_t            pending[MG_PENDING_CAP];
    uint8_t            page[MG_PAGE_SIZE];
} MgSplitScratch;

typedef struct MemGuardCtx {
    void            *image_base;
    void            *veh;           /* AddVectoredExceptionHandler handle       */
    void            *vch;           /* AddVectoredContinueHandler handle        */
    GuardSection    *secs;          /* -> inside the guarded region             */
    GuardPage       *pages;         /* -> inside the guarded region             */
    uint8_t        (*sweep_keys)[32]; /* sweep key scratch; zero outside a sweep */
    uint32_t         sweep_key_slots;
    void            *region_base;   /* VirtualAlloc base (leading guard page)   */
    SIZE_T           region_total;  /* full reservation byte count              */
    SIZE_T           data_bytes;    /* committed middle byte count              */
    uint32_t         sec_count;
    uint32_t         page_count;
    uint32_t         flags;         /* authenticated PackInfo.flags snapshot    */
    uint8_t          kdf_salt[16];  /* snapshot — g_packinfo is wiped post-load */
    /* Per-run page-key salt. With LETHE_FLAG_MEMGUARD_BIND it is stored XOR the
     * install-time integrity witness, so only an unmodified stub (and, with
     * anti-debug, an unobserved process) recovers it. */
    uint8_t          page_salt[32];
    const uint8_t   *self_base;     /* stub .text (witness input)               */
    uint32_t         self_size;
    uint64_t         wit_key[8];    /* per-run witness hash keys                */
    MgNtQip_t        nqip;          /* NtQueryInformationProcess (bind+antidebug) */
    uint8_t         *reloc_blob;    /* OWN copy of the original reloc directory  */
    uint32_t         reloc_size;
    int              relocs_sorted; /* blocks ascend by page RVA (cursor walk)  */
    int64_t          reloc_delta;   /* actual_base - preferred_image_base        */

    /* ---- cooperative-sweep state (see MEMGUARD_CYCLING_DESIGN.md) ---- */
    /* NULL when no soak worker is running. */
    HANDLE           sweep_worker;
    /* Manual-reset event; signalled by memguard_shutdown to retire the worker. */
    HANDLE           sweep_stop_event;
    /* 0 = no worker, 1 = SOAK worker running. CAS-guarded to idempotize soak
     * startup from any thread. */
    volatile LONG    sweep_worker_running;
    /* Snapshot of the arguments the soak worker calls the inner sweep with. */
    uint32_t         sweep_ms_threshold;
    uint32_t         sweep_interval_ms;
    uint32_t         sweep_slew;    /* 0 => mg_sweep_slew_cap(page_count)       */
    uint32_t         sweep_cursor;  /* round-robin candidate scan position      */
    volatile LONG    sweep_epoch;   /* incremented once per sweep               */
} MemGuardCtx;

/* Single packed module per process -> one global context + one lock. */
static MemGuardCtx * volatile g_ctx = NULL;
static CRITICAL_SECTION       g_lock;
static volatile LONG          g_lock_ready = 0;

/* Thread-start gate. While a sweep has every other thread frozen, a thread the
 * kernel or another process creates afterwards is held in the stub's TLS anchor
 * (DLL_THREAD_ATTACH, before any protected code runs) until the sweep resumes
 * the world. Only armed once memguard is installed. */
static SRWLOCK       g_thread_gate = SRWLOCK_INIT;
static volatile LONG g_gate_armed  = 0;
/* Serializes whole sweeps (worker vs explicit call): they share sweep_keys. */
static SRWLOCK       g_sweep_serial = SRWLOCK_INIT;
/* Thread id of the sweep worker; it is the stub's thread, not the program's. */
static volatile LONG g_mg_worker_tid = 0;

/* memguard_shutdown(): optional clean teardown (removes the VEH, wipes + frees
 * the guarded region). Declared here to keep it a referenced external symbol. */
void memguard_shutdown(void);

/* ---- no-CRT helpers ----------------------------------------------------- */

static void mg_zero(void *p, SIZE_T n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    SIZE_T i;
    if (p && n) {
        for (i = 0; i < n; ++i) vp[i] = 0;
    }
}

static void mg_copy(void *d, const void *s, SIZE_T n)
{
    if (d && s && n) {
        __movsb((unsigned char *)d, (const unsigned char *)s, n);
    }
}

static int mg_size_add(SIZE_T a, SIZE_T b, SIZE_T *out)
{
    if (!out || a > (SIZE_T)-1 - b)
        return 1;
    *out = a + b;
    return 0;
}

static int mg_size_mul(SIZE_T a, SIZE_T b, SIZE_T *out)
{
    if (!out || (a != 0 && b > (SIZE_T)-1 / a))
        return 1;
    *out = a * b;
    return 0;
}

static int mg_size_align(SIZE_T n, SIZE_T alignment, SIZE_T *out)
{
    SIZE_T mask;
    if (!out || alignment == 0 || (alignment & (alignment - 1u)) != 0)
        return 1;
    mask = alignment - 1u;
    if (n > (SIZE_T)-1 - mask)
        return 1;
    *out = (n + mask) & ~mask;
    return 0;
}

static int mg_rand(void *buf, SIZE_T len)
{
    return crypto_csprng(buf, (size_t)len);
}

static uint32_t mg_crc32(const void *p, uint32_t n)
{
    return (uint32_t)mz_crc32((mz_ulong)MZ_CRC32_INIT,
                              (const unsigned char *)p, (size_t)n);
}

/* ---- relocations (applied page by page while a section streams) -------- */

/* Blocks normally ascend by page RVA; then a forward cursor finds a page's
 * block(s) in O(1) amortized. Any other order falls back to a full scan. */
static int mg_relocs_ascending(const uint8_t *blob, uint32_t size)
{
    const uint8_t *end = blob + size;
    uint32_t last = 0;
    int first = 1;
    while (blob && blob + 8 <= end) {
        uint32_t page_rva   = *(const uint32_t *)blob;
        uint32_t block_size = *(const uint32_t *)(blob + 4);
        if (block_size < 8 || block_size > (uint32_t)(end - blob)) break;
        if (!first && page_rva < last) return 0;
        last = page_rva;
        first = 0;
        blob += block_size;
    }
    return 1;
}

/*
 * Apply every DIR64 fixup whose 8-byte slot STARTS in [buf_rva, buf_rva+4096)
 * to `buf`, where buf[0] holds the byte at buf_rva and buf_len bytes are valid
 * (a page plus MG_RELOC_LOOKAHEAD bytes of the next page while the stream is
 * running). Slots must end inside the section's decompressed data, exactly as
 * the whole-section path required.
 */
static uint32_t mg_apply_relocs_in_range(const MemGuardCtx *ctx, uint8_t *buf,
                                         uint32_t buf_rva, uint32_t buf_len,
                                         uint64_t sec_end, uint32_t *cursor)
{
    const uint8_t *blob, *end, *p;
    const uint64_t sec_end_rva = sec_end;   /* 64-bit: rva + 8 cannot wrap */
    int64_t delta;
    uint32_t applied = 0;
    if (!ctx->reloc_blob || !ctx->reloc_size || ctx->reloc_delta == 0)
        return 0;
    blob  = ctx->reloc_blob;
    end   = blob + ctx->reloc_size;
    delta = ctx->reloc_delta;
    p = (ctx->relocs_sorted && cursor && *cursor <= ctx->reloc_size)
        ? blob + *cursor : blob;
    while (p + 8 <= end) {
        uint32_t page_rva   = *(const uint32_t *)p;
        uint32_t block_size = *(const uint32_t *)(p + 4);
        uint32_t count, j;
        const uint16_t *entries;
        if (block_size < 8 || block_size > (uint32_t)(end - p)) break;
        if (ctx->relocs_sorted && page_rva > buf_rva)
            break;                      /* later pages: keep the cursor here */
        if (page_rva == buf_rva) {
            count   = (block_size - 8) / 2;
            entries = (const uint16_t *)(p + 8);
            for (j = 0; j < count; ++j) {
                uint16_t entry  = entries[j];
                uint8_t  type   = (uint8_t)(entry >> 12);
                uint32_t offset = entry & 0x0FFF;
                uint64_t rva = (uint64_t)page_rva + offset;
                if (type == 10 && rva + 8u <= sec_end_rva &&
                    (uint64_t)offset + 8u <= buf_len) {
                    uint64_t v = 0;
                    uint32_t b;
                    for (b = 0; b < 8u; ++b)
                        v |= (uint64_t)buf[offset + b] << (8u * b);
                    v += (uint64_t)delta;
                    for (b = 0; b < 8u; ++b)
                        buf[offset + b] = (uint8_t)(v >> (8u * b));
                    ++applied;
                }
            }
        }
        p += block_size;
        if (ctx->relocs_sorted && cursor)
            *cursor = (uint32_t)(p - blob);
    }
    return applied;
}

/* ---- per-page cipher + key derivation ------------------------------------ */

/* Reversible per-page hot-path cipher. Encrypt and decrypt are the same
 * operation (symmetric stream).
 *
 * MEMGUARD_KALYPSO: Kalypso (ChaCha12 core) keyed by the page's derived 32-byte
 * key. Every page key is unique per run and per page, so a fixed zero nonce /
 * counter is safe (no two pages share a keystream). Falls back to the
 * repeating-XOR pad when the define is off (kill-switch). */
static void mg_xor_page(uint8_t *p, const uint8_t *key, uint32_t n)
{
#ifdef MEMGUARD_KALYPSO
    static const uint8_t zero_nonce[12] = { 0 };
    kalypso_crypt(key, 12, (const uint8_t *)KALYPSO_STD_SIGMA, 0, zero_nonce, 0, p, p, n);
#else
    uint32_t i;
    for (i = 0; i < n; ++i) {
        p[i] = (uint8_t)(p[i] ^ key[i & 31u]);
    }
#endif
}

/* HKDF info label for page keys (internal to the stub; not a builder mirror). */
static const uint8_t MG_PAGE_LABEL[12] = {
    0x5d, 0x91, 0x2e, 0xc4, 0x73, 0x0b, 0xa8, 0x36, 0xef, 0x14, 0x68, 0xd2
};

static uint64_t mg_fold(uint64_t acc, uint64_t w, uint64_t k)
{
    uint64_t hi;
    uint64_t lo = _umul128(acc ^ w, k, &hi);
    return (lo ^ hi) + ((acc << 29) | (acc >> 35));
}

/*
 * Integrity witness (LETHE_FLAG_MEMGUARD_BIND): a keyed, non-linear 4-lane hash
 * of the stub's own .text -- the VEH, this function, the crypto, the tamper
 * monitor, the anti-debug checks -- and, when anti-debug is authenticated, the
 * live debugger-attach state (PEB.BeingDebugged and ProcessDebugPort, both 0 on
 * an unobserved process). Deterministic on a clean run: the stub .text carries
 * no relocations and is immutable RX after load.
 */
static void mg_witness(const MemGuardCtx *ctx, uint64_t out[4])
{
    const uint8_t *p = ctx->self_base;
    uint32_t n = ctx->self_size, i;
    uint64_t a0 = ctx->wit_key[0], a1 = ctx->wit_key[1];
    uint64_t a2 = ctx->wit_key[2], a3 = ctx->wit_key[3];
    uint64_t k0 = ctx->wit_key[4] | 1u, k1 = ctx->wit_key[5] | 1u;
    uint64_t k2 = ctx->wit_key[6] | 1u, k3 = ctx->wit_key[7] | 1u;

    for (i = 0; p && i + 32u <= n; i += 32u) {
        const uint64_t *w = (const uint64_t *)(p + i);
        a0 = mg_fold(a0, w[0], k0);
        a1 = mg_fold(a1, w[1], k1);
        a2 = mg_fold(a2, w[2], k2);
        a3 = mg_fold(a3, w[3], k3);
    }
    if (p && i < n) {
        uint64_t tail[4] = { 0, 0, 0, 0 };
        mg_copy(tail, p + i, n - i);
        a0 = mg_fold(a0, tail[0], k0);
        a1 = mg_fold(a1, tail[1], k1);
        a2 = mg_fold(a2, tail[2], k2);
        a3 = mg_fold(a3, tail[3], k3);
    }
    a0 = mg_fold(a0, (uint64_t)n, k1);
    if (ctx->flags & LETHE_FLAG_ANTIDEBUG) {
        const uint8_t *peb = (const uint8_t *)__readgsqword(0x60);
        uint64_t dbg = peb ? (uint64_t)peb[2] : 0u;
        if (ctx->nqip) {
            ULONG_PTR port = 0;
            LONG st = ctx->nqip(GetCurrentProcess(), 7u /* ProcessDebugPort */,
                                &port, sizeof(port), NULL);
            if (st >= 0 && port != 0)
                dbg |= 0x100u;
        }
        a1 = mg_fold(a1, dbg * 0x9E3779B97F4A7C15ull, k2);
    }
    out[0] = mg_fold(a0, a2, k3);
    out[1] = mg_fold(a1, a3, k0);
    out[2] = mg_fold(a2, a1, k1);
    out[3] = mg_fold(a3, a0, k2);
}

/* Effective page salt: the stored per-run salt, unmasked by the live witness
 * when integrity binding is authenticated. */
static void mg_page_salt(const MemGuardCtx *ctx, uint8_t salt[32])
{
    mg_copy(salt, ctx->page_salt, 32);
    if (ctx->flags & LETHE_FLAG_MEMGUARD_BIND) {
        uint64_t w[4];
        uint32_t i;
        mg_witness(ctx, w);
        for (i = 0; i < 32u; ++i)
            salt[i] = (uint8_t)(salt[i] ^ (uint8_t)(w[i >> 3] >> (8u * (i & 7u))));
        mg_zero(w, sizeof(w));
    }
}

/* Reassemble the scattered master key and the effective salt for a batch of
 * page-key derivations. The caller wipes both. */
static int mg_key_begin(const MemGuardCtx *ctx, uint8_t master[32],
                        uint8_t salt[32])
{
    if (key_scatter_get(master) != 0) {
        mg_zero(master, 32);
        return -1;
    }
    mg_page_salt(ctx, salt);
    return 0;
}

static int mg_key_page(const uint8_t master[32], const uint8_t salt[32],
                       uint32_t gp, uint8_t out[32])
{
    uint8_t info[sizeof(MG_PAGE_LABEL) + 4];
    int rc;
    mg_copy(info, MG_PAGE_LABEL, sizeof(MG_PAGE_LABEL));
    info[sizeof(MG_PAGE_LABEL) + 0] = (uint8_t)(gp & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 1] = (uint8_t)((gp >> 8) & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 2] = (uint8_t)((gp >> 16) & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 3] = (uint8_t)((gp >> 24) & 0xFFu);
    rc = crypto_hkdf_sha256(master, 32, salt, 32, info, sizeof(info), out, 32);
    mg_zero(info, sizeof(info));
    return rc;
}

/* One page key, derived and returned; the caller wipes `out`. */
static int mg_derive_page_key(const MemGuardCtx *ctx, uint32_t gp, uint8_t out[32])
{
    uint8_t master[32], salt[32];
    int rc = mg_key_begin(ctx, master, salt);
    if (rc == 0)
        rc = mg_key_page(master, salt, gp, out);
    mg_zero(master, sizeof(master));
    mg_zero(salt, sizeof(salt));
    return rc;
}

/* ---- anti-hook on the exception dispatch path (requirement 7) ----------- */

/* Heuristic: does a function entry look like an inline hook (jmp/push-ret/mov
 * rax,imm64;jmp rax trampolines)? The real KiUserExceptionDispatcher /
 * RtlDispatchException prologues do not begin with any of these. */
static int mg_bytes_look_hooked(const uint8_t *p)
{
    if (!p) {
        return 0;
    }
    if (p[0] == 0xE9) return 1;                              /* jmp rel32       */
    if (p[0] == 0xEB) return 1;                              /* jmp rel8        */
    if (p[0] == 0x68) return 1;                              /* push imm32; ret */
    if (p[0] == 0xFF && (p[1] == 0x25 || p[1] == 0xE0)) return 1; /* jmp [rip]/jmp rax */
    if (p[0] == 0x48 && p[1] == 0xB8) return 1;             /* mov rax, imm64  */
    if (p[0] == 0x49 && p[1] == 0xBB) return 1;             /* mov r11, imm64  */
    return 0;
}

static int mg_veh_path_hooked(void)
{
    union { FARPROC f; const uint8_t *b; } u;   /* pun avoids fnptr->data cast */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return 0;   /* can't locate ntdll -> don't block install */
    }
    {
        char nm1[] = {'K','i','U','s','e','r','E','x','c','e','p','t','i','o','n',
                      'D','i','s','p','a','t','c','h','e','r','\0'};
        u.f = GetProcAddress(ntdll, nm1);
        SecureZeroMemory(nm1, sizeof(nm1));
    }
    if (mg_bytes_look_hooked(u.b)) {
        return 1;
    }
    {
        char nm2[] = {'R','t','l','D','i','s','p','a','t','c','h',
                      'E','x','c','e','p','t','i','o','n','\0'};
        u.f = GetProcAddress(ntdll, nm2);
        SecureZeroMemory(nm2, sizeof(nm2));
    }
    if (mg_bytes_look_hooked(u.b)) {
        return 1;
    }
    return 0;
}

/* ---- page activation (all callers hold g_lock) -------------------------- */

/* Convert a known-plaintext, currently inaccessible or RX page into the
 * encrypted resting state (first-touch fallback, cooperative re-arm). Every
 * protection edge is checked; PG_FAILED prevents a later VEH pass from guessing
 * at unknown bytes. `key` is the page's derived key. */
static int mg_park_plain_page(MemGuardCtx *ctx, uint32_t gp, const uint8_t key[32])
{
    GuardPage *g = &ctx->pages[gp];
    DWORD old = 0;

    g->state = PG_TRANSITION;
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        g->state = PG_FAILED;
        return -1;
    }
    mg_xor_page(g->va, key, g->size);
    g->state = PG_XOR_ENC;
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
        /* Still encrypted and non-executable under the successful RW protect. */
        return -1;
    }
    return 0;
}

/* Apply the section-wide dark state. A failed whole-range protect is retried
 * page by page so a transient range-boundary failure does not leave plaintext
 * broadly readable. */
static int mg_dark_section(GuardSection *S)
{
    DWORD old = 0;
    uint32_t k;

    if (VirtualProtect(S->va, S->virtual_size, PAGE_NOACCESS, &old)) {
        return 0;
    }
    for (k = 0; k < S->page_count; ++k) {
        uint32_t off = k * MG_PAGE_SIZE;
        SIZE_T size = (SIZE_T)((S->virtual_size - off < MG_PAGE_SIZE)
                                  ? (S->virtual_size - off)
                                  : MG_PAGE_SIZE);
        if (!VirtualProtect(S->va + off, size, PAGE_NOACCESS, &old)) {
            return -1;
        }
    }
    return 0;
}

/*
 * Bring a PG_XOR_ENC page up to plaintext + RX.
 * Hot path: derive key + decrypt + CRC + two VirtualProtects, no allocation.
 * `prekey` (optional) is the page key derived by a caller that must not touch
 * the key scatter later (it is about to freeze the world); it is consumed.
 * Returns 0 on success, nonzero on failure (leaves the page dark on failure).
 */
static int mg_activate_page(MemGuardCtx *ctx, uint32_t gp, const uint8_t *prekey)
{
    GuardPage *g = &ctx->pages[gp];
    DWORD old = 0;
    uint32_t crc;
    uint8_t key[32];

    if (g->state == PG_ACTIVE) {
        return 0;   /* already resident (raced with another thread) */
    }
    if (g->state != PG_XOR_ENC) {
        return -1;
    }
    if (prekey) {
        mg_copy(key, prekey, sizeof(key));
    } else if (mg_derive_page_key(ctx, gp, key) != 0) {
        mg_zero(key, sizeof(key));
        return -1;
    }
    /* Page is NOACCESS. Make it writable (non-executable under DEP) to decrypt. */
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        mg_zero(key, sizeof(key));
        return -1;
    }
    mg_xor_page(g->va, key, g->size);   /* decrypt in place */

    /* Integrity check: recovered plaintext must match the split-time baseline.
     * With LETHE_FLAG_MEMGUARD_BIND a patched stub or attached debugger derives
     * a different key, so this is also where folded tamper evidence surfaces. */
    crc = mg_crc32(g->va, g->size);
    if (crc != g->crc) {
        mg_xor_page(g->va, key, g->size);           /* restore ct */
        mg_zero(key, sizeof(key));
        if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
            g->state = PG_XOR_ENC;
        }
        return -1;
    }

    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_EXECUTE_READ, &old)) {
        mg_xor_page(g->va, key, g->size);           /* restore ct */
        mg_zero(key, sizeof(key));
        if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
            g->state = PG_XOR_ENC;
        }
        return -1;
    }
    mg_zero(key, sizeof(key));
    FlushInstructionCache(GetCurrentProcess(), g->va, g->size);

    g->state = PG_ACTIVE;
    /* Stamp the activation clock for the cooperative sweep. See the comment on
     * GuardPage.last_touch; one interlocked write, no additional VEH work. */
    InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                          (LONG64)GetTickCount64());
    return 0;
}

/* Finalize page k of a streaming split. pending[0..avail) holds the section's
 * decompressed bytes from offset k*4096 (plus look-ahead while streaming). The
 * page is relocated, CRC-baselined, encrypted under its derived key (except the
 * faulting page, which stays plaintext but NOACCESS until the split commits),
 * written to its own page under a page-sized RW window, and darkened. */
static int mg_split_emit_page(MemGuardCtx *ctx, GuardSection *S,
                              MgSplitScratch *sc, uint32_t k,
                              const uint8_t *pending, uint32_t avail,
                              uint32_t active_local, uint32_t *reloc_cursor)
{
    uint32_t   gp = S->first_page + k;
    GuardPage *g  = &ctx->pages[gp];
    uint32_t   off = k * MG_PAGE_SIZE;
    uint32_t   data = 0;
    DWORD      old = 0;

    if (off < S->uncompressed_size) {
        data = S->uncompressed_size - off;
        if (data > g->size) data = g->size;
        if (data > avail) return -1;
    }
    mg_zero(sc->page, MG_PAGE_SIZE);
    if (avail) {
        /* Fixups need the look-ahead bytes; apply them in the pending window
         * (a straddling slot updates the next page's head in place). */
        if (mg_apply_relocs_in_range(ctx, (uint8_t *)(uintptr_t)pending,
                                     S->rva + off, avail,
                                     (uint64_t)S->rva + S->uncompressed_size,
                                     reloc_cursor) != 0) {
            /* Absolute pointers in code: a table some thread reads as data. */
            InterlockedExchange(&g->data_page, 1);
        }
        mg_copy(sc->page, pending, data);
    }
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        return -1;
    }
    /* Bytes past the decompressed data keep the image's existing contents,
     * exactly as the whole-section inflate left them. */
    if (data < g->size) {
        mg_copy(sc->page + data, g->va + data, g->size - data);
    }
    g->crc = mg_crc32(sc->page, g->size);
    if (k != active_local) {
        if (mg_key_page(sc->master, sc->salt, gp, sc->key) != 0) {
            /* The page still holds the image's prior bytes; the caller marks
             * the section failed and darkens it either way. */
            if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
                return -1;
            }
            return -1;
        }
        mg_xor_page(sc->page, sc->key, g->size);
        mg_zero(sc->key, sizeof(sc->key));
        g->state = PG_XOR_ENC;
    }
    mg_copy(g->va, sc->page, g->size);
    mg_zero(sc->page, MG_PAGE_SIZE);
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
        return -1;
    }
    return 0;
}

/* Zero the stored AES blob of a section that has split: its pages now live
 * encrypted in place under derived keys, so the blob is dead weight that a
 * snapshot plus the master key would turn back into the whole section. */
static void mg_wipe_stored(GuardSection *S)
{
    DWORD old = 0, tmp = 0;
    if (!S->stored || !S->stored_size)
        return;
    if (!VirtualProtect(S->stored, S->stored_size, PAGE_READWRITE, &old))
        return;
    __stosb(S->stored, 0, S->stored_size);
    if (!VirtualProtect(S->stored, S->stored_size, old, &tmp)) {
        /* Zeroed data page left writable; it was never executable. */
        return;
    }
}

/*
 * First-touch of a guarded section, streamed: verify the GCM tag over the
 * stored ciphertext, then CTR-decrypt + inflate chunk by chunk and finalize each
 * page (relocate, CRC baseline, encrypt under its derived key, write, darken)
 * as soon as it is complete. Bring the faulting page up RX at the end. Marks the
 * section SEC_SPLIT once every page is laid out. Runs under g_lock in the VEH.
 * Returns 0 on success.
 */
struct MgFreeze;
static int mg_freeze(struct MgFreeze *fz);
static void mg_thaw(struct MgFreeze *fz);

static int mg_decrypt_section(MemGuardCtx *ctx, GuardSection *S,
                              uint32_t active_local, struct MgFreeze *fz)
{
    MgSplitScratch *sc;
    SIZE_T   scratch_bytes = sizeof(MgSplitScratch);
    uint8_t  skey[32];
    uint32_t rva_aad = S->rva;
    uint32_t ct_off = 0, in_pos = 0, in_len = 0, dict_ofs = 0;
    uint32_t pend_len = 0, next_page = 0, out_total = 0, reloc_cursor = 0;
    DWORD    old = 0;
    int      rc = -1;
    int      frozen = 0;

    if (S->stored_size == 0 || S->uncompressed_size == 0) {
        return -1;
    }
    if (S->uncompressed_size > S->virtual_size) {
        return -1;
    }

    sc = (MgSplitScratch *)VirtualAlloc(NULL, scratch_bytes,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!sc) {
        return -1;
    }
    if (!lethe_virtual_lock(sc, scratch_bytes)) {
        mg_zero(sc, scratch_bytes);
        VirtualFree(sc, 0, MEM_RELEASE);
        return -1;
    }

    /* Prefer the scattered key the loader left alive: reassemble it once for
     * this split (section key + every page key), wipe it when done. */
    if (mg_key_begin(ctx, sc->master, sc->salt) != 0 ||
        lethe_derive_section_key(sc->master, ctx->kdf_salt, S->rva, skey) != 0) {
        mg_zero(skey, sizeof(skey));
        goto out;
    }
    /* Authenticate the whole stored unit before producing any plaintext. */
    if (crypto_aes256gcm_stream_begin(&sc->gcm, skey, S->nonce, S->stored,
                                      S->stored_size, S->tag,
                                      &rva_aad, sizeof(rva_aad)) != 0) {
        mg_zero(skey, sizeof(skey));
        goto out;
    }
    mg_zero(skey, sizeof(skey));
    tinfl_init(&sc->inflator);
    /* Every key this split needs is in the locked scratch and the tag is
     * verified: only now freeze the world for the in-place page writes (the
     * key scatter's SRW lock is never taken while threads are frozen). */
    if (fz && mg_freeze(fz) == 0) {
        frozen = 1;         /* else: historical unfrozen split */
    }

    for (;;) {
        size_t in_avail, out_avail;
        tinfl_status status;
        mz_uint32 flags = TINFL_FLAG_PARSE_ZLIB_HEADER;

        if (in_pos == in_len && ct_off < S->stored_size) {
            uint32_t n = S->stored_size - ct_off;
            if (n > MG_IN_CHUNK) n = MG_IN_CHUNK;
            crypto_aes256gcm_stream_xor(&sc->gcm, S->stored + ct_off, sc->in, n);
            ct_off += n;
            in_len = n;
            in_pos = 0;
        }
        if (ct_off < S->stored_size)
            flags |= TINFL_FLAG_HAS_MORE_INPUT;
        in_avail  = in_len - in_pos;
        out_avail = TINFL_LZ_DICT_SIZE - dict_ofs;
        status = tinfl_decompress(&sc->inflator, sc->in + in_pos, &in_avail,
                                  sc->dict, sc->dict + dict_ofs, &out_avail,
                                  flags);
        in_pos += (uint32_t)in_avail;
        if (out_avail) {
            uint32_t rd = 0;
            if (out_avail > (size_t)(S->uncompressed_size - out_total) ||
                pend_len + out_avail > MG_PENDING_CAP) {
                goto out;
            }
            mg_copy(sc->pending + pend_len, sc->dict + dict_ofs, out_avail);
            pend_len  += (uint32_t)out_avail;
            out_total += (uint32_t)out_avail;
            while (next_page < S->page_count &&
                   pend_len - rd >= MG_PAGE_SIZE + MG_RELOC_LOOKAHEAD) {
                if (mg_split_emit_page(ctx, S, sc, next_page, sc->pending + rd,
                                       pend_len - rd, active_local,
                                       &reloc_cursor) != 0) {
                    goto out;
                }
                rd += MG_PAGE_SIZE;
                ++next_page;
            }
            if (rd) {
                mg_copy(sc->pending, sc->pending + rd, pend_len - rd);
                mg_zero(sc->pending + (pend_len - rd), rd);
                pend_len -= rd;
            }
        }
        dict_ofs = (uint32_t)((dict_ofs + out_avail) & (TINFL_LZ_DICT_SIZE - 1u));
        if (status == TINFL_STATUS_DONE)
            break;
        if (status < TINFL_STATUS_DONE)
            goto out;
        if (status == TINFL_STATUS_NEEDS_MORE_INPUT &&
            in_pos == in_len && ct_off >= S->stored_size)
            goto out;   /* truncated stream */
    }
    if (out_total != S->uncompressed_size) {
        goto out;
    }
    /* Remaining pages: the tail of the data (no look-ahead left) and any pages
     * past the decompressed data. */
    {
        uint32_t rd = 0;
        while (next_page < S->page_count) {
            uint32_t avail = pend_len - rd;
            if (mg_split_emit_page(ctx, S, sc, next_page, sc->pending + rd,
                                   avail, active_local, &reloc_cursor) != 0) {
                goto out;
            }
            rd += (avail < MG_PAGE_SIZE) ? avail : MG_PAGE_SIZE;
            ++next_page;
        }
    }
    S->state = SEC_SPLIT;
    rc = 0;

out:
    if (frozen) {
        mg_thaw(fz);
    }
    crypto_aes256gcm_stream_end(&sc->gcm);
    mg_zero(sc, scratch_bytes);
    VirtualUnlock(sc, scratch_bytes);
    VirtualFree(sc, 0, MEM_RELEASE);
    if (rc != 0) {
        S->state = SEC_FAILED;
        (void)mg_dark_section(S);
        return -1;
    }
    mg_wipe_stored(S);
    {
        /* Once no section is still AES-encrypted, no section key is ever
         * derived again: drop the KDF salt too. */
        uint32_t m, still_encrypted = 0;
        for (m = 0; m < ctx->sec_count; ++m) {
            if (ctx->secs[m].state == SEC_ENCRYPTED) ++still_encrypted;
        }
        if (still_encrypted == 0) {
            mg_zero(ctx->kdf_salt, sizeof(ctx->kdf_salt));
        }
    }

    /* Bring the faulting page up RX. */
    {
        uint32_t gp_active = S->first_page + active_local;
        GuardPage *ga = &ctx->pages[gp_active];
        if (!VirtualProtect(ga->va, MG_PAGE_SIZE, PAGE_EXECUTE_READ, &old)) {
            /* Fall back: re-encrypt it so nothing plaintext lingers. Section is
             * already SEC_SPLIT, so a retry will route through mg_activate_page. */
            uint8_t key[32];
            if (mg_derive_page_key(ctx, gp_active, key) == 0) {
                (void)mg_park_plain_page(ctx, gp_active, key);
            } else {
                ga->state = PG_FAILED;
            }
            mg_zero(key, sizeof(key));
            return -1;
        }
        FlushInstructionCache(GetCurrentProcess(), ga->va, ga->size);
        ga->state = PG_ACTIVE;
        /* Stamp the activation clock for the cooperative sweep (see GuardPage
         * commentary); one interlocked write, no additional VEH work. */
        InterlockedExchange64((volatile LONG64 *)&ga->last_touch,
                              (LONG64)GetTickCount64());
    }
    return 0;
}

/* ---- freezing the world (all in-place transitions readers could observe) -- */

/* Enumerate every thread in this process except the caller's. Returns the
 * array of OpenThread handles (THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
 * SYNCHRONIZE) and their count. The caller is responsible for CloseHandle on
 * each handle and HeapFree on the array. Returns -1 (output (NULL, 0)) on any
 * failure, including a live thread that cannot be opened: a sweep must never
 * proceed while some thread of this process is left running unobserved. A
 * thread that exited after the snapshot (ERROR_INVALID_PARAMETER) is skipped. */
static int mg_enumerate_other_threads(HANDLE **handles_out, DWORD *count_out)
{
    HANDLE  snapshot;
    HANDLE *handles = NULL;
    DWORD   capacity = 0;
    DWORD   count = 0;
    DWORD   process_id;
    DWORD   current_thread_id;
    THREADENTRY32 entry;
    int     failed = 0;

    if (!handles_out || !count_out) {
        return -1;
    }
    *handles_out = NULL;
    *count_out = 0;

    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return -1;
    }

    process_id = GetCurrentProcessId();
    current_thread_id = GetCurrentThreadId();

    mg_zero(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (!Thread32First(snapshot, &entry)) {
        CloseHandle(snapshot);
        return 0;
    }

    do {
        HANDLE th;
        if (entry.th32OwnerProcessID != process_id ||
            entry.th32ThreadID == current_thread_id) {
            goto next;
        }
        th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | SYNCHRONIZE,
                        FALSE, entry.th32ThreadID);
        if (!th) {
            if (GetLastError() != ERROR_INVALID_PARAMETER) {
                failed = 1;     /* live but unopenable: refuse the sweep */
                break;
            }
            goto next;          /* exited after the snapshot */
        }
        if (count >= capacity) {
            DWORD new_cap = capacity ? capacity * 2u : 16u;
            HANDLE *grown = (HANDLE *)HeapAlloc(GetProcessHeap(), 0,
                                                new_cap * sizeof(HANDLE));
            if (!grown) {
                CloseHandle(th);
                failed = 1;
                break;
            }
            if (handles) {
                mg_copy(grown, handles, count * sizeof(HANDLE));
                HeapFree(GetProcessHeap(), 0, handles);
            }
            handles = grown;
            capacity = new_cap;
        }
        handles[count++] = th;
    next:
        entry.dwSize = sizeof(entry);
    } while (Thread32Next(snapshot, &entry));

    CloseHandle(snapshot);
    if (failed) {
        /* OOM or an unopenable live thread: release what we have and bail. */
        DWORD i;
        for (i = 0; i < count; ++i) {
            CloseHandle(handles[i]);
        }
        if (handles) {
            HeapFree(GetProcessHeap(), 0, handles);
        }
        return -1;
    }
    *handles_out = handles;
    *count_out = count;
    return 0;
}

typedef struct MgFreeze {
    HANDLE    *handles;
    ULONG_PTR *rips;        /* Rip per thread; (ULONG_PTR)-1 = unknown        */
    uint8_t   *suspended;   /* 1 = this freeze suspended it (resume exactly)  */
    DWORD      count;
} MgFreeze;

/* Release everything a (partial) freeze acquired, resuming exactly the
 * threads it suspended, then reopen the thread-start gate. */
static void mg_thaw(struct MgFreeze *fz)
{
    DWORD i;
    for (i = 0; i < fz->count; ++i) {
        if (fz->suspended && fz->suspended[i]) {
            (void)ResumeThread(fz->handles[i]);
        }
        CloseHandle(fz->handles[i]);
    }
    ReleaseSRWLockExclusive(&g_thread_gate);
    if (fz->handles)   HeapFree(GetProcessHeap(), 0, fz->handles);
    if (fz->rips)      HeapFree(GetProcessHeap(), 0, fz->rips);
    if (fz->suspended) HeapFree(GetProcessHeap(), 0, fz->suspended);
    mg_zero(fz, sizeof(*fz));
}

/*
 * Stop every other thread of the process:
 *   1. close the thread-start gate (threads created from now on wait in the
 *      stub TLS anchor before running any protected code);
 *   2. enumerate + open every other thread (any unopenable live thread fails);
 *   3. allocate the bookkeeping BEFORE freezing anything (HeapAlloc takes the
 *      heap lock, which a frozen thread could own);
 *   4. suspend each -- a failed suspend fails unless the thread already exited;
 *   5. read each context (GetThreadContext also waits for the suspension to
 *      complete) so callers can test Rip.
 * Returns 0 with the world frozen; -1 with everything released.
 * The caller must not hold any lock a frozen thread could wait on in a way that
 * blocks the caller afterwards (memguard calls it before g_lock, or inside the
 * VEH where g_lock is the only lock held and no frozen thread is needed).
 */
static int mg_freeze(struct MgFreeze *fz)
{
    DWORD i;
    mg_zero(fz, sizeof(*fz));
    AcquireSRWLockExclusive(&g_thread_gate);
    if (mg_enumerate_other_threads(&fz->handles, &fz->count) != 0) {
        fz->handles = NULL;
        fz->count = 0;
        ReleaseSRWLockExclusive(&g_thread_gate);
        return -1;
    }
    if (fz->count > 0) {
        fz->rips = (ULONG_PTR *)HeapAlloc(GetProcessHeap(), 0,
                                          fz->count * sizeof(ULONG_PTR));
        fz->suspended = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                             fz->count);
        if (!fz->rips || !fz->suspended) {
            mg_thaw(fz);
            return -1;
        }
    }
    for (i = 0; i < fz->count; ++i) {
        fz->rips[i] = (ULONG_PTR)-1;
        if (SuspendThread(fz->handles[i]) != (DWORD)-1) {
            fz->suspended[i] = 1;
        } else if (WaitForSingleObject(fz->handles[i], 0) == WAIT_OBJECT_0) {
            fz->rips[i] = 0;            /* exited: executes nothing */
        } else {
            mg_thaw(fz);                /* a live thread keeps running */
            return -1;
        }
    }
    for (i = 0; i < fz->count; ++i) {
        CONTEXT c;
        if (!fz->suspended[i]) continue;
        mg_zero(&c, sizeof(c));
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(fz->handles[i], &c)) {
            mg_thaw(fz);                /* suspension not provably complete */
            return -1;
        }
#if defined(_M_X64) || defined(__x86_64__)
        fz->rips[i] = (ULONG_PTR)c.Rip;
#else
        fz->rips[i] = (ULONG_PTR)c.Eip;
#endif
    }
    return 0;
}

/* Restore an idle (PG_SOFT) page: its plaintext never changed, so making it RX
 * again is invisible to every concurrent reader and needs no freeze. A read
 * fault proves the page is read as data. Runs under g_lock. */
static int mg_restore_soft(MemGuardCtx *ctx, uint32_t gp, ULONG_PTR access)
{
    GuardPage *g = &ctx->pages[gp];
    DWORD old = 0;
    if (g->state != PG_SOFT) {
        return -1;
    }
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_EXECUTE_READ, &old)) {
        return -1;
    }
    if (access == 0u) {
        InterlockedExchange(&g->data_page, 1);
    }
    g->state = PG_ACTIVE;
    InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                          (LONG64)GetTickCount64());
    return 0;
}

/* A decrypting transition (whole-section split, or activation of a page that
 * is read as data) briefly makes the page RW with mixed contents. Run it with
 * every other thread frozen so nobody can read a half-transformed page. If the
 * world cannot be frozen, fall back to the unfrozen transition (the historical
 * behaviour) rather than refusing to run the program. */
static int mg_frozen_decrypt_section(MemGuardCtx *ctx, GuardSection *S,
                                     uint32_t local)
{
    MgFreeze fz;
    return mg_decrypt_section(ctx, S, local, &fz);
}

static int mg_frozen_activate_page(MemGuardCtx *ctx, uint32_t gp)
{
    MgFreeze fz;
    uint8_t key[32];
    int rc, frozen;
    /* Derive before freezing: the key scatter takes an SRW lock. */
    if (mg_derive_page_key(ctx, gp, key) != 0) {
        mg_zero(key, sizeof(key));
        return -1;
    }
    frozen = mg_freeze(&fz) == 0;
    rc = mg_activate_page(ctx, gp, key);
    if (frozen) mg_thaw(&fz);
    mg_zero(key, sizeof(key));
    return rc;
}

/*
 * First-chance Vectored Exception Handler. Only acts on ACCESS_VIOLATIONs whose
 * faulting address lies inside a guarded, not-yet-resident page; everything else
 * is passed through (EXCEPTION_CONTINUE_SEARCH) so real faults are never masked.
 *
 * CET-IBT landing-pad contract: Windows reaches this handler through its
 * vectored-exception-handler chain via an indirect call. The landing pad lives
 * in a sibling ASM shim: cet_wrappers.asm::memguard_veh (`endbr64; jmp
 * memguard_veh_impl`). See docs/MITIGATION_PRESERVATION.md §1.
 */
LONG NTAPI memguard_veh(PEXCEPTION_POINTERS ep);  /* defined in cet_wrappers.asm */

LONG NTAPI memguard_veh_impl(PEXCEPTION_POINTERS ep)
{
    MemGuardCtx *ctx = g_ctx;
    EXCEPTION_RECORD *er;
    ULONG_PTR access;
    ULONG_PTR fault;
    uint32_t i;

    if (!ctx || !ep || !ep->ExceptionRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    er = ep->ExceptionRecord;
    if (er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        er->NumberParameters < 2) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    access = er->ExceptionInformation[0];
    /* Guarded code may fault while being read as data or fetched for execute.
     * A write AV is a real attempted mutation of resident RX code: forwarding
     * it is mandatory. Returning CONTINUE_EXECUTION for PG_ACTIVE here would
     * otherwise create an endless write-fault retry loop. */
    if (access != 0u && access != 8u) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    fault = (ULONG_PTR)er->ExceptionInformation[1]; /* faulting VA */

    for (i = 0; i < ctx->sec_count; ++i) {
        GuardSection *S = &ctx->secs[i];
        ULONG_PTR lo = (ULONG_PTR)S->va;
        ULONG_PTR hi = lo + S->virtual_size;
        uint32_t local, gp;
        LONG result;
        int managed_failure = 0;

        if (fault < lo || fault >= hi) {
            continue;
        }

        local = (uint32_t)((fault - lo) / MG_PAGE_SIZE);
        gp = S->first_page + local;

        /* Fast path: already resident (benign race with another thread). */
        if (ctx->pages[gp].state == PG_ACTIVE) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        EnterCriticalSection(&g_lock);
        if (ctx->pages[gp].state == PG_ACTIVE) {
            result = EXCEPTION_CONTINUE_EXECUTION;
        } else if (S->state == SEC_ENCRYPTED) {
            /* The split writes every page of the section in place: frozen. */
            if (mg_frozen_decrypt_section(ctx, S, local) == 0) {
                result = EXCEPTION_CONTINUE_EXECUTION;
            } else {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
            }
        } else if (S->state == SEC_SPLIT &&
                   ctx->pages[gp].state == PG_SOFT) {
            if (mg_restore_soft(ctx, gp, access) == 0) {
                result = EXCEPTION_CONTINUE_EXECUTION;
            } else {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
            }
        } else if (S->state == SEC_SPLIT &&
                   (access == 0u || ctx->pages[gp].data_page)) {
            /* Read as data: another thread may read it concurrently. */
            InterlockedExchange(&ctx->pages[gp].data_page, 1);
            if (mg_frozen_activate_page(ctx, gp) == 0) {
                result = EXCEPTION_CONTINUE_EXECUTION;
            } else {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
            }
        } else if (S->state == SEC_SPLIT) {
            if (mg_activate_page(ctx, gp, NULL) == 0) {
                result = EXCEPTION_CONTINUE_EXECUTION;
            } else {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
            }
        } else {
            result = EXCEPTION_CONTINUE_SEARCH;
            managed_failure = 1;
        }
        LeaveCriticalSection(&g_lock);
        /* A read/execute fault in a page owned by this handler is recoverable
         * only when its authenticated transition completes. Returning SEARCH
         * after a GCM/CRC/protection failure lets Windows exception reporting
         * touch the still-NOACCESS instruction page again, recursively
         * redispatching this VEH until STATUS_STACK_OVERFLOW. Memory guard is
         * EXE-only, so terminate this process deterministically after releasing
         * the lock; never resume unauthenticated or ambiguously protected code. */
        if (managed_failure) {
            (void)TerminateProcess(GetCurrentProcess(), ERROR_INVALID_DATA);
            /* TerminateProcess on the current process normally never returns.
             * If the kernel rejects it, do not fall back into recursive VEH
             * dispatch on the same inaccessible instruction page. */
            __fastfail(FAST_FAIL_FATAL_APP_EXIT);
        }
        return result;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

/*
 * Keep the guard's handler FIRST in the vectored chain.
 *
 * A protected program may register its own first-in-line vectored handler
 * after startup (the Go runtime and Node both do). That handler then runs
 * before ours for every guarded-page fault. If its code sits on a page that is
 * still NOACCESS, calling it faults inside exception dispatch, which calls it
 * again, recursing until the stack is gone; if it is resident it may claim the
 * fault as the program's own crash. The loader therefore routes the image's
 * imported RtlAddVectoredExceptionHandler -- and every pointer to it that the
 * image obtains through its imported GetProcAddress -- through this wrapper,
 * which performs the program's registration unchanged and then re-registers
 * the guard ahead of it.
 *
 * The same holds for vectored CONTINUE handlers, which Windows runs after a
 * vectored exception handler returns EXCEPTION_CONTINUE_EXECUTION. The Go
 * runtime's continue handler assumes every resumed access violation at a Go
 * PC is its own panic and rewrites R8/R9/RSP/RIP in the context, corrupting
 * the code the guard is about to resume. The guard therefore keeps its own
 * continue handler first; it claims the guarded-page faults, which ends the
 * continue chain before the program's handlers see them.
 */
typedef PVOID (WINAPI *MgAddVeh_t)(ULONG, PVECTORED_EXCEPTION_HANDLER);
typedef FARPROC (WINAPI *MgGetProc_t)(HMODULE, LPCSTR);
static MgAddVeh_t  g_real_add_veh;
static MgAddVeh_t  g_real_add_vch;
static MgGetProc_t g_real_get_proc;
static void       *g_gpa_k32;
static void       *g_gpa_kbase;
static volatile LONG g_filter_ready;
static volatile LONG g_veh_order_busy;

/* A read/execute access violation on a guarded page reaches the continue chain
 * only after a handler returned CONTINUE_EXECUTION for it; the guard is first
 * and either resolved it or terminated. The page may already have been re-armed
 * by a sweep between the guard's resolution and this call; resuming then simply
 * re-faults into the guard, so every non-failed guarded page is claimed. */
static LONG NTAPI mg_continue_handler(PEXCEPTION_POINTERS ep)
{
    MemGuardCtx *ctx = g_ctx;
    EXCEPTION_RECORD *er;
    ULONG_PTR fault;
    uint32_t i;

    if (!ctx || !ep || !ep->ExceptionRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    er = ep->ExceptionRecord;
    if (er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        er->NumberParameters < 2 ||
        (er->ExceptionInformation[0] != 0u &&
         er->ExceptionInformation[0] != 8u)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    fault = (ULONG_PTR)er->ExceptionInformation[1];
    for (i = 0; i < ctx->sec_count; ++i) {
        const GuardSection *S = &ctx->secs[i];
        ULONG_PTR lo = (ULONG_PTR)S->va;
        if (fault >= lo && fault < lo + S->virtual_size) {
            uint32_t gp = S->first_page +
                          (uint32_t)((fault - lo) / MG_PAGE_SIZE);
            return (ctx->pages[gp].state == PG_ACTIVE ||
                    ((ctx->pages[gp].state == PG_XOR_ENC ||
                      ctx->pages[gp].state == PG_SOFT) &&
                     S->state == SEC_SPLIT))
                ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void mg_order_lock(void)
{
    while (InterlockedCompareExchange(&g_veh_order_busy, 1, 0) != 0) {
        YieldProcessor();
    }
}

static PVOID WINAPI mg_add_veh_keep_guard_first(
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    PVOID handle = g_real_add_veh(first, handler);
    MemGuardCtx *ctx;

    if (!handle || !first) {
        return handle;
    }
    mg_order_lock();
    ctx = g_ctx;
    if (ctx && ctx->veh) {
        /* Add the new registration before dropping the old one so a guarded
         * fault on another thread always finds the guard in the chain. */
        PVOID again = AddVectoredExceptionHandler(1 /* first */, memguard_veh);
        if (again) {
            PVOID old = ctx->veh;
            ctx->veh = again;
            RemoveVectoredExceptionHandler(old);
        }
    }
    InterlockedExchange(&g_veh_order_busy, 0);
    return handle;
}

static PVOID WINAPI mg_add_vch_keep_guard_first(
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    PVOID handle = g_real_add_vch(first, handler);
    MemGuardCtx *ctx;

    if (!handle || !first) {
        return handle;
    }
    mg_order_lock();
    ctx = g_ctx;
    if (ctx && ctx->vch) {
        PVOID again = AddVectoredContinueHandler(1 /* first */,
                                                 mg_continue_handler);
        if (again) {
            PVOID old = ctx->vch;
            ctx->vch = again;
            RemoveVectoredContinueHandler(old);
        }
    }
    InterlockedExchange(&g_veh_order_busy, 0);
    return handle;
}

/* GetProcAddress as imported by the protected image: resolve normally, then
 * pass the result through the same filter as static imports, so a handler
 * registered through a run-time-resolved pointer still keeps the guard first.
 * Same module as the program's own call site (the stub is grafted into the
 * image), so caller-dependent resolution in kernelbase is unchanged. */
static FARPROC WINAPI mg_get_proc_address(HMODULE module, LPCSTR name)
{
    FARPROC p = g_real_get_proc ? g_real_get_proc(module, name) : NULL;
    return (FARPROC)memguard_filter_import((void *)p);
}

static void mg_filter_init(void)
{
    HMODULE ntdll, k32, kbase;
    char eh[] = {'R','t','l','A','d','d','V','e','c','t','o','r','e','d',
                 'E','x','c','e','p','t','i','o','n','H','a','n','d','l',
                 'e','r','\0'};
    char ch[] = {'R','t','l','A','d','d','V','e','c','t','o','r','e','d',
                 'C','o','n','t','i','n','u','e','H','a','n','d','l','e',
                 'r','\0'};
    char gp[] = {'G','e','t','P','r','o','c','A','d','d','r','e','s','s','\0'};

    if (g_filter_ready)
        return;
    ntdll = GetModuleHandleW(L"ntdll.dll");
    k32   = GetModuleHandleW(L"kernel32.dll");
    kbase = GetModuleHandleW(L"kernelbase.dll");
    if (ntdll) {
        g_real_add_veh = (MgAddVeh_t)(void *)GetProcAddress(ntdll, eh);
        g_real_add_vch = (MgAddVeh_t)(void *)GetProcAddress(ntdll, ch);
    }
    if (k32)
        g_gpa_k32 = (void *)GetProcAddress(k32, gp);
    if (kbase)
        g_gpa_kbase = (void *)GetProcAddress(kbase, gp);
    mg_zero(eh, sizeof(eh));
    mg_zero(ch, sizeof(ch));
    mg_zero(gp, sizeof(gp));
    InterlockedExchange(&g_filter_ready, 1);
}

void *memguard_filter_import(void *resolved)
{
    if (!resolved) {
        return resolved;
    }
    mg_filter_init();
    if (g_real_add_veh && resolved == (void *)g_real_add_veh) {
        return (void *)mg_add_veh_keep_guard_first;
    }
    if (g_real_add_vch && resolved == (void *)g_real_add_vch) {
        return (void *)mg_add_vch_keep_guard_first;
    }
    if ((g_gpa_k32 && resolved == g_gpa_k32) ||
        (g_gpa_kbase && resolved == g_gpa_kbase)) {
        if (!g_real_get_proc) {
            g_real_get_proc = (MgGetProc_t)resolved;
        }
        return (void *)mg_get_proc_address;
    }
    return resolved;
}

/* Zero + unlock + release the guarded region. ctx lives INSIDE it, so capture
 * the fields we need before wiping. */
static void mg_free_region(MemGuardCtx *ctx)
{
    void   *rb = ctx->region_base;
    uint8_t *data = (uint8_t *)ctx;   /* ctx == committed-region start */
    SIZE_T  db = ctx->data_bytes;

    if (db) {
        mg_zero(data, db);
        VirtualUnlock(data, db);
    }
    if (rb) {
        VirtualFree(rb, 0, MEM_RELEASE);
    }
}

static uint8_t  *s_pending_reloc_blob  = NULL;
static uint32_t  s_pending_reloc_size  = 0;
static int64_t   s_pending_reloc_delta = 0;

void memguard_discard_pending_relocs(void)
{
    if (s_pending_reloc_blob) {
        mg_zero(s_pending_reloc_blob, s_pending_reloc_size);
        VirtualFree(s_pending_reloc_blob, 0, MEM_RELEASE);
        s_pending_reloc_blob = NULL;
    }
    s_pending_reloc_size  = 0;
    s_pending_reloc_delta = 0;
}

int memguard_set_relocs(const uint8_t *reloc_blob, uint32_t reloc_size,
                        int64_t delta)
{
    memguard_discard_pending_relocs();
    if (!reloc_blob || !reloc_size || delta == 0)
        return 0;
    s_pending_reloc_blob = (uint8_t *)VirtualAlloc(NULL, reloc_size,
                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!s_pending_reloc_blob)
        return 1;
    mg_copy(s_pending_reloc_blob, reloc_blob, reloc_size);
    s_pending_reloc_size  = reloc_size;
    s_pending_reloc_delta = delta;
    return 0;
}

static void mg_free_owned_relocs(MemGuardCtx *ctx)
{
    if (ctx && ctx->reloc_blob) {
        mg_zero(ctx->reloc_blob, ctx->reloc_size);
        VirtualFree(ctx->reloc_blob, 0, MEM_RELEASE);
        ctx->reloc_blob = NULL;
        ctx->reloc_size = 0;
        ctx->reloc_delta = 0;
    }
}

/* stub_hooks.h: reads flags bit3. */
int memguard_enabled(const PackInfo *pi)
{
    return (pi && (pi->flags & LETHE_FLAG_MEMGUARD)) ? 1 : 0;
}

/* ---- Control Flow Guard: the guard's OS-invoked entry points -------------- */

static DWORD WINAPI mg_sweep_worker(LPVOID param);

/*
 * In a CFG-enforcing process ntdll reaches vectored handlers, and the kernel
 * starts threads, through guarded indirect calls; the program reaches the
 * import wrappers the same way whenever it calls through a function pointer.
 * The packer's guard table lists only the stub entry and TLS callbacks, so
 * register the guard's own callbacks as valid targets. No-op without CFG.
 */
static int mg_allow_call_targets(void)
{
    typedef BOOL (WINAPI *GetPolicyFn)(HANDLE, PROCESS_MITIGATION_POLICY,
                                       PVOID, SIZE_T);
    typedef BOOL (WINAPI *SetValidTargetsFn)(HANDLE, PVOID, SIZE_T, ULONG,
                                             PCFG_CALL_TARGET_INFO);
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy;
    HMODULE kernelbase = GetModuleHandleW(L"kernelbase.dll");
    GetPolicyFn get_policy;
    SetValidTargetsFn set_valid_targets;
    uintptr_t targets[6];
    uint32_t i;

    if (!kernelbase) {
        return 1;
    }
    get_policy = (GetPolicyFn)(void *)GetProcAddress(
        kernelbase, "GetProcessMitigationPolicy");
    mg_zero(&policy, sizeof(policy));
    if (get_policy &&
        get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy,
                   &policy, sizeof(policy)) &&
        !policy.EnableControlFlowGuard) {
        return 0;   /* CFG is not enforced: every address is callable. */
    }
    set_valid_targets = (SetValidTargetsFn)(void *)GetProcAddress(
        kernelbase, "SetProcessValidCallTargets");
    if (!set_valid_targets) {
        return 1;
    }
    targets[0] = (uintptr_t)(void *)memguard_veh;
    targets[1] = (uintptr_t)(void *)mg_continue_handler;
    targets[2] = (uintptr_t)(void *)mg_add_veh_keep_guard_first;
    targets[3] = (uintptr_t)(void *)mg_add_vch_keep_guard_first;
    targets[4] = (uintptr_t)(void *)mg_get_proc_address;
    targets[5] = (uintptr_t)(void *)mg_sweep_worker;
    for (i = 0; i < 6u; ++i) {
        CFG_CALL_TARGET_INFO info;
        uintptr_t page = targets[i] & ~(uintptr_t)0xFFFu;
        info.Offset = (ULONG_PTR)(targets[i] - page);
        info.Flags = CFG_CALL_TARGET_VALID;
        if (!set_valid_targets(GetCurrentProcess(), (PVOID)page, 0x1000u, 1u,
                               &info)) {
            return 1;
        }
    }
    return 0;
}

/* ---- thread gate / worker identity (called from the stub TLS anchor) ----- */

void memguard_thread_gate(void)
{
    if (g_gate_armed) {
        AcquireSRWLockShared(&g_thread_gate);
        ReleaseSRWLockShared(&g_thread_gate);
    }
}

int memguard_owns_current_thread(void)
{
    LONG tid = g_mg_worker_tid;
    return tid != 0 && (DWORD)tid == GetCurrentThreadId();
}

/* ---- sweep worker lifecycle --------------------------------------------- */

/* Start the background sweep worker (single CreateThread site). Started
 * suspended so its id is published before its TLS attach runs, and registered
 * as a CFG target. Returns 0 on success. */
static int mg_start_sweeper(MemGuardCtx *ctx, uint32_t ms_threshold,
                            uint32_t interval_ms, uint32_t slew)
{
    DWORD tid = 0;
    if (InterlockedCompareExchange(&ctx->sweep_worker_running, 1, 0) != 0) {
        return 0;   /* already running (idempotent) */
    }
    ctx->sweep_ms_threshold = ms_threshold;
    ctx->sweep_interval_ms = interval_ms;
    ctx->sweep_slew = slew;
    ctx->sweep_stop_event = CreateEventW(NULL, TRUE /* manual */,
                                         FALSE /* initial */, NULL);
    if (!ctx->sweep_stop_event) {
        ctx->sweep_worker_running = 0;
        return 1;
    }
    ctx->sweep_worker = CreateThread(NULL, 0, mg_sweep_worker, ctx,
                                     CREATE_SUSPENDED, &tid);
    if (!ctx->sweep_worker) {
        CloseHandle(ctx->sweep_stop_event);
        ctx->sweep_stop_event = NULL;
        ctx->sweep_worker_running = 0;
        return 1;
    }
    InterlockedExchange(&g_mg_worker_tid, (LONG)tid);
    if (ResumeThread(ctx->sweep_worker) == (DWORD)-1) {
        InterlockedExchange(&g_mg_worker_tid, 0);
        (void)TerminateThread(ctx->sweep_worker, 1);
        CloseHandle(ctx->sweep_worker);
        ctx->sweep_worker = NULL;
        CloseHandle(ctx->sweep_stop_event);
        ctx->sweep_stop_event = NULL;
        ctx->sweep_worker_running = 0;
        return 1;
    }
    return 0;
}

/* Signal + bounded-wait the worker (never INFINITE: see memguard_shutdown). */
static void mg_stop_sweeper(MemGuardCtx *ctx)
{
    if (ctx->sweep_worker) {
        if (ctx->sweep_stop_event) {
            SetEvent(ctx->sweep_stop_event);
        }
        (void)WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE);
        CloseHandle(ctx->sweep_worker);
        ctx->sweep_worker = NULL;
        InterlockedExchange(&g_mg_worker_tid, 0);
    }
    if (ctx->sweep_stop_event) {
        CloseHandle(ctx->sweep_stop_event);
        ctx->sweep_stop_event = NULL;
    }
    ctx->sweep_worker_running = 0;
}

/* Parse LETHE_MEMGUARD_IDLE_MS without the CRT; 0 when unset or invalid. */
static uint32_t mg_env_interval_ms(void)
{
    char  env_buf[32];
    DWORD env_len, i;
    uint32_t v = 0;

    env_len = GetEnvironmentVariableA("LETHE_MEMGUARD_IDLE_MS",
                                      env_buf, sizeof(env_buf));
    if (env_len == 0 || env_len >= sizeof(env_buf)) {
        return 0;
    }
    for (i = 0; i < env_len; ++i) {
        char c = env_buf[i];
        if (c < '0' || c > '9') return 0;
        if (v > (UINT32_MAX - (uint32_t)(c - '0')) / 10u) return 0;
        v = v * 10u + (uint32_t)(c - '0');
    }
    return v;
}

static uint32_t mg_auto_slew(uint32_t total_pages)
{
    uint32_t cap = total_pages / 4u;
    if (cap < MG_AUTO_SLEW_MIN) cap = MG_AUTO_SLEW_MIN;
    if (cap > MG_AUTO_SLEW_MAX) cap = MG_AUTO_SLEW_MAX;
    return cap;
}

/*
 * Install the guard. Returns 0 on success; nonzero on any failure. The caller
 * treats an authenticated memory-guard request as mandatory and fails startup.
 */
int memguard_install(void *image_base, const PackInfo *pi,
                     const SectionDesc *secs)
{
    MemGuardCtx *ctx;
    uint8_t     *region, *data;
    SIZE_T       off_secs, off_pages, off_keys, data_bytes, reserve_total;
    SIZE_T       term, aligned_data;
    uint32_t     sec_count = 0, page_count = 0, i, j, gp, key_slots;
    DWORD        old = 0;
    int          auto_evict;

    if (!image_base || !pi || !secs || !memguard_enabled(pi)) {
        return 1;
    }
    if (g_ctx) {
        return 1; /* install exactly once */
    }
    /* Eviction and integrity binding are memguard refinements; a PackInfo
     * that requests them without memguard is malformed (fail closed above). */
    auto_evict = (pi->flags & LETHE_FLAG_MEMGUARD_EVICT) != 0;

    /* Count guarded (executable, non-empty) sections and their total pages. */
    for (i = 0; i < pi->section_count; ++i) {
        if ((secs[i].characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            secs[i].virtual_size != 0) {
            uint32_t pages = ((secs[i].virtual_size - 1u) / MG_PAGE_SIZE) + 1u;
            if (sec_count == UINT32_MAX || page_count > UINT32_MAX - pages)
                return 1;
            ++sec_count;
            page_count += pages;
        }
    }
    if (sec_count == 0) {
        /* Decline the install so the loader tears down the scattered key and
         * any staged relocation recipe instead of leaking no-op state. */
        return 1;
    }

    /* If the exception dispatch path is inline-hooked, an installed VEH could be
     * bypassed -> arming NOACCESS would then crash on the first code fault. */
    if (mg_veh_path_hooked()) {
        return 1;
    }
    if (mg_allow_call_targets() != 0) {
        return 1;
    }

    if (!g_lock_ready) {
        InitializeCriticalSection(&g_lock);
        g_lock_ready = 1;
    }

    key_slots = auto_evict ? mg_auto_slew(page_count) : 64u;

    /* Region layout: [ctx][secs[]][pages[]][sweep_keys[]], carved from one block. */
    if (mg_size_align(sizeof(MemGuardCtx), 8u, &off_secs) != 0 ||
        mg_size_mul((SIZE_T)sec_count, sizeof(GuardSection), &term) != 0 ||
        mg_size_add(off_secs, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_pages) != 0 ||
        mg_size_mul((SIZE_T)page_count, sizeof(GuardPage), &term) != 0 ||
        mg_size_add(off_pages, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_keys) != 0 ||
        mg_size_mul((SIZE_T)key_slots, 32u, &term) != 0 ||
        mg_size_add(off_keys, term, &data_bytes) != 0 ||
        mg_size_align(data_bytes, MG_PAGE_SIZE, &aligned_data) != 0 ||
        mg_size_add(MG_PAGE_SIZE, aligned_data, &term) != 0 ||
        mg_size_add(term, MG_PAGE_SIZE, &reserve_total) != 0) {
        return 1;
    }

    /* Guard the guard: reserve [guard page][data...][guard page]; commit + lock
     * only the middle. The flanking pages stay reserved (any touch faults). */
    region = (uint8_t *)VirtualAlloc(NULL, reserve_total, MEM_RESERVE,
                                     PAGE_NOACCESS);
    if (!region) {
        return 1;
    }
    data = (uint8_t *)VirtualAlloc(region + MG_PAGE_SIZE, data_bytes,
                                   MEM_COMMIT, PAGE_READWRITE);
    if (!data) {
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }
    if (!lethe_virtual_lock(data, data_bytes)) {
        mg_zero(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    ctx = (MemGuardCtx *)data;       /* committed memory is zero-filled */
    ctx->image_base   = image_base;
    ctx->flags        = pi->flags;
    mg_copy(ctx->kdf_salt, pi->kdf_salt, sizeof(ctx->kdf_salt));
    ctx->veh          = NULL;
    ctx->secs         = (GuardSection *)(data + off_secs);
    ctx->pages        = (GuardPage *)(data + off_pages);
    ctx->sweep_keys   = (uint8_t (*)[32])(data + off_keys);
    ctx->sweep_key_slots = key_slots;
    ctx->region_base  = region;
    ctx->region_total = reserve_total;
    ctx->data_bytes   = data_bytes;
    ctx->sec_count    = sec_count;
    ctx->page_count   = page_count;
    ctx->self_base    = (const uint8_t *)image_base + pi->stub_text_rva;
    ctx->self_size    = pi->stub_text_size;
    ctx->reloc_blob   = s_pending_reloc_blob;
    ctx->reloc_size   = s_pending_reloc_size;
    ctx->reloc_delta  = s_pending_reloc_delta;
    ctx->relocs_sorted = mg_relocs_ascending(ctx->reloc_blob, ctx->reloc_size);
    s_pending_reloc_blob  = NULL;
    s_pending_reloc_size  = 0;
    s_pending_reloc_delta = 0;

    /* Per-run page salt and witness keys. No per-page key table exists: page
     * keys are derived from the scattered master key on demand. */
    if (mg_rand(ctx->page_salt, sizeof(ctx->page_salt)) != 0 ||
        mg_rand(ctx->wit_key, sizeof(ctx->wit_key)) != 0) {
        mg_free_owned_relocs(ctx);
        mg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }
    if (ctx->flags & LETHE_FLAG_MEMGUARD_BIND) {
        uint64_t w0[4];
        if ((uint64_t)pi->stub_text_size == 0u) {
            mg_free_owned_relocs(ctx);
            mg_zero(data, data_bytes);
            VirtualUnlock(data, data_bytes);
            VirtualFree(region, 0, MEM_RELEASE);
            return 1;
        }
        if (ctx->flags & LETHE_FLAG_ANTIDEBUG) {
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            char nq[] = {'N','t','Q','u','e','r','y','I','n','f','o','r','m',
                         'a','t','i','o','n','P','r','o','c','e','s','s','\0'};
            if (ntdll)
                ctx->nqip = (MgNtQip_t)(void *)GetProcAddress(ntdll, nq);
            mg_zero(nq, sizeof(nq));
        }
        /* Install runs right after the loader's code-hash key binding proved
         * the stub .text intact, so this witness is the clean reference. */
        mg_witness(ctx, w0);
        for (i = 0; i < 32u; ++i)
            ctx->page_salt[i] = (uint8_t)(ctx->page_salt[i] ^
                                          (uint8_t)(w0[i >> 3] >> (8u * (i & 7u))));
        mg_zero(w0, sizeof(w0));
    }

    /* Snapshot section descriptors + fill per-page metadata. */
    j = 0;
    gp = 0;
    for (i = 0; i < pi->section_count; ++i) {
        const SectionDesc *sd = &secs[i];
        GuardSection *S;
        uint32_t vs, pc, k;

        if (!(sd->characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            sd->virtual_size == 0) {
            continue;
        }
        vs = sd->virtual_size;
        S = &ctx->secs[j++];
        S->state            = SEC_ENCRYPTED;
        S->va               = (uint8_t *)image_base + sd->rva;
        S->stored           = (uint8_t *)image_base + sd->stored_rva;
        S->rva              = sd->rva;
        S->virtual_size     = vs;
        S->stored_size      = sd->stored_size;
        S->uncompressed_size = sd->uncompressed_size;
        S->characteristics  = sd->characteristics;
        mg_copy(S->nonce, sd->gcm_nonce, sizeof(S->nonce));
        mg_copy(S->tag,   sd->gcm_tag,   sizeof(S->tag));

        pc = ((vs - 1u) / MG_PAGE_SIZE) + 1u;
        S->first_page = gp;
        S->page_count = pc;
        for (k = 0; k < pc; ++k) {
            GuardPage *g = &ctx->pages[gp];
            uint32_t off = k * MG_PAGE_SIZE;
            g->va         = S->va + off;
            g->size       = (vs - off < MG_PAGE_SIZE) ? (vs - off) : MG_PAGE_SIZE;
            g->sec_index  = (uint32_t)(j - 1u);
            g->crc        = 0;
            g->state      = PG_UNINIT;
            ++gp;
        }
    }

    /* Publish, then register the first-chance VEH BEFORE arming NOACCESS. */
    g_ctx = ctx;
    ctx->veh = AddVectoredExceptionHandler(1 /* first */, memguard_veh);
    if (ctx->veh) {
        ctx->vch = AddVectoredContinueHandler(1 /* first */,
                                              mg_continue_handler);
        if (!ctx->vch) {
            RemoveVectoredExceptionHandler(ctx->veh);
            ctx->veh = NULL;
        }
    }
    InterlockedExchange(&g_gate_armed, 1);
    /* Opt-in automatic eviction: the resident plaintext set is bounded by
     * recent use without any host cooperation. A requested policy that cannot
     * start rejects startup like every other memguard failure. */
    if (ctx->veh && auto_evict) {
        uint32_t interval = mg_env_interval_ms();
        if (interval == 0) interval = MG_AUTO_INTERVAL_MS;
        if (interval < MG_AUTO_INTERVAL_MIN_MS) interval = MG_AUTO_INTERVAL_MIN_MS;
        if (interval > MG_AUTO_INTERVAL_MAX_MS) interval = MG_AUTO_INTERVAL_MAX_MS;
        if (mg_start_sweeper(ctx, interval * MG_AUTO_IDLE_FACTOR, interval,
                             key_slots) != 0) {
            RemoveVectoredContinueHandler(ctx->vch);
            RemoveVectoredExceptionHandler(ctx->veh);
            ctx->vch = NULL;
            ctx->veh = NULL;
        }
    }
    if (!ctx->veh) {
        InterlockedExchange(&g_gate_armed, 0);
        g_ctx = NULL;
        mg_free_owned_relocs(ctx);
        mg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    /* Arm: mark each guarded section PAGE_NOACCESS. */
    for (j = 0; j < ctx->sec_count; ++j) {
        GuardSection *S = &ctx->secs[j];
        if (!VirtualProtect(S->va, S->virtual_size, PAGE_NOACCESS, &old)) {
            uint32_t m;
            int rollback_failed = 0;
            for (m = 0; m < j; ++m) {
                DWORD t = 0;
                if (!VirtualProtect(ctx->secs[m].va,
                                    ctx->secs[m].virtual_size,
                                    PAGE_READWRITE, &t)) {
                    rollback_failed = 1;
                }
            }
            mg_stop_sweeper(ctx);
            InterlockedExchange(&g_gate_armed, 0);
            RemoveVectoredExceptionHandler(ctx->veh);
            RemoveVectoredContinueHandler(ctx->vch);
            g_ctx = NULL;
            mg_free_owned_relocs(ctx);
            mg_zero(data, data_bytes);
            VirtualUnlock(data, data_bytes);
            VirtualFree(region, 0, MEM_RELEASE);
            return rollback_failed ? 2 : 1;
        }
    }

    return 0;
}

/*
 * Continuous self-integrity check (stub_hooks.h). Under the existing lock,
 * recompute the CRC32 of every PG_ACTIVE page and compare it against the
 * split-time baseline (GuardPage.crc). An ACTIVE page is plaintext + immutable
 * PAGE_EXECUTE_READ, so the recovered code bytes are readable and, on a clean
 * run, byte-identical to the baseline. A mismatch means a resident code page was
 * patched behind the guard's back (e.g. via a transient RW VirtualProtect). This
 * is ADDITIVE and read-only: it never advances or rewinds the page-state machine
 * and never re-encrypts. Returns nonzero on the first mismatch, else 0.
 */
int memguard_verify_active_pages(void)
{
    MemGuardCtx *ctx = g_ctx;
    uint32_t i;
    int mismatch = 0;

    if (!ctx || !g_lock_ready) {
        return 0;   /* memguard not installed -> nothing to verify */
    }

    EnterCriticalSection(&g_lock);
    for (i = 0; i < ctx->page_count; ++i) {
        GuardPage *g = &ctx->pages[i];
        if (g->state == PG_ACTIVE) {
            if (mg_crc32(g->va, g->size) != g->crc) {
                mismatch = 1;
                break;
            }
        }
    }
    LeaveCriticalSection(&g_lock);
    return mismatch;
}

/*
 * Memguard activation telemetry. Fills stats_out with a point-in-time snapshot
 * of the page- and section-state counters. The read runs under g_lock so the
 * returned counts are internally consistent (no partial transitions). Pure
 * read: never advances or rewinds a page state and never touches the VEH.
 *
 * Returns 1 when memguard is installed and the snapshot is valid; 0 otherwise
 * (stats are zero-filled on the 0 path).
 */
int memguard_get_activation_stats(MemGuardStats *stats_out)
{
    MemGuardCtx *ctx = g_ctx;
    uint32_t i;

    if (!stats_out) {
        return 0;
    }
    /* Zero-fill up front; callers see empty counts when memguard isn't live. */
    stats_out->total_pages = 0;
    stats_out->active_pages = 0;
    stats_out->xor_encrypted = 0;
    stats_out->uninit_pages = 0;
    stats_out->failed_pages = 0;
    stats_out->total_sections = 0;
    stats_out->split_sections = 0;

    if (!ctx || !g_lock_ready) {
        return 0;
    }

    EnterCriticalSection(&g_lock);
    stats_out->total_pages = ctx->page_count;
    stats_out->total_sections = ctx->sec_count;
    for (i = 0; i < ctx->page_count; ++i) {
        LONG state = ctx->pages[i].state;
        switch (state) {
        case PG_ACTIVE:
        case PG_SOFT:       /* plaintext resident, merely NOACCESS */
            stats_out->active_pages++;
            break;
        case PG_XOR_ENC:
            stats_out->xor_encrypted++;
            break;
        case PG_UNINIT:
            stats_out->uninit_pages++;
            break;
        case PG_FAILED:
        case PG_TRANSITION:
        default:
            stats_out->failed_pages++;
            break;
        }
    }
    for (i = 0; i < ctx->sec_count; ++i) {
        if (ctx->secs[i].state == SEC_SPLIT) {
            stats_out->split_sections++;
        }
    }
    LeaveCriticalSection(&g_lock);
    return 1;
}

/* ---- cooperative page-cycling sweep ------------------------------------- */
/*
 * See docs/MEMGUARD_CYCLING_DESIGN.md for the full rationale. Short version:
 * suspending every other thread, reading each Rip, and only re-arming pages no
 * thread is currently inside is the SINGLE RACE-FREE path to re-encrypting
 * native code without corrupting an in-flight instruction fetch.
 */

/* Compute the slew cap: max(1, min(64, total_pages / 10)). */
static uint32_t mg_sweep_slew_cap(uint32_t total_pages)
{
    uint32_t cap = total_pages / 10u;
    if (cap < 1u) cap = 1u;
    if (cap > 64u) cap = 64u;
    return cap;
}

/*
 * One sweep (a clock / second-chance policy). MUST NOT be called with g_lock
 * held.
 *
 *   Phase A (soft, under g_lock, nothing frozen): every ACTIVE page that has
 *   been resident for at least ms_threshold is made NOACCESS with its
 *   plaintext untouched (PG_SOFT). Any touch faults and the VEH simply restores
 *   RX -- no content changes, so no reader can observe anything partial, and a
 *   read fault marks the page as data. Pages that are really in use bounce back
 *   for the cost of one fault.
 *
 *   Phase B (hard, frozen): pages that stayed PG_SOFT for a whole sweep
 *   interval are re-encrypted in place. Their keys are derived first, while
 *   every thread still runs (key_scatter takes an SRW lock a frozen thread
 *   could own); then the world is frozen (mg_freeze: start gate closed, every
 *   other thread suspended, every Rip read), g_lock is only TRY-acquired --
 *   if a frozen thread owns it, the sweep backs off -- and pages no Rip sits
 *   inside are parked. mg_thaw resumes exactly the threads it suspended. No
 *   thread of the process runs while the sweep holds g_lock in phase B, so
 *   nothing can exit the process under it.
 *
 * Returns the number of pages re-encrypted.
 */
static int mg_sweep_inner(MemGuardCtx *ctx, uint32_t ms_threshold)
{
    LONG64        now = (LONG64)GetTickCount64();
    uint32_t      slew;
    uint32_t     *candidates = NULL;
    uint32_t      cand_count = 0;
    uint32_t      i, k, scanned, softened = 0;
    LONG          epoch;
    int           rearmed = 0;
    int           abort_sweep = 0;
    uint8_t       master[32], salt[32];
    MgFreeze      fz;

    AcquireSRWLockExclusive(&g_sweep_serial);
    slew = ctx->sweep_slew ? ctx->sweep_slew : mg_sweep_slew_cap(ctx->page_count);
    if (slew > ctx->sweep_key_slots) slew = ctx->sweep_key_slots;
    epoch = InterlockedIncrement(&ctx->sweep_epoch);
    candidates = (uint32_t *)HeapAlloc(GetProcessHeap(), 0,
                                       slew * sizeof(uint32_t));
    if (!candidates) {
        ReleaseSRWLockExclusive(&g_sweep_serial);
        return 0;
    }

    EnterCriticalSection(&g_lock);
    /* Phase B candidates first: pages soft since an EARLIER sweep. */
    for (i = 0; i < ctx->page_count && cand_count < slew; ++i) {
        GuardPage *g = &ctx->pages[i];
        if (g->state == PG_SOFT && g->soft_epoch != epoch &&
            g->soft_epoch != 0) {
            candidates[cand_count++] = i;
        }
    }
    /* Phase A: round-robin from the cursor so low pages are not favored. */
    for (scanned = 0; scanned < ctx->page_count && softened < 4u * slew; ++scanned) {
        GuardPage *g;
        LONG64 touched;
        DWORD old = 0;
        i = (ctx->sweep_cursor + scanned) % ctx->page_count;
        g = &ctx->pages[i];
        if (g->state != PG_ACTIVE) continue;
        touched = InterlockedCompareExchange64(
            (volatile LONG64 *)&g->last_touch, 0, 0);
        if (touched == 0) continue;
        if ((uint64_t)(now - touched) < (uint64_t)ms_threshold) continue;
        if (VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            g->soft_epoch = epoch;
            g->state = PG_SOFT;
            ++softened;
        }
    }
    if (ctx->page_count)
        ctx->sweep_cursor = (ctx->sweep_cursor + scanned) % ctx->page_count;
    LeaveCriticalSection(&g_lock);

    if (cand_count == 0) {
        HeapFree(GetProcessHeap(), 0, candidates);
        ReleaseSRWLockExclusive(&g_sweep_serial);
        return 0;
    }
    if (mg_key_begin(ctx, master, salt) != 0) {
        abort_sweep = 1;
    } else {
        for (k = 0; k < cand_count; ++k) {
            if (mg_key_page(master, salt, candidates[k], ctx->sweep_keys[k]) != 0) {
                abort_sweep = 1;
                break;
            }
        }
    }
    mg_zero(master, sizeof(master));
    mg_zero(salt, sizeof(salt));

    /* Freeze: start gate closed, every other thread suspended, Rips read. */
    if (!abort_sweep && mg_freeze(&fz) == 0) {
        /* Transitions under g_lock, taken only once the world is frozen. */
        if (TryEnterCriticalSection(&g_lock)) {
            for (k = 0; k < cand_count; ++k) {
                uint32_t   gp = candidates[k];
                GuardPage *g  = &ctx->pages[gp];
                ULONG_PTR  lo, hi;
                int        covered = 0;

                /* Raced with the VEH (restored, or already parked). */
                if (g->state != PG_SOFT) continue;

                lo = (ULONG_PTR)g->va;
                hi = lo + g->size;
                for (i = 0; i < fz.count; ++i) {
                    ULONG_PTR rip = fz.rips[i];
                    if (rip == (ULONG_PTR)-1 || (rip >= lo && rip < hi)) {
                        covered = 1;
                        break;
                    }
                }
                if (covered) continue;

                /* mg_park_plain_page does: RW -> encrypt -> NOACCESS, with
                 * PG_TRANSITION guarding and PG_FAILED on protection failure. */
                if (mg_park_plain_page(ctx, gp, ctx->sweep_keys[k]) == 0) {
                    /* Reset the clock so a re-activation starts fresh. */
                    InterlockedExchange64((volatile LONG64 *)&g->last_touch, 0);
                    g->soft_epoch = 0;
                    ++rearmed;
                }
            }
            LeaveCriticalSection(&g_lock);
        }
        /* Resume exactly what was suspended, then reopen the gate. */
        mg_thaw(&fz);
    }

    mg_zero(ctx->sweep_keys, (SIZE_T)ctx->sweep_key_slots * 32u);
    HeapFree(GetProcessHeap(), 0, candidates);
    ReleaseSRWLockExclusive(&g_sweep_serial);
    return rearmed;
}

/* Compute a jittered sleep interval around sweep_interval_ms (±10%). */
static DWORD mg_sweep_jittered_interval(uint32_t interval_ms)
{
    uint32_t jitter_range;
    uint32_t jitter_u32 = 0;
    int32_t  signed_jitter;

    if (interval_ms == 0) return 0;
    jitter_range = interval_ms / 10u;   /* ±10% */
    if (jitter_range == 0) return (DWORD)interval_ms;
    if (crypto_csprng(&jitter_u32, sizeof(jitter_u32)) != 0) {
        /* CSPRNG failed: fall back to the unjittered interval. */
        return (DWORD)interval_ms;
    }
    signed_jitter = (int32_t)(jitter_u32 % (2u * jitter_range + 1u))
                    - (int32_t)jitter_range;
    if (signed_jitter < 0 && (uint32_t)(-signed_jitter) >= interval_ms) {
        return 1;
    }
    return (DWORD)((int32_t)interval_ms + signed_jitter);
}

/* Soak worker: event-driven loop. Shuts down cleanly on stop event. The inner
 * sweep takes g_lock itself, only once every other thread is frozen. */
static DWORD WINAPI mg_sweep_worker(LPVOID param)
{
    MemGuardCtx *ctx = (MemGuardCtx *)param;
    while (ctx == g_ctx && g_lock_ready) {
        DWORD wait = mg_sweep_jittered_interval(ctx->sweep_interval_ms);
        DWORD rv = WaitForSingleObjectEx(ctx->sweep_stop_event, wait, FALSE);
        if (rv == WAIT_OBJECT_0) break;
        if (rv != WAIT_TIMEOUT) break;  /* defensive: unknown signal => stop  */

        /* Guard against a shutdown that nulled g_ctx between checks. */
        if (g_ctx == ctx) {
            (void)mg_sweep_inner(ctx, ctx->sweep_ms_threshold);
        }
    }
    return 0;
}

/* Public entry point. See the design doc and stub_hooks.h for the contract. */
int memguard_evict_idle_cooperative(uint32_t ms_threshold, uint32_t mode)
{
    MemGuardCtx *ctx = g_ctx;

    if (!ctx || !g_lock_ready) {
        return 0;
    }
    if (ms_threshold == 0) {
        /* A zero threshold would re-arm every active page every sweep —
         * refuse rather than cause thrashing. */
        return 0;
    }

    if (mode == MEMGUARD_SWEEP_SOAK) {
        uint32_t interval_ms = 60000u;   /* production default */
        uint32_t v = mg_env_interval_ms();
        if (v >= 100u) {
            interval_ms = v;
        }
        (void)mg_start_sweeper(ctx, ms_threshold, interval_ms, 0u);
        return 0;
    }

    /* MEMGUARD_SWEEP_DEFAULT: one synchronous pass. mg_sweep_inner acquires
     * g_lock itself (TryEnterCriticalSection once the world is frozen), so the
     * caller must not hold it. */
    return mg_sweep_inner(ctx, ms_threshold);
}

/*
 * Optional clean teardown. Removes the VEH and wipes + frees the guarded region.
 * Safe to call once; a no-op if memguard was not installed.
 */
void memguard_shutdown(void)
{
    MemGuardCtx *ctx = g_ctx;
    if (!ctx) {
        memguard_discard_pending_relocs();
        return;
    }

    /* Signal + bounded-wait the soak worker FIRST, before any other
     * teardown. The worker reads g_ctx and calls mg_sweep_inner which
     * touches the ctx's pages/secs arrays — all of which mg_free_region
     * zeroes. Order: signal → bounded wait → close handles → VEH removal →
     * region free.
     *
     * We deliberately use a BOUNDED timeout (not INFINITE): an INFINITE join
     * from DllMain is a classic deadlock antipattern if the worker ever
     * touches a loader-owned API. The worker's loop checks
     * ``g_ctx == ctx && g_lock_ready`` before every WaitForSingleObjectEx
     * cycle, so even if the bounded wait returns before the worker exits, the
     * worker will promptly see the nulled g_ctx and exit on its own. */
    if (ctx->sweep_worker) {
        if (ctx->sweep_stop_event) {
            SetEvent(ctx->sweep_stop_event);
        }
        (void)WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE);
        CloseHandle(ctx->sweep_worker);
        ctx->sweep_worker = NULL;
        InterlockedExchange(&g_mg_worker_tid, 0);
    }
    if (ctx->sweep_stop_event) {
        CloseHandle(ctx->sweep_stop_event);
        ctx->sweep_stop_event = NULL;
    }
    ctx->sweep_worker_running = 0;
    InterlockedExchange(&g_gate_armed, 0);

    if (ctx->veh) {
        RemoveVectoredExceptionHandler(ctx->veh);
        ctx->veh = NULL;
    }
    if (ctx->vch) {
        RemoveVectoredContinueHandler(ctx->vch);
        ctx->vch = NULL;
    }
    mg_free_owned_relocs(ctx);
    g_ctx = NULL;
    mg_free_region(ctx);   /* wipes ctx too -- do not touch ctx afterwards */

    if (g_lock_ready) {
        DeleteCriticalSection(&g_lock);
        g_lock_ready = 0;
    }
    memguard_discard_pending_relocs();
}
