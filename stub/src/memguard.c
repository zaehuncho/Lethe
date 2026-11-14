/*
 * Lethe stub -- memguard.c
 *
 * Implements memguard_enabled() and memguard_install() from stub_hooks.h: the
 * OPT-IN (LETHE_FLAG_MEMGUARD) Vectored-Exception-Handler on-demand decryptor.
 * Off by default; enabled per-image by the builder's --memory-guard flag.
 *
 * GOAL: executable pages remain encrypted until first use. Native pages then
 * stay immutable RX so concurrent threads never race in-place re-encryption.
 *
 * -------------------------------------------------------------------------
 * v3 SCHEME -- race-free monotonic per-page activation
 * -------------------------------------------------------------------------
 * The container format still stores each guarded (executable) section as ONE
 * AES-256-GCM blob (compressed then encrypted as a unit; the GCM tag covers the
 * whole section). So the *initial* decrypt of a section is necessarily whole
 * section -- that is the real cryptographic gate. Everything after that is
 * managed at PAGE granularity with a cheap, reversible per-page XOR cipher:
 *
 *   Section states:  SEC_ENCRYPTED -> SEC_SPLIT
 *   Page states:     PG_UNINIT -> PG_XOR_ENC -> PG_ACTIVE
 *
 * memguard_install():
 *   - Snapshots the per-section AES descriptors into an OWN VirtualAlloc'd
 *     region (the loader's decrypted metadata scratch is wiped after load).
 *   - Allocates a per-PAGE metadata table + a random 32-byte XOR key per page
 *     in a VirtualLock'd region flanked by NOACCESS guard pages ("guard the
 *     guard").
 *   - Registers a FIRST-chance VEH (index 1) so it runs before debugger handlers.
 *   - Verifies the ntdll exception-dispatch path is not inline-hooked; if it is,
 *     it declines to arm and the loader fails startup rather than silently
 *     weakening an authenticated memory-guard request.
 *   - Marks every guarded section PAGE_NOACCESS.
 *
 * On the FIRST fault into a guarded section (SEC_ENCRYPTED), the VEH:
 *   1. AES-256-GCM decrypts + inflates the WHOLE section into its VA.
 *   2. Computes a CRC32 baseline of every page's plaintext.
 *   3. Immediately XOR-re-encrypts every page EXCEPT the faulting one and marks
 *      the whole section NOACCESS -> only the faulting page is left plaintext.
 *   4. Brings the faulting page up RX. Marks the section SEC_SPLIT.
 *
 * On any later fault into a SEC_SPLIT section, the page is PG_XOR_ENC: the VEH
 * XOR-decrypts just that one page (no AES, no inflate -- the hot path), verifies
 * its CRC32 against the baseline (tamper check), sets it RX, and adds it to the
 * resident set. An activated native-code page remains RX for the module's
 * lifetime. Re-encrypting executable bytes while another thread may already be
 * executing or prefetching them is not a race a process-local lock can close.
 * Monotonic activation keeps cold pages encrypted without corrupting concurrent
 * execution. Aggressive bounded plaintext paging belongs in the bytecode VM,
 * where the interpreter owns every fetch and can enforce page leases safely.
 *
 * Re-encryption uses XOR with the page's random 32-byte key (repeating pad), not
 * AES: a page fault cannot afford AES. Speed over strength here is the accepted
 * tradeoff -- the AES-256-GCM section decrypt is the cryptographic gate; the XOR
 * layer only bounds how much plaintext a snapshot can scrape between faults.
 *
 * -------------------------------------------------------------------------
 * RESIDUAL LIMITATIONS
 * -------------------------------------------------------------------------
 * The whole-section AES decrypt+inflate (step 1 above) briefly materializes the
 * entire section in plaintext before step 3 re-encrypts the cold pages. That
 * window is short (a single inflate + XOR sweep) and occurs once per section on
 * its first touch -- it is inherent to a per-section GCM tag. A long-running
 * process can eventually activate every native page. Authenticated per-page AES
 * paging is implemented for VM bytecode, where fetch ownership is explicit.
 *
 * Native pages are never re-encrypted after activation. This is intentional:
 * VirtualProtect plus a critical section cannot prove that another core has
 * stopped executing already-fetched instructions. The production path therefore
 * chooses deterministic multithreaded correctness over an unsafe LRU illusion.
 *
 * Freestanding / no-CRT: Win32 (kernel32) + MSVC intrinsics + the parallel
 * crypto.c (pure C crypto + dynamic BCryptGenRandom) / miniz.c symbols.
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
#include "crypto.h"       /* crypto_derive_key, crypto_aes256gcm_decrypt, crypto_csprng */
#include "key_scatter.h"  /* key_scatter_get (scattered key; fallback to derive) */
#include "miniz.h"        /* mz_uncompress, mz_crc32, mz_ulong, MZ_OK        */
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
} GuardPage;

typedef struct GuardSection {
    uint8_t      *va;               /* image_base + rva (decrypt target)        */
    uint8_t      *stored;           /* image_base + stored_rva (ciphertext src) */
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

typedef struct MemGuardCtx {
    void            *image_base;
    const PackInfo  *pi;            /* persistent PackInfo (not wiped)          */
    void            *veh;           /* AddVectoredExceptionHandler handle       */
    void            *vch;           /* AddVectoredContinueHandler handle        */
    GuardSection    *secs;          /* -> inside the guarded region             */
    GuardPage       *pages;         /* -> inside the guarded region             */
    uint8_t        (*keys)[32];     /* per-page XOR keys, inside guarded region  */
    void            *region_base;   /* VirtualAlloc base (leading guard page)   */
    SIZE_T           region_total;  /* full reservation byte count              */
    SIZE_T           data_bytes;    /* committed middle byte count              */
    uint32_t         sec_count;
    uint32_t         page_count;
    uint8_t          kdf_salt[16];  /* snapshot — g_packinfo is wiped post-load */
    uint8_t         *reloc_blob;    /* OWN copy of the original reloc directory  */
    uint32_t         reloc_size;
    int64_t          reloc_delta;   /* actual_base - preferred_image_base        */

    /* ---- opt-in cooperative-sweep state (see MEMGUARD_CYCLING_DESIGN.md) ---- */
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
} MemGuardCtx;

/* Single packed module per process -> one global context + one lock. */
static MemGuardCtx * volatile g_ctx = NULL;
static CRITICAL_SECTION       g_lock;
static volatile LONG          g_lock_ready = 0;

/* memguard_shutdown(): optional clean teardown (removes the VEH, wipes + frees
 * the guarded region). No hook drives it today;
 * process exit tears everything down otherwise. Declared here to keep it a
 * referenced external symbol. */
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

static void mg_apply_relocs_in_range(const MemGuardCtx *ctx,
                                     uint8_t *sec_va, uint32_t sec_vsize)
{
    const uint8_t *blob, *end;
    uint8_t *base;
    int64_t delta;
    uint32_t sec_rva;
    uint64_t sec_end_rva;
    if (!ctx->reloc_blob || !ctx->reloc_size || ctx->reloc_delta == 0)
        return;
    blob  = ctx->reloc_blob;
    end   = blob + ctx->reloc_size;
    base  = (uint8_t *)ctx->image_base;
    delta = ctx->reloc_delta;
    sec_rva     = (uint32_t)(sec_va - base);
    sec_end_rva = (uint64_t)sec_rva + sec_vsize;
    while (blob + 8 <= end) {
        uint32_t page_rva   = *(const uint32_t *)blob;
        uint32_t block_size = *(const uint32_t *)(blob + 4);
        uint32_t count, j;
        const uint16_t *entries;
        if (block_size < 8 || blob + block_size > end) break;
        count   = (block_size - 8) / 2;
        entries = (const uint16_t *)(blob + 8);
        for (j = 0; j < count; ++j) {
            uint16_t entry  = entries[j];
            uint8_t  type   = (uint8_t)(entry >> 12);
            uint32_t offset = entry & 0x0FFF;
            uint64_t rva = (uint64_t)page_rva + offset;
            if (type == 10 && rva >= sec_rva && rva + 8u <= sec_end_rva) {
                uint64_t *slot = (uint64_t *)(base + (SIZE_T)rva);
                *slot += (uint64_t)delta;
            }
        }
        blob += block_size;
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

/* Reversible per-page hot-path cipher. Encrypt and decrypt are the same
 * operation (symmetric stream), so every call site is unchanged.
 *
 * MEMGUARD_KALYPSO: use Kalypso (ChaCha12 core) keyed by the page's
 * random 32-byte key, replacing the old repeating-XOR pad (which a single known
 * page of plaintext trivially breaks). The AES-256-GCM section decrypt remains
 * the cryptographic gate; this layer delays native plaintext exposure until a
 * page is first used, so 12 rounds (fast + sound) is the right point.
 * Each page has a unique random key, so a fixed zero nonce/counter is safe (no
 * two pages share a keystream, and a code page's plaintext is constant). Falls
 * back to the repeating-XOR pad when the define is off (kill-switch). */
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

/* Convert a known-plaintext, currently inaccessible page into the encrypted
 * resting state after a first-touch failure. Every protection edge is checked;
 * PG_FAILED prevents a later VEH pass from guessing at unknown bytes. */
static int mg_park_plain_page(MemGuardCtx *ctx, uint32_t gp)
{
    GuardPage *g = &ctx->pages[gp];
    DWORD old = 0;

    g->state = PG_TRANSITION;
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        g->state = PG_FAILED;
        return -1;
    }
    mg_xor_page(g->va, ctx->keys[gp], g->size);
    g->state = PG_XOR_ENC;
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
        /* Still encrypted and non-executable under the successful RW protect. */
        return -1;
    }
    return 0;
}

/* Apply the section-wide dark state. A failed whole-range protect is retried
 * page by page so a transient range-boundary failure does not leave plaintext
 * broadly readable. Failure still propagates; callers never declare a split
 * section ready unless every page was made inaccessible. */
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
 * Bring a PG_XOR_ENC page up to plaintext + RX. Activation is monotonic:
 * native executable bytes are never rewritten after another thread could have
 * observed the RX mapping.
 * Hot path: XOR + CRC + two VirtualProtects, no allocation, no AES, no inflate.
 * Returns 0 on success, nonzero on failure (leaves the page dark on failure).
 */
static int mg_activate_page(MemGuardCtx *ctx, uint32_t gp)
{
    GuardPage *g = &ctx->pages[gp];
    DWORD old = 0;
    uint32_t crc;

    if (g->state == PG_ACTIVE) {
        return 0;   /* already resident (raced with another thread) */
    }
    if (g->state != PG_XOR_ENC) {
        return -1;
    }
    /* Page is NOACCESS. Make it writable (non-executable under DEP) to decrypt. */
    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        return -1;
    }
    mg_xor_page(g->va, ctx->keys[gp], g->size);   /* XOR-decrypt in place */

    /* Integrity check: recovered plaintext must match the split-time baseline. */
    crc = mg_crc32(g->va, g->size);
    if (crc != g->crc) {
        mg_xor_page(g->va, ctx->keys[gp], g->size);           /* restore ct */
        if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
            g->state = PG_XOR_ENC;
        }
        return -1;
    }

    if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_EXECUTE_READ, &old)) {
        mg_xor_page(g->va, ctx->keys[gp], g->size);           /* restore ct */
        if (!VirtualProtect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
            g->state = PG_XOR_ENC;
        }
        return -1;
    }
    FlushInstructionCache(GetCurrentProcess(), g->va, g->size);

    g->state = PG_ACTIVE;
    /* Stamp the activation clock for the cooperative sweep. See the comment on
     * GuardPage.last_touch; one interlocked write, no additional VEH work. */
    InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                          (LONG64)GetTickCount64());
    return 0;
}

/*
 * First-touch of a guarded section: AES-256-GCM decrypt + inflate the whole
 * section, compute a per-page CRC32 baseline, XOR-re-encrypt every page except
 * the faulting one, and bring the faulting page up. Marks the section SEC_SPLIT
 * once the pages are laid out. Runs under g_lock inside the VEH.
 * Returns 0 on success.
 */
static int mg_decrypt_section(MemGuardCtx *ctx, GuardSection *S,
                              uint32_t active_local)
{
    uint8_t   key[32];
    void     *scratch;
    DWORD     old = 0;
    mz_ulong  dlen;
    uint32_t  k, gp_active;
    int       rc;

    if (S->stored_size == 0 || S->uncompressed_size == 0) {
        return -1;
    }
    if (S->uncompressed_size > S->virtual_size) {
        return -1;
    }

    scratch = VirtualAlloc(NULL, S->stored_size, MEM_COMMIT | MEM_RESERVE,
                           PAGE_READWRITE);
    if (!scratch) {
        return -1;
    }
    if (!lethe_virtual_lock(scratch, S->stored_size)) {
        mg_zero(scratch, S->stored_size);
        VirtualFree(scratch, 0, MEM_RELEASE);
        return -1;
    }

    /* Prefer the scattered key the loader left alive; else re-derive it. */
    if (key_scatter_get(key) != 0 &&
        crypto_derive_key(ctx->pi, ctx->image_base, key) != 0) {
        mg_zero(key, sizeof(key));
        VirtualUnlock(scratch, S->stored_size);
        VirtualFree(scratch, 0, MEM_RELEASE);
        return -1;
    }

    {
        uint8_t skey[32];
        uint32_t rva_aad = (uint32_t)((uint8_t *)S->va -
                                      (uint8_t *)ctx->image_base);
        if (lethe_derive_section_key(key, ctx->kdf_salt,
                                     rva_aad, skey) != 0) {
            mg_zero(key, sizeof(key));
            VirtualUnlock(scratch, S->stored_size);
            VirtualFree(scratch, 0, MEM_RELEASE);
            return -1;
        }
        mg_zero(key, sizeof(key));
        rc = crypto_aes256gcm_decrypt(skey, S->nonce, S->stored, S->stored_size,
                                      S->tag, (uint8_t *)scratch,
                                      &rva_aad, sizeof(rva_aad));
        mg_zero(skey, sizeof(skey));
    }
    if (rc != 0) {
        mg_zero(scratch, S->stored_size);
        VirtualUnlock(scratch, S->stored_size);
        VirtualFree(scratch, 0, MEM_RELEASE);
        return -1;
    }

    /* Whole section RW (non-executable under DEP) so we can inflate into it. */
    if (!VirtualProtect(S->va, S->virtual_size, PAGE_READWRITE, &old)) {
        mg_zero(scratch, S->stored_size);
        VirtualUnlock(scratch, S->stored_size);
        VirtualFree(scratch, 0, MEM_RELEASE);
        return -1;
    }

    dlen = (mz_ulong)S->uncompressed_size;
    rc = mz_uncompress((unsigned char *)S->va, &dlen,
                       (const unsigned char *)scratch, (mz_ulong)S->stored_size);
    mg_zero(scratch, S->stored_size);
    VirtualUnlock(scratch, S->stored_size);
    VirtualFree(scratch, 0, MEM_RELEASE);

    if (rc != MZ_OK || dlen != (mz_ulong)S->uncompressed_size) {
        S->state = SEC_FAILED;
        (void)mg_dark_section(S);
        return -1;
    }

    mg_apply_relocs_in_range(ctx, S->va, S->uncompressed_size);

    /* Baseline every page's CRC, then immediately re-encrypt cold pages so the
     * whole-section plaintext window is as short as possible. */
    for (k = 0; k < S->page_count; ++k) {
        uint32_t gp = S->first_page + k;
        GuardPage *g = &ctx->pages[gp];
        g->crc = mg_crc32(g->va, g->size);
        if (k != active_local) {
            mg_xor_page(g->va, ctx->keys[gp], g->size);
            g->state = PG_XOR_ENC;
        }
    }

    /* Darken the whole section; the faulting page's plaintext survives (it was
     * not XORed) but is momentarily NOACCESS until we set it RX below. */
    if (mg_dark_section(S) != 0) {
        S->state = SEC_FAILED;
        return -1;
    }
    S->state = SEC_SPLIT;

    /* Bring the faulting page up RX. Once active it remains immutable. */
    gp_active = S->first_page + active_local;
    {
        GuardPage *ga = &ctx->pages[gp_active];
        if (!VirtualProtect(ga->va, MG_PAGE_SIZE, PAGE_EXECUTE_READ, &old)) {
            /* Fall back: re-encrypt it so nothing plaintext lingers. Section is
             * already SEC_SPLIT, so a retry will route through mg_activate_page. */
            (void)mg_park_plain_page(ctx, gp_active);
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

/*
 * First-chance Vectored Exception Handler. Only acts on ACCESS_VIOLATIONs whose
 * faulting address lies inside a guarded, not-yet-resident page; everything else
 * is passed through (EXCEPTION_CONTINUE_SEARCH) so real faults are never masked.
 *
 * CET-IBT landing-pad contract: Windows reaches this handler through its
 * vectored-exception-handler chain via an indirect call -- CET-IBT demands an
 * endbr64 landing pad (F3 0F 1E FA) before the first real instruction. MSVC
 * x64 has no user-visible _endbr64() intrinsic in its public headers (and no
 * inline asm on x64), so the landing pad lives in a sibling ASM shim:
 * cet_wrappers.asm::memguard_veh. That shim emits
 * `endbr64; jmp memguard_veh_impl`. AddVectoredExceptionHandler is called
 * with the shim symbol, so the only address that escapes to the Windows
 * exception machinery is the one that begins with endbr64. See
 * docs/MITIGATION_PRESERVATION.md §1.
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
            if (mg_decrypt_section(ctx, S, local) == 0) {
                result = EXCEPTION_CONTINUE_EXECUTION;
            } else {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
            }
        } else if (S->state == SEC_SPLIT) {
            if (mg_activate_page(ctx, gp) == 0) {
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
 * imported RtlAddVectoredExceptionHandler through this wrapper, which performs
 * the program's registration unchanged and then re-registers the guard ahead
 * of it. A handler registered through a pointer obtained with GetProcAddress
 * is not seen here.
 *
 * The same holds for vectored CONTINUE handlers, which Windows runs after a
 * vectored exception handler returns EXCEPTION_CONTINUE_EXECUTION. The Go
 * runtime's continue handler assumes every resumed access violation at a Go
 * PC is its own panic and rewrites R8/R9/RSP/RIP in the context, corrupting
 * the code the guard is about to resume. The guard therefore keeps its own
 * continue handler first; it claims exactly the faults the guard resolved,
 * which ends the continue chain before the program's handlers see them.
 */
typedef PVOID (WINAPI *MgAddVeh_t)(ULONG, PVECTORED_EXCEPTION_HANDLER);
static MgAddVeh_t g_real_add_veh;
static MgAddVeh_t g_real_add_vch;
static volatile LONG g_veh_order_busy;

/* A read/execute access violation whose address lies on a resident guarded
 * page can only be one this guard has just resolved: resident pages are RX. */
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
            return ctx->pages[gp].state == PG_ACTIVE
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

void *memguard_filter_import(void *resolved)
{
    if (!resolved) {
        return resolved;
    }
    if (!g_real_add_veh || !g_real_add_vch) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        char eh[] = {'R','t','l','A','d','d','V','e','c','t','o','r','e','d',
                     'E','x','c','e','p','t','i','o','n','H','a','n','d','l',
                     'e','r','\0'};
        char ch[] = {'R','t','l','A','d','d','V','e','c','t','o','r','e','d',
                     'C','o','n','t','i','n','u','e','H','a','n','d','l','e',
                     'r','\0'};
        if (ntdll) {
            g_real_add_veh = (MgAddVeh_t)(void *)GetProcAddress(ntdll, eh);
            g_real_add_vch = (MgAddVeh_t)(void *)GetProcAddress(ntdll, ch);
        }
        mg_zero(eh, sizeof(eh));
        mg_zero(ch, sizeof(ch));
    }
    if (g_real_add_veh && resolved == (void *)g_real_add_veh) {
        return (void *)mg_add_veh_keep_guard_first;
    }
    if (g_real_add_vch && resolved == (void *)g_real_add_vch) {
        return (void *)mg_add_vch_keep_guard_first;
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
    uint32_t     sec_count = 0, page_count = 0, i, j, gp;
    DWORD        old = 0;

    if (!image_base || !pi || !secs || !memguard_enabled(pi)) {
        return 1;
    }
    if (g_ctx) {
        return 1; /* install exactly once */
    }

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

    if (!g_lock_ready) {
        InitializeCriticalSection(&g_lock);
        g_lock_ready = 1;
    }

    /* Region layout: [ctx][secs[]][pages[]][keys[]], carved from one block. */
    if (mg_size_align(sizeof(MemGuardCtx), 8u, &off_secs) != 0 ||
        mg_size_mul((SIZE_T)sec_count, sizeof(GuardSection), &term) != 0 ||
        mg_size_add(off_secs, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_pages) != 0 ||
        mg_size_mul((SIZE_T)page_count, sizeof(GuardPage), &term) != 0 ||
        mg_size_add(off_pages, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_keys) != 0 ||
        mg_size_mul((SIZE_T)page_count, 32u, &term) != 0 ||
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
    ctx->pi           = pi;
    mg_copy(ctx->kdf_salt, pi->kdf_salt, sizeof(ctx->kdf_salt));
    ctx->veh          = NULL;
    ctx->secs         = (GuardSection *)(data + off_secs);
    ctx->pages        = (GuardPage *)(data + off_pages);
    ctx->keys         = (uint8_t (*)[32])(data + off_keys);
    ctx->region_base  = region;
    ctx->region_total = reserve_total;
    ctx->data_bytes   = data_bytes;
    ctx->sec_count    = sec_count;
    ctx->page_count   = page_count;
    ctx->reloc_blob   = s_pending_reloc_blob;
    ctx->reloc_size   = s_pending_reloc_size;
    ctx->reloc_delta  = s_pending_reloc_delta;
    s_pending_reloc_blob  = NULL;
    s_pending_reloc_size  = 0;
    s_pending_reloc_delta = 0;

    /* One random 32-byte XOR key per guarded page (bulk fill). */
    if (mg_rand(ctx->keys, (SIZE_T)page_count * 32u) != 0) {
        mg_free_owned_relocs(ctx);
        mg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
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
    if (!ctx->veh) {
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
 * (stats are zero-filled on the 0 path). Callers in a long-running host use
 * this to measure how fast their particular binary activates native pages:
 * when ``active_pages / total_pages`` approaches 1 before the module's useful
 * lifetime, the monotonic activation window has been exhausted and the owner
 * can opt in to the cooperative sweep described in
 * docs/MEMGUARD_CYCLING_DESIGN.md.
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
 * native code without corrupting an in-flight instruction fetch. Opt-in; the
 * default install remains monotonic.
 */

/* Enumerate every thread in this process except the caller's. Returns the
 * array of OpenThread handles (THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT) and
 * their count. The caller is responsible for CloseHandle on each handle and
 * HeapFree on the array. On any failure the output is set to (NULL, 0) and the
 * function returns -1; (NULL, 0) with return 0 means "no other threads". */
static int mg_enumerate_other_threads(HANDLE **handles_out, DWORD *count_out)
{
    HANDLE  snapshot;
    HANDLE *handles = NULL;
    DWORD   capacity = 0;
    DWORD   count = 0;
    DWORD   process_id;
    DWORD   current_thread_id;
    THREADENTRY32 entry;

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
        th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE,
                        entry.th32ThreadID);
        if (!th) {
            goto next;
        }
        if (count >= capacity) {
            DWORD new_cap = capacity ? capacity * 2u : 16u;
            HANDLE *grown = (HANDLE *)HeapAlloc(GetProcessHeap(), 0,
                                                new_cap * sizeof(HANDLE));
            if (!grown) {
                /* OOM: release what we have and bail. */
                DWORD i;
                for (i = 0; i < count; ++i) {
                    CloseHandle(handles[i]);
                }
                if (handles) {
                    HeapFree(GetProcessHeap(), 0, handles);
                }
                CloseHandle(th);
                CloseHandle(snapshot);
                return -1;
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
    *handles_out = handles;
    *count_out = count;
    return 0;
}

/* Compute the slew cap: max(1, min(64, total_pages / 10)). */
static uint32_t mg_sweep_slew_cap(uint32_t total_pages)
{
    uint32_t cap = total_pages / 10u;
    if (cap < 1u) cap = 1u;
    if (cap > 64u) cap = 64u;
    return cap;
}

/* The inner sweep. MUST run with g_lock held and MUST NOT be re-entered on
 * the same thread. Suspends every other thread in the process, reads each
 * Rip, and re-arms every candidate page no thread is currently inside.
 * Returns the number of pages re-armed. */
static int mg_sweep_inner(MemGuardCtx *ctx, uint32_t ms_threshold)
{
    LONG64        now = (LONG64)GetTickCount64();
    uint32_t      slew = mg_sweep_slew_cap(ctx->page_count);
    uint32_t     *candidates = NULL;
    uint32_t      cand_count = 0;
    ULONG_PTR    *rips = NULL;
    HANDLE       *handles = NULL;
    DWORD         thread_count = 0;
    uint32_t      i, k;
    int           rearmed = 0;

    /* Build the candidate list under the lock. */
    for (i = 0; i < ctx->page_count && cand_count < slew; ++i) {
        GuardPage *g = &ctx->pages[i];
        LONG64 touched;
        if (g->state != PG_ACTIVE) continue;
        touched = InterlockedCompareExchange64(
            (volatile LONG64 *)&g->last_touch, 0, 0);
        if (touched == 0) continue;
        if ((uint64_t)(now - touched) < (uint64_t)ms_threshold) continue;
        if (!candidates) {
            candidates = (uint32_t *)HeapAlloc(GetProcessHeap(), 0,
                                               slew * sizeof(uint32_t));
            if (!candidates) {
                return 0;
            }
        }
        candidates[cand_count++] = i;
    }

    if (cand_count == 0) {
        if (candidates) HeapFree(GetProcessHeap(), 0, candidates);
        return 0;
    }

    /* Enumerate every other thread + suspend. The order matters: suspend
     * first, then read contexts, then transition pages, then resume. */
    if (mg_enumerate_other_threads(&handles, &thread_count) != 0) {
        HeapFree(GetProcessHeap(), 0, candidates);
        return 0;
    }

    /* The rip table is allocated before any thread is frozen. HeapAlloc takes
     * the process heap lock, and a thread frozen while it holds that lock
     * would block this sweeper with every other thread stopped. */
    if (thread_count > 0) {
        rips = (ULONG_PTR *)HeapAlloc(GetProcessHeap(), 0,
                                      thread_count * sizeof(ULONG_PTR));
        if (!rips) {
            /* OOM before anything was frozen: close the handles and bail. */
            for (i = 0; i < thread_count; ++i) {
                CloseHandle(handles[i]);
            }
            HeapFree(GetProcessHeap(), 0, handles);
            HeapFree(GetProcessHeap(), 0, candidates);
            return 0;
        }
    }

    for (i = 0; i < thread_count; ++i) {
        /* A fail to suspend one thread is non-fatal; we treat its Rip as
         * "could be anywhere" by refusing to re-arm any page below. */
        (void)SuspendThread(handles[i]);
    }

    for (i = 0; i < thread_count; ++i) {
        CONTEXT c;
        mg_zero(&c, sizeof(c));
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(handles[i], &c)) {
            /* Unknown Rip: pretend the thread is sitting at the "worst
             * possible" address so no candidate can be re-armed below. We
             * flag this with (ULONG_PTR)-1 and the per-page check accepts
             * it as "always covers". */
            rips[i] = (ULONG_PTR)-1;
            continue;
        }
#if defined(_M_X64) || defined(__x86_64__)
        rips[i] = (ULONG_PTR)c.Rip;
#else
        rips[i] = (ULONG_PTR)c.Eip;
#endif
    }

    for (k = 0; k < cand_count; ++k) {
        uint32_t   gp = candidates[k];
        GuardPage *g  = &ctx->pages[gp];
        ULONG_PTR  lo, hi;
        int        covered = 0;

        if (g->state != PG_ACTIVE) continue;   /* raced with the VEH */

        lo = (ULONG_PTR)g->va;
        hi = lo + g->size;
        for (i = 0; i < thread_count; ++i) {
            ULONG_PTR rip = rips[i];
            if (rip == (ULONG_PTR)-1 || (rip >= lo && rip < hi)) {
                covered = 1;
                break;
            }
        }
        if (covered) continue;

        /* mg_park_plain_page does: RW -> XOR -> NOACCESS, with PG_TRANSITION
         * guarding and PG_FAILED on protection failure. Exactly the state
         * transition we need for a quiet active page. */
        if (mg_park_plain_page(ctx, gp) == 0) {
            /* Reset the clock so a re-activation starts fresh. */
            InterlockedExchange64((volatile LONG64 *)&g->last_touch, 0);
            ++rearmed;
        }
    }

    for (i = 0; i < thread_count; ++i) {
        (void)ResumeThread(handles[i]);
        CloseHandle(handles[i]);
    }
    if (handles) HeapFree(GetProcessHeap(), 0, handles);
    if (rips)    HeapFree(GetProcessHeap(), 0, rips);
    HeapFree(GetProcessHeap(), 0, candidates);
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

/* Soak worker: event-driven loop. Shuts down cleanly on stop event. */
static DWORD WINAPI mg_sweep_worker(LPVOID param)
{
    MemGuardCtx *ctx = (MemGuardCtx *)param;
    while (ctx == g_ctx && g_lock_ready) {
        DWORD wait = mg_sweep_jittered_interval(ctx->sweep_interval_ms);
        DWORD rv = WaitForSingleObjectEx(ctx->sweep_stop_event, wait, FALSE);
        if (rv == WAIT_OBJECT_0) break;
        if (rv != WAIT_TIMEOUT) break;  /* defensive: unknown signal => stop  */

        EnterCriticalSection(&g_lock);
        /* Guard against a shutdown that nulled g_ctx between checks. */
        if (g_ctx == ctx) {
            (void)mg_sweep_inner(ctx, ctx->sweep_ms_threshold);
        }
        LeaveCriticalSection(&g_lock);
    }
    return 0;
}

/* Public entry point. See the design doc and stub_hooks.h for the contract. */
int memguard_evict_idle_cooperative(uint32_t ms_threshold, uint32_t mode)
{
    MemGuardCtx *ctx = g_ctx;
    int          rearmed = 0;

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
        char     env_buf[32];
        DWORD    env_len;

        env_len = GetEnvironmentVariableA("LETHE_MEMGUARD_IDLE_MS",
                                          env_buf, sizeof(env_buf));
        if (env_len > 0 && env_len < sizeof(env_buf)) {
            /* Parse ascii uint32 without CRT. */
            uint32_t v = 0;
            DWORD i;
            int valid = 1;
            for (i = 0; i < env_len; ++i) {
                char c = env_buf[i];
                if (c < '0' || c > '9') { valid = 0; break; }
                if (v > (UINT32_MAX - (uint32_t)(c - '0')) / 10u) {
                    valid = 0; break;
                }
                v = v * 10u + (uint32_t)(c - '0');
            }
            if (valid && v >= 100u) {
                interval_ms = v;
            }
        }

        if (InterlockedCompareExchange(&ctx->sweep_worker_running, 1, 0) != 0) {
            /* Already running (idempotent). */
            return 0;
        }

        ctx->sweep_ms_threshold = ms_threshold;
        ctx->sweep_interval_ms = interval_ms;
        ctx->sweep_stop_event = CreateEventW(NULL, TRUE /* manual */,
                                             FALSE /* initial */, NULL);
        if (!ctx->sweep_stop_event) {
            ctx->sweep_worker_running = 0;
            return 0;
        }
        ctx->sweep_worker = CreateThread(NULL, 0, mg_sweep_worker, ctx,
                                         0, NULL);
        if (!ctx->sweep_worker) {
            CloseHandle(ctx->sweep_stop_event);
            ctx->sweep_stop_event = NULL;
            ctx->sweep_worker_running = 0;
            return 0;
        }
        return 0;
    }

    /* MEMGUARD_SWEEP_DEFAULT: one synchronous pass. */
    EnterCriticalSection(&g_lock);
    rearmed = mg_sweep_inner(ctx, ms_threshold);
    LeaveCriticalSection(&g_lock);
    return rearmed;
}

/*
 * Optional clean teardown. Removes the VEH and wipes + frees the guarded region
 * (page keys included). Safe to call once; a no-op if memguard was not installed.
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
     * touches the ctx's pages/secs/keys arrays — all of which
     * mg_free_region zeroes. Order: signal → bounded wait → close handles
     * → VEH removal → region free.
     *
     * We deliberately use a BOUNDED timeout (not INFINITE): memguard_shutdown
     * is called from release_dll_runtime (DLL_PROCESS_DETACH) under the
     * Windows loader lock. An INFINITE join from DllMain is a classic
     * deadlock antipattern if the worker ever touches a loader-owned API.
     * The worker's loop checks ``g_ctx == ctx && g_lock_ready`` before
     * every WaitForSingleObjectEx cycle, so even if the bounded wait
     * returns before the worker exits, the worker will promptly see the
     * nulled g_ctx and exit on its own. CloseHandle on a running thread
     * handle is safe — it releases the handle; the thread continues until
     * it hits the stop condition. */
    if (ctx->sweep_worker) {
        if (ctx->sweep_stop_event) {
            SetEvent(ctx->sweep_stop_event);
        }
        (void)WaitForSingleObjectEx(ctx->sweep_worker, 500, FALSE);
        CloseHandle(ctx->sweep_worker);
        ctx->sweep_worker = NULL;
    }
    if (ctx->sweep_stop_event) {
        CloseHandle(ctx->sweep_stop_event);
        ctx->sweep_stop_event = NULL;
    }
    ctx->sweep_worker_running = 0;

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
