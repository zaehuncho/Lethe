/*
 * bench_timing.h -- opt-in stub startup phase timing (diagnostic builds only).
 *
 * Compiled in only when the stub is configured with -DLETHE_BENCH_TIMING=ON
 * (tools/bench/bench_startup.py does this in its own build directory). Every
 * macro expands to nothing in ordinary and release builds, so shipped stubs
 * carry no timing state, no extra imports and no output.
 *
 * When enabled, pe_loader_run records QueryPerformanceCounter at phase
 * boundaries plus accumulated per-section sub-phase totals, and writes one
 * "LETHE_STUB_TIMING v1 ..." line to the process stderr handle on success.
 * The timing build changes stub .text (and therefore the packed key binding)
 * like any other stub build; it must never be promoted or shipped.
 */
#ifndef LETHE_BENCH_TIMING_H
#define LETHE_BENCH_TIMING_H

#ifdef LETHE_BENCH_TIMING

#include <windows.h>
#include <stdint.h>

/* Phase marks: each value is the QPC reading taken when the phase ENDED. */
enum {
    LBT_ENTRY = 0,          /* pe_loader_run entered                        */
    LBT_DERIVE_KEY,         /* code-hash-bound key derived (Daedalus VM)    */
    LBT_KEY_SCATTER,        /* key scattered                                */
    LBT_META_DECRYPT,       /* metadata envelope AES-GCM                    */
    LBT_META_INFLATE,       /* metadata inflate                             */
    LBT_META_VALIDATE,      /* descriptors + load-config binding + IAT snap */
    LBT_SECTIONS,           /* all protected sections restored              */
    LBT_HEADERS,            /* anti-dump header sanitization                */
    LBT_IMPORTS,            /* import resolution                            */
    LBT_RELOCS,             /* base relocations                             */
    LBT_LCFG_RESTORE,       /* load-config slot restore                     */
    LBT_TLS,                /* TLS setup                                    */
    LBT_PDATA,              /* RtlAddFunctionTable                          */
    LBT_MEMGUARD,           /* memguard install (if requested)              */
    LBT_PROTECT,            /* final page protections + icache flush        */
    LBT_LCFG_TARGETS,       /* CFG target registration                      */
    LBT_ANTIDUMP,           /* metadata wipe / anti-dump hardening          */
    LBT_TLS_ATTACH,         /* TLS process attach callbacks                 */
    LBT_DONE,               /* cleanup complete, about to return OEP        */
    LBT_MARK_COUNT
};

/* Accumulated sub-phase totals inside LBT_SECTIONS. */
enum {
    LBT_SEC_KEY = 0,        /* key_scatter_get + HKDF section key           */
    LBT_SEC_SCRATCH,        /* VirtualProtect + VirtualAlloc + VirtualLock  */
    LBT_SEC_GCM,            /* AES-256-GCM authenticate + decrypt           */
    LBT_SEC_INFLATE,        /* mz_uncompress into the target section        */
    LBT_SEC_WIPE,           /* scratch wipe + unlock + free                 */
    LBT_SEC_MIGRATE,        /* key_scatter_migrate                          */
    LBT_SEC_WIPE_STORED,    /* wipe consumed ciphertext                     */
    LBT_TLS_THREADS,        /* TLS: seed pre-existing threads (in tls_attach)*/
    LBT_TLS_CALLBACKS,      /* TLS: PROCESS_ATTACH callbacks (in tls_attach) */
    LBT_SEC_ACC_COUNT
};

static int64_t lbt_marks[LBT_MARK_COUNT];
static int64_t lbt_acc[LBT_SEC_ACC_COUNT];
static uint64_t lbt_bytes_stored;
static uint64_t lbt_bytes_plain;
static uint32_t lbt_sections;

static __forceinline int64_t lbt_now(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return now.QuadPart;
}

#define LBT_MARK(id) (lbt_marks[(id)] = lbt_now())
#define LBT_ACC_BEGIN(var) int64_t var = lbt_now()
#define LBT_ACC_END(id, var) (lbt_acc[(id)] += lbt_now() - (var))
#define LBT_ACC_RESTART(id, var) \
    do { int64_t lbt_t_ = lbt_now(); lbt_acc[(id)] += lbt_t_ - (var); \
         (var) = lbt_t_; } while (0)
#define LBT_SECTION_BYTES(stored, plain) \
    (lbt_bytes_stored += (uint64_t)(stored), \
     lbt_bytes_plain += (uint64_t)(plain), ++lbt_sections)

static void lbt_put(char *buf, uint32_t *pos, const char *text)
{
    while (*text && *pos < 1000u)
        buf[(*pos)++] = *text++;
}

static void lbt_put_u64(char *buf, uint32_t *pos, uint64_t value)
{
    char digits[24];
    uint32_t count = 0;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0 && count < sizeof(digits));
    while (count != 0 && *pos < 1000u)
        buf[(*pos)++] = digits[--count];
}

static void lbt_field(char *buf, uint32_t *pos, const char *name, int64_t value)
{
    lbt_put(buf, pos, " ");
    lbt_put(buf, pos, name);
    lbt_put(buf, pos, "=");
    lbt_put_u64(buf, pos, (uint64_t)(value < 0 ? 0 : value));
}

/* One NUL-separated name list (no pointer table, so no .rdata relocations). */
static const char lbt_mark_names[] =
    "entry\0derive_key\0key_scatter\0meta_decrypt\0meta_inflate\0"
    "meta_validate\0sections\0headers\0imports\0relocs\0lcfg_restore\0tls\0"
    "pdata\0memguard\0protect\0lcfg_targets\0antidump\0tls_attach\0done\0";
static const char lbt_acc_names[] =
    "sec_key\0sec_scratch\0sec_gcm\0sec_inflate\0sec_wipe\0sec_migrate\0"
    "sec_wipe_stored\0tls_threads\0tls_callbacks\0";

static const char *lbt_name_at(const char *list, uint32_t index)
{
    while (index-- != 0) {
        while (*list)
            ++list;
        ++list;
    }
    return list;
}

static void lbt_emit(void)
{
    char buf[1024];
    uint32_t pos = 0;
    uint32_t i;
    int64_t previous;
    LARGE_INTEGER freq;
    DWORD written = 0;
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);

    QueryPerformanceFrequency(&freq);
    lbt_put(buf, &pos, "LETHE_STUB_TIMING v1");
    lbt_field(buf, &pos, "freq", freq.QuadPart);
    lbt_field(buf, &pos, "entry_qpc", lbt_marks[LBT_ENTRY]);
    previous = lbt_marks[LBT_ENTRY];
    for (i = 1; i < LBT_MARK_COUNT; ++i) {
        /* A phase that did not run keeps its predecessor's timestamp. */
        if (lbt_marks[i] == 0)
            lbt_marks[i] = previous;
        lbt_field(buf, &pos, lbt_name_at(lbt_mark_names, i),
                  lbt_marks[i] - previous);
        previous = lbt_marks[i];
    }
    for (i = 0; i < LBT_SEC_ACC_COUNT; ++i)
        lbt_field(buf, &pos, lbt_name_at(lbt_acc_names, i), lbt_acc[i]);
    lbt_field(buf, &pos, "sections_n", (int64_t)lbt_sections);
    lbt_field(buf, &pos, "stored_bytes", (int64_t)lbt_bytes_stored);
    lbt_field(buf, &pos, "plain_bytes", (int64_t)lbt_bytes_plain);
    lbt_put(buf, &pos, "\r\n");
    if (err != NULL && err != INVALID_HANDLE_VALUE)
        WriteFile(err, buf, pos, &written, NULL);
}

#define LBT_EMIT() lbt_emit()

#else  /* !LETHE_BENCH_TIMING */

#define LBT_MARK(id) ((void)0)
#define LBT_ACC_BEGIN(var) ((void)0)
#define LBT_ACC_END(id, var) ((void)0)
#define LBT_ACC_RESTART(id, var) ((void)0)
#define LBT_SECTION_BYTES(stored, plain) ((void)0)
#define LBT_EMIT() ((void)0)

#endif /* LETHE_BENCH_TIMING */

#endif /* LETHE_BENCH_TIMING_H */
