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
 *     Every derivation recomputes the witness and compares a keyed check value
 *     of it with the one taken at install: a patched stub or an attached
 *     debugger terminates the process before any page is decrypted or
 *     re-encrypted (the witness is also folded into the key).
 *   - Authenticates every guarded section's stored blob (GCM) up front, so a
 *     tampered build is refused at start even for code it never reaches; the
 *     decrypt itself stays lazy.
 *   - Registers a FIRST-chance VEH (index 1) so it runs before debugger handlers.
 *   - Verifies the ntdll exception-dispatch path is not inline-hooked, and
 *     resolves the ntdll system services the guard uses while other threads
 *     are frozen, so a program's hook on a kernelbase API is never reached.
 *   - Marks every guarded section PAGE_NOACCESS.
 *
 * On the FIRST fault into a guarded section (SEC_ENCRYPTED), the VEH STREAMS the
 * section: it first verifies the GCM tag over the stored ciphertext (no plaintext
 * produced), then CTR-decrypts and inflates it in small chunks. Each page is
 * relocated, MAC-baselined, encrypted under its derived key and written to its
 * NOACCESS page as soon as it is complete. Only a bounded window (the 32 KiB
 * inflate dictionary plus one pending burst) of plaintext ever exists at once,
 * in a locked scratch region that is wiped afterwards -- the whole section is
 * never plaintext. The stored AES blob is wiped once the section has split.
 *
 * On any later fault into a SEC_SPLIT section the page is PG_XOR_ENC: the VEH
 * derives its key, checks the keyed MAC of the resting ciphertext (per page and
 * per encryption: HMAC-SHA256 over page index, generation and ciphertext),
 * decrypts just that page in place, checks the keyed plaintext MAC against the
 * split-time baseline, and sets it RX. Each encryption of a page uses a fresh
 * Kalypso nonce (its generation counter), so no keystream is ever reused.
 *
 * Without LETHE_FLAG_MEMGUARD_EVICT the default is
 * race-free monotonic per-page activation: a resident page is never rewritten.
 * Re-encrypting native code is only done by the cooperative sweep: idle pages
 * first go NOACCESS with their plaintext untouched (a touch restores RX, no
 * content change); pages still untouched a sweep later are re-encrypted with
 * every other thread frozen and its Rip read, and only pages no thread sits
 * inside re-armed. Every in-place transition that a concurrent reader could
 * observe (the section split, page activation, re-encryption) runs with the
 * rest of the process frozen. See docs/MEMGUARD_CYCLING_DESIGN.md.
 *
 * CONCURRENCY. The handler never blocks on a lock a suspended thread could
 * hold. Frozen transitions are serialized by one atomic owner word (thread id,
 * sequence, phase). A thread that wants it waits; if the owner has been
 * suspended by the program, or has died, for MG_STEAL_MS while it is still
 * walking threads (not yet frozen), the waiter takes ownership over and
 * releases what the stalled owner had suspended. Key derivation, allocation and
 * GCM verification happen before ownership is taken; nothing in the frozen
 * window uses the process heap, a loader or heap lock, or a kernelbase export.
 * A per-thread claim table detects a fault re-entering the handler on the same
 * thread (fail closed) and tells the sweep which pages are being worked on.
 *
 * FREEZE. Every thread of the process is walked (NtGetNextThread with
 * MAXIMUM_ALLOWED, so threads the process cannot suspend are still SEEN) and
 * suspended; the walk is repeated until a round finds no new thread, and once
 * more after the owner enters the frozen phase. A thread that is already
 * terminating is waited on briefly and treated as non-runnable. A thread whose
 * DACL denies the process suspension, but which the process owns, is taken
 * over: the guard adds itself to the DACL for a moment, takes a handle with the
 * freeze rights and puts the DACL back (mg_grant_suspend). A thread that still
 * cannot be suspended (one injected by an elevated or SYSTEM process, a DACL
 * the owner may not change) is acceptable only while it is parked inside this
 * handler; otherwise the freeze is REFUSED -- even when that thread is idle,
 * because its Rip cannot be read.
 * A refused freeze never runs unfrozen: the activation retries for
 * MG_FREEZE_DEADLINE_MS and then terminates the process (exit 13).
 *
 * -------------------------------------------------------------------------
 * RESIDUAL LIMITATIONS
 * -------------------------------------------------------------------------
 * Pages a program executes are plaintext while resident; eviction bounds that
 * set to recently used pages, it does not hide hot code. The scattered master
 * key stays resident while memguard runs (pages must be re-derivable); an
 * analyst who reverses the scatter and the derivation can decrypt cold pages
 * from a snapshot. The guard is anti-snapshot only: any party that can make
 * the process touch a page (a remote thread, a read through the process
 * itself) gets it decrypted. A thread created by ANOTHER process with
 * THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH after the last walk round of a freeze
 * is not frozen; a thread the process cannot open even for MAXIMUM_ALLOWED is
 * not seen by the walk. A program with an unsuspendable thread (one it cannot
 * take over, see FREEZE) alive outside
 * the handler -- running or idle (a Sleep(INFINITE) is enough) -- for longer
 * than MG_FREEZE_DEADLINE_MS while a page must be decrypted is terminated,
 * and for as long as that thread exists the sweep re-encrypts nothing (idle
 * pages are only made NOACCESS, their plaintext stays). Kernel reads of a non-resident page fail
 * (WriteFile/ReadProcessMemory from guarded memory); the guard assumes it alone
 * changes protection on cold pages, and with eviction it treats a resident page
 * found NOACCESS as its own.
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
#include "failclosed.h"  /* lethe_fail_closed: the one teardown path         */
#include "markers.h"     /* g_lethe_markers.env_name: per-pack env knob name  */
#include "crypto.h"       /* HKDF, AES-256-GCM (streamed), crypto_csprng      */
#include "key_scatter.h"  /* key_scatter_get (scattered master key)          */
#include "miniz.h"        /* tinfl_decompress                                 */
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

/* Concurrency (see the CONCURRENCY / FREEZE notes above). */
#define MG_MAC_LEN                16u    /* truncated HMAC-SHA256 page tags      */
#define MG_STEAL_MS               15u    /* stalled (suspended/dead) owner, not yet
                                            frozen, for this long: take over     */
#define MG_FREEZE_DEADLINE_MS     5000u  /* refused freezes retry this long, then
                                            the process fails closed (exit 13)   */
#define MG_FROZEN_WAIT_MS         10000u /* a frozen owner making no progress    */
#define MG_WALK_ROUNDS            8u     /* thread-walk rounds before giving up  */
#define MG_EXIT_WAIT_MS           2u     /* bounded wait on a terminating thread */
#define MG_CLAIM_SLOTS            128u   /* threads inside the guard at once     */
#define MG_FREEZE_RESERVE  (1024u * 1024u) /* per-freeze bookkeeping reservation */
#define MG_SPLIT_PATIENCE_MS      250u   /* wait this long for another thread's
                                            split before preparing one too      */

/* Slow-path results. */
#define MG_OK        0
#define MG_RETRY     1      /* state moved under us: dispatch again             */
#define MG_FORWARD   2      /* not ours to resolve: EXCEPTION_CONTINUE_SEARCH   */
#define MG_FAIL    (-1)     /* managed failure: fail closed                     */
#define MG_WITNESS_MISMATCH (-3)

/* Section state. */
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
    volatile LONG state;       /* PG_* state above                              */
    /* Tick (ms) of the last fault that made the page resident: an activation
     * or a soft restore (0 while PG_UNINIT or PG_XOR_ENC). Updated with
     * InterlockedExchange64 inside the VEH so the cooperative sweep can decide
     * which active pages are idle enough to soften. */
    volatile LONG64 last_touch;
    /* Sticky: the page is read as DATA (it took a read fault, or it carries
     * DIR64 fixups -- pointer tables in code). */
    volatile LONG   data_page;
    /* Sweep epoch in which the page entered PG_SOFT. */
    volatile LONG   soft_epoch;
    /* Encryption generation: the Kalypso nonce and part of the MAC input, so
     * every encryption of a page has its own keystream and tag. */
    uint64_t      gen;
    uint8_t       ct_tag[MG_MAC_LEN]; /* keyed MAC of the resting ciphertext  */
    uint8_t       pt_tag[MG_MAC_LEN]; /* keyed MAC of the authentic plaintext */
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
    uint8_t            key[64];          /* page key || page MAC key          */
    uint8_t            in[MG_IN_CHUNK];
    uint8_t            dict[TINFL_LZ_DICT_SIZE];
    uint8_t            pending[MG_PENDING_CAP];
    uint8_t            page[MG_PAGE_SIZE];
} MgSplitScratch;

typedef struct MemGuardCtx {
    void            *image_base;
    void            *veh;           /* AddVectoredExceptionHandler handle       */
    void            *vch;           /* AddVectoredContinueHandler handle        */
    void            *veh_last;      /* the same VEH registered LAST, permanent  */
    GuardSection    *secs;          /* -> inside the guarded region             */
    GuardPage       *pages;         /* -> inside the guarded region             */
    uint8_t        (*sweep_keys)[64]; /* sweep key scratch; zero outside a sweep */
    uint32_t        *sweep_cands;   /* sweep candidate scratch (no heap use)     */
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
    /* Per-run key for the plaintext MACs (pt_tag) and the witness check. */
    uint8_t          pt_mac_key[32];
    /* Keyed check value of the install-time witness (LETHE_FLAG_MEMGUARD_BIND):
     * a derivation whose live witness does not match fails closed. */
    uint8_t          wit_check[MG_MAC_LEN];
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

/* Single packed module per process -> one global context. */
static MemGuardCtx * volatile g_ctx = NULL;

/* Thread-start gate. While an owner has every other thread frozen, a thread
 * created afterwards waits in the stub's TLS anchor (DLL_THREAD_ATTACH, before
 * any protected code runs) until the world is thawed. Only armed once memguard
 * is installed. */
static volatile LONG g_gate_armed  = 0;
/* Serializes whole sweeps (worker vs explicit call): they share sweep_keys.
 * Taken only by sweep callers, never by the fault handler. */
static SRWLOCK       g_sweep_serial = SRWLOCK_INIT;

/* ---- ntdll system services (RR-18) ---------------------------------------
 * Everything the guard does while other threads are frozen -- protection
 * changes, suspend/resume, context reads, waits, handle and memory management
 * -- goes straight to ntdll, so a program's inline hook on the kernelbase
 * wrappers (VirtualProtect, ResumeThread, CloseHandle, the process heap) is never
 * reached from the frozen window. Resolved once at install. */
typedef struct MgClientId { HANDLE pid; HANDLE tid; } MgClientId;
typedef struct MgThreadBasic {
    LONG       exit_status;
    PVOID      teb;
    MgClientId cid;
    ULONG_PTR  affinity;
    LONG       priority;
    LONG       base_priority;
} MgThreadBasic;

typedef struct MgNt {
    LONG (NTAPI *protect)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
    LONG (NTAPI *suspend)(HANDLE, PULONG);
    LONG (NTAPI *resume)(HANDLE, PULONG);
    LONG (NTAPI *get_context)(HANDLE, PCONTEXT);
    LONG (NTAPI *close)(HANDLE);
    LONG (NTAPI *wait)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    LONG (NTAPI *next_thread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
    LONG (NTAPI *query_thread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    LONG (NTAPI *query_vm)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    LONG (NTAPI *flush_icache)(HANDLE, PVOID, SIZE_T);
    LONG (NTAPI *alloc_vm)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    LONG (NTAPI *free_vm)(HANDLE, PVOID *, PSIZE_T, ULONG);
    LONG (NTAPI *delay)(BOOLEAN, PLARGE_INTEGER);
    LONG (NTAPI *yield)(void);
    LONG (NTAPI *terminate)(HANDLE, LONG);
    LONG (NTAPI *dup)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
    LONG (NTAPI *compare)(HANDLE, HANDLE);   /* optional (Windows 10 and later) */
    /* Optional: granting this process suspend rights on its own restricted
     * threads (mg_grant_suspend). Without them such a thread stays DENIED. */
    LONG (NTAPI *query_sec)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    LONG (NTAPI *set_sec)(HANDLE, ULONG, PVOID);
    LONG (NTAPI *open_token)(HANDLE, ACCESS_MASK, PHANDLE);
    LONG (NTAPI *query_token)(HANDLE, ULONG, PVOID, ULONG, PULONG);
} MgNt;
static MgNt          g_nt;
static volatile LONG g_nt_ready = 0;

#define MG_SELF_PROCESS            ((HANDLE)(LONG_PTR)-1)
#define MG_SELF_THREAD             ((HANDLE)(LONG_PTR)-2)
#define MG_STATUS_PENDING          ((LONG)0x00000103L)
#define MG_STATUS_NO_MORE_ENTRIES  ((LONG)0x8000001AL)
#define MG_STATUS_THREAD_IS_TERMINATING ((LONG)0xC000004BL)
#define MG_STATUS_ACCESS_DENIED    ((LONG)0xC0000022L)
#define MG_THREAD_BASIC_INFO       0u
#define MG_THREAD_SUSPEND_COUNT    35u
#define MG_THREAD_FREEZE_ACCESS    (THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | \
                                    SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION)

/* ---- owner word ----------------------------------------------------------
 * [63:32] owner thread id | [31:2] acquisition sequence | [1:0] phase.
 * 0 = free. The sequence makes every acquisition a distinct value, so a
 * compare-exchange against a word read earlier can only succeed against that
 * same acquisition. */
#define MG_PH_ACQ     1
#define MG_PH_FROZEN  2
#define MG_PH_THAW    3
#define MG_OP_TID(w)   ((DWORD)((uint64_t)(w) >> 32))
#define MG_OP_PHASE(w) ((LONG)((uint64_t)(w) & 3u))
static volatile LONG64 g_op = 0;
static volatile LONG   g_op_seq = 0;

/* Threads currently holding a section-split scratch (about 90 KiB, locked in
 * the working set). Several threads that fault into the same cold section at
 * once would otherwise each lock one and exhaust the process's lock quota
 * (ERROR_WORKING_SET_QUOTA), which used to fail closed. A thread that finds
 * another split in preparation waits for it (MG_RETRY) for up to
 * MG_SPLIT_PATIENCE_MS, then prepares its own, so a preparer the program has
 * suspended delays the others but never blocks them. A count leaked by a
 * thread killed mid-split costs later splits that delay, nothing more. */
static volatile LONG   g_split_preparing = 0;

/* ---- claim table ---------------------------------------------------------
 * One slot per thread currently inside the guard (fault handler, sweep,
 * active-page verify). `self` is a full-access handle to the claiming thread
 * (duplicated from its own pseudo-handle, so it works for threads whose DACL
 * denies the process); `gp` is the page the thread is working on. */
#define MG_NO_PAGE  (-1L)
typedef struct MgClaim {
    volatile LONG   tid;
    volatile LONG   gp;
    HANDLE volatile self;
} MgClaim;
static MgClaim g_claims[MG_CLAIM_SLOTS];

/* ---- freeze record (one per freeze, NtAllocateVirtualMemory) ------------- */
#define MG_TS_NONE       0L   /* this freeze holds no suspension            */
#define MG_TS_INTENT     1L   /* about to suspend                           */
#define MG_TS_SUSPENDED  2L   /* suspended by this freeze                   */
#define MG_TS_REVOKED    3L   /* a successor released it; undo our suspend  */
#define MG_TK_SUSPENDED  0L
#define MG_TK_EXITED     1L   /* terminating: runs no more user code        */
#define MG_TK_DENIED     2L   /* cannot be suspended: must be parked        */

typedef struct MgThr {
    HANDLE         h;
    HANDLE         h_walk;    /* the walk's own handle when h was re-opened
                                 with granted rights (mg_grant_suspend)    */
    DWORD          tid;       /* 0 = unknown (no query access)              */
    volatile LONG  state;     /* MG_TS_*                                    */
    LONG           kind;      /* MG_TK_*                                    */
    ULONG_PTR      rip;
} MgThr;

#define MG_SD_MAX  1024u      /* thread security descriptors we will edit  */
typedef struct MgFreeze {
    CONTEXT        cx;        /* one context buffer, 16-aligned (not on stack) */
    uint8_t        sd_old[MG_SD_MAX];   /* mg_grant_suspend scratch          */
    uint8_t        sd_new[MG_SD_MAX];
    LONG64         epoch;     /* owner word of the acquisition, phase bits 0 */
    SIZE_T         reserved;
    SIZE_T         committed;
    DWORD          count;
    DWORD          cap;
    MgThr          t[1];
} MgFreeze;
static MgFreeze * volatile g_freeze_rec = NULL;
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

/* ---- ntdll-direct primitives -------------------------------------------- */

static int mg_resolve_nt(void)
{
    HMODULE ntdll;
    if (g_nt_ready)
        return 0;
    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return 1;
#define MG_NT(field, name) \
    *(FARPROC *)&g_nt.field = GetProcAddress(ntdll, name)
    MG_NT(protect,      "NtProtectVirtualMemory");
    MG_NT(suspend,      "NtSuspendThread");
    MG_NT(resume,       "NtResumeThread");
    MG_NT(get_context,  "NtGetContextThread");
    MG_NT(close,        "NtClose");
    MG_NT(wait,         "NtWaitForSingleObject");
    MG_NT(next_thread,  "NtGetNextThread");
    MG_NT(query_thread, "NtQueryInformationThread");
    MG_NT(query_vm,     "NtQueryVirtualMemory");
    MG_NT(flush_icache, "NtFlushInstructionCache");
    MG_NT(alloc_vm,     "NtAllocateVirtualMemory");
    MG_NT(free_vm,      "NtFreeVirtualMemory");
    MG_NT(delay,        "NtDelayExecution");
    MG_NT(yield,        "NtYieldExecution");
    MG_NT(terminate,    "NtTerminateProcess");
    MG_NT(dup,          "NtDuplicateObject");
    MG_NT(compare,      "NtCompareObjects");
    MG_NT(query_sec,    "NtQuerySecurityObject");
    MG_NT(set_sec,      "NtSetSecurityObject");
    MG_NT(open_token,   "NtOpenProcessToken");
    MG_NT(query_token,  "NtQueryInformationToken");
#undef MG_NT
    /* NtGetNextThread and NtCompareObjects are optional (Toolhelp fallback;
     * tid-only identification). Everything else is required. */
    if (!g_nt.protect || !g_nt.suspend || !g_nt.resume || !g_nt.get_context ||
        !g_nt.close || !g_nt.wait || !g_nt.query_thread || !g_nt.query_vm ||
        !g_nt.flush_icache || !g_nt.alloc_vm || !g_nt.free_vm || !g_nt.delay ||
        !g_nt.yield || !g_nt.terminate || !g_nt.dup) {
        return 1;
    }
    InterlockedExchange(&g_nt_ready, 1);
    return 0;
}

/* Protection for a page brought up executable. On an image with a Guard CF
 * load config it carries PAGE_TARGETS_NO_UPDATE, as the loader's final
 * protections do: the loader registers the exact call-target inventory once,
 * and no later decrypt/evict cycle may let the kernel rewrite those bitmap
 * entries (some hosts invalidate them across RX->RW->RX). Set once at install,
 * before any page is armed. */
static ULONG g_mg_exec_prot = PAGE_EXECUTE_READ;

/* VirtualProtect semantics (nonzero on success) through ntdll. */
static int mg_protect(void *va, SIZE_T size, ULONG prot, ULONG *old)
{
    PVOID  base = va;
    SIZE_T sz = size;
    ULONG  o = 0;
    LONG   st = g_nt.protect(MG_SELF_PROCESS, &base, &sz, prot, &o);
    if (old) *old = o;
    return st >= 0;
}

static void mg_flush(const void *va, SIZE_T size)
{
    (void)g_nt.flush_icache(MG_SELF_PROCESS, (PVOID)va, size);
}

/* Milliseconds since boot, read from KUSER_SHARED_DATA (no API call). */
static uint64_t mg_now_ms(void)
{
    const volatile uint8_t *kusd = (const volatile uint8_t *)(ULONG_PTR)0x7FFE0000u;
    uint64_t ticks = *(const volatile uint64_t *)(kusd + 0x320);
    uint64_t mul = *(const volatile uint32_t *)(kusd + 0x004);
    uint64_t hi = 0;
    uint64_t lo = _umul128(ticks, mul, &hi);
    return (hi << 40) | (lo >> 24);
}

/* Current thread id from the TEB (ClientId.UniqueThread). */
static DWORD mg_tid(void)
{
    return (DWORD)__readgsqword(0x48);
}

static void mg_sleep_us(uint32_t us)
{
    LARGE_INTEGER d;
    d.QuadPart = -(LONGLONG)us * 10;
    (void)g_nt.delay(FALSE, &d);
}

/* Spin, then yield, then sleep: a lower-priority owner on the same CPU still
 * gets to run (a pure spin would starve it). */
static void mg_backoff(uint32_t spin)
{
    if (spin < 32u) {
        YieldProcessor();
    } else if (spin < 96u) {
        (void)g_nt.yield();
    } else {
        mg_sleep_us(500u);
    }
}

/* Managed failure: never resume unauthenticated or ambiguously protected code.
 * Routed through the one shared fail-closed path so the memory guard wipes the
 * key material, reports on the debug channel and exits with the documented
 * detection code like every other detector. LETHE_FC_IN_MEMGUARD skips the
 * guard's own teardown, which would re-enter the state failing here. */
static __declspec(noreturn) void mg_fail_closed(void)
{
    lethe_fail_closed("memory guard", LETHE_FC_IN_MEMGUARD);
}

/* ---- keyed page MACs (RR-24) --------------------------------------------- */

static int mg_tag_eq(const uint8_t *a, const uint8_t *b)
{
    uint8_t d = 0;
    uint32_t i;
    for (i = 0; i < MG_MAC_LEN; ++i)
        d = (uint8_t)(d | (a[i] ^ b[i]));
    return d == 0;
}

/* Tag of a page's resting ciphertext, per page and per encryption:
 * HMAC-SHA256(page MAC key, "LMGC" || gp || gen || ciphertext)[:16]. */
static int mg_ct_tag(const uint8_t mac_key[32], uint32_t gp, uint64_t gen,
                     const uint8_t *ct, uint32_t n, uint8_t out[MG_MAC_LEN])
{
    uint8_t hdr[16], full[32];
    uint32_t i;
    int rc;
    hdr[0] = 'L'; hdr[1] = 'M'; hdr[2] = 'G'; hdr[3] = 'C';
    for (i = 0; i < 4u; ++i) hdr[4 + i] = (uint8_t)(gp >> (8u * i));
    for (i = 0; i < 8u; ++i) hdr[8 + i] = (uint8_t)(gen >> (8u * i));
    rc = crypto_hmac_sha256_2(mac_key, 32, hdr, sizeof(hdr), ct, n, full);
    mg_copy(out, full, MG_MAC_LEN);
    mg_zero(full, sizeof(full));
    return rc;
}

/* Tag of a page's authentic plaintext (split-time baseline):
 * HMAC-SHA256(per-run key, "LMGP" || gp || plaintext)[:16]. */
static int mg_pt_tag(const MemGuardCtx *ctx, uint32_t gp, const uint8_t *pt,
                     uint32_t n, uint8_t out[MG_MAC_LEN])
{
    uint8_t hdr[8], full[32];
    uint32_t i;
    int rc;
    hdr[0] = 'L'; hdr[1] = 'M'; hdr[2] = 'G'; hdr[3] = 'P';
    for (i = 0; i < 4u; ++i) hdr[4 + i] = (uint8_t)(gp >> (8u * i));
    rc = crypto_hmac_sha256_2(ctx->pt_mac_key, 32, hdr, sizeof(hdr), pt, n, full);
    mg_copy(out, full, MG_MAC_LEN);
    mg_zero(full, sizeof(full));
    return rc;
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
 * key, with the page's encryption generation as the nonce: every page key is
 * unique per run and per page, and every encryption of one page uses a new
 * nonce, so no keystream is ever applied to two different plaintexts.
 * Kalypso is malleable; integrity comes from the keyed page MACs, never from
 * the cipher. Falls back to the repeating-XOR pad when the define is off
 * (kill-switch). */
static void mg_xor_page(uint8_t *p, const uint8_t *key, uint32_t n, uint64_t gen)
{
#ifdef MEMGUARD_KALYPSO
    uint8_t nonce[12];
    uint32_t i;
    for (i = 0; i < 8u; ++i) nonce[i] = (uint8_t)(gen >> (8u * i));
    nonce[8] = nonce[9] = nonce[10] = nonce[11] = 0;
    kalypso_crypt(key, 12, (const uint8_t *)KALYPSO_STD_SIGMA, 0, nonce, 0, p, p, n);
#else
    uint32_t i;
    (void)gen;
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

/* Keyed check value of a witness: HMAC(pt_mac_key, "LMGW" || witness)[:16]. */
static int mg_witness_check(const MemGuardCtx *ctx, const uint64_t w[4],
                            uint8_t out[MG_MAC_LEN])
{
    static const uint8_t label[4] = { 'L', 'M', 'G', 'W' };
    uint8_t full[32];
    int rc = crypto_hmac_sha256_2(ctx->pt_mac_key, 32, label, sizeof(label),
                                  w, 32u, full);
    mg_copy(out, full, MG_MAC_LEN);
    mg_zero(full, sizeof(full));
    return rc;
}

/* Effective page salt: the stored per-run salt, unmasked by the live witness
 * when integrity binding is authenticated. With binding, a live witness that
 * differs from the install-time one (patched stub, debugger attached since)
 * returns MG_WITNESS_MISMATCH: nothing is decrypted or re-encrypted under a
 * changed environment (RR-41). */
static int mg_page_salt(const MemGuardCtx *ctx, uint8_t salt[32])
{
    mg_copy(salt, ctx->page_salt, 32);
    if (ctx->flags & LETHE_FLAG_MEMGUARD_BIND) {
        uint64_t w[4];
        uint8_t  check[MG_MAC_LEN];
        uint32_t i;
        int ok;
        mg_witness(ctx, w);
        ok = mg_witness_check(ctx, w, check) == 0 &&
             mg_tag_eq(check, ctx->wit_check);
        for (i = 0; i < 32u; ++i)
            salt[i] = (uint8_t)(salt[i] ^ (uint8_t)(w[i >> 3] >> (8u * (i & 7u))));
        mg_zero(w, sizeof(w));
        mg_zero(check, sizeof(check));
        if (!ok) {
            mg_zero(salt, 32);
            return MG_WITNESS_MISMATCH;
        }
    }
    return 0;
}

/* Reassemble the scattered master key and the effective salt for a batch of
 * page-key derivations. The caller wipes both. */
static int mg_key_begin(const MemGuardCtx *ctx, uint8_t master[32],
                        uint8_t salt[32])
{
    int rc;
    if (key_scatter_get(master) != 0) {
        mg_zero(master, 32);
        return -1;
    }
    rc = mg_page_salt(ctx, salt);
    if (rc != 0) {
        mg_zero(master, 32);
    }
    return rc;
}

/* Page key material: out[0..32) Kalypso key, out[32..64) page MAC key. */
static int mg_key_page(const uint8_t master[32], const uint8_t salt[32],
                       uint32_t gp, uint8_t out[64])
{
    uint8_t info[sizeof(MG_PAGE_LABEL) + 4];
    int rc;
    mg_copy(info, MG_PAGE_LABEL, sizeof(MG_PAGE_LABEL));
    info[sizeof(MG_PAGE_LABEL) + 0] = (uint8_t)(gp & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 1] = (uint8_t)((gp >> 8) & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 2] = (uint8_t)((gp >> 16) & 0xFFu);
    info[sizeof(MG_PAGE_LABEL) + 3] = (uint8_t)((gp >> 24) & 0xFFu);
    rc = crypto_hkdf_sha256(master, 32, salt, 32, info, sizeof(info), out, 64);
    mg_zero(info, sizeof(info));
    return rc;
}

/* One page's key material, derived and returned; the caller wipes `out`. */
static int mg_derive_page_key(const MemGuardCtx *ctx, uint32_t gp, uint8_t out[64])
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

/* ---- claim table -------------------------------------------------------- */

static MgClaim *mg_claim_of(DWORD tid)
{
    uint32_t i;
    for (i = 0; i < MG_CLAIM_SLOTS; ++i) {
        if ((DWORD)g_claims[i].tid == tid)
            return &g_claims[i];
    }
    return NULL;
}

/* Enter the guard on this thread. Returns 0 with *out claimed; 1 when this
 * thread is already inside the guard -- a fault raised by the guard's own work
 * (for example a program hook on a service it calls) re-entered the handler,
 * and the caller fails closed instead of taking the owner word twice (RR-18);
 * -1 when no slot frees up in time. */
static int mg_claim_enter(DWORD tid, MgClaim **out)
{
    HANDLE   self = NULL;
    uint64_t start = 0;
    uint32_t spin = 0, i;

    for (i = 0; i < MG_CLAIM_SLOTS; ++i) {
        MgClaim *c = &g_claims[i];
        HANDLE h;
        if ((DWORD)c->tid != tid)
            continue;
        h = c->self;
        if (!h || !g_nt.compare || g_nt.compare(h, MG_SELF_THREAD) == 0)
            return 1;
        /* A thread that died inside the guard left its slot behind and its id
         * has been reused: retire the stale slot. */
        if (InterlockedCompareExchangePointer((PVOID volatile *)&c->self, NULL, h) == h)
            (void)g_nt.close(h);
        InterlockedExchange(&c->gp, MG_NO_PAGE);
        (void)InterlockedCompareExchange(&c->tid, 0, (LONG)tid);
    }
    if (g_nt.dup(MG_SELF_PROCESS, MG_SELF_THREAD, MG_SELF_PROCESS, &self, 0, 0,
                 DUPLICATE_SAME_ACCESS) < 0) {
        self = NULL;
    }
    for (;;) {
        for (i = 0; i < MG_CLAIM_SLOTS; ++i) {
            MgClaim *c = &g_claims[i];
            if (c->tid == 0 &&
                InterlockedCompareExchange(&c->tid, (LONG)tid, 0) == 0) {
                InterlockedExchange(&c->gp, MG_NO_PAGE);
                InterlockedExchangePointer((PVOID volatile *)&c->self, self);
                *out = c;
                return 0;
            }
        }
        if (!start) {
            start = mg_now_ms();
        } else if (mg_now_ms() - start > MG_FROZEN_WAIT_MS) {
            if (self) (void)g_nt.close(self);
            return -1;
        }
        mg_backoff(spin++);
    }
}

/* Record the page this thread is about to work on. Written BEFORE the page
 * state is read, so a frozen sweep either sees the claim or the thread has not
 * looked at the page yet. */
static void mg_claim_page(MgClaim *c, uint32_t gp)
{
    InterlockedExchange(&c->gp, (LONG)gp);
}

static void mg_claim_leave(MgClaim *c)
{
    HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&c->self, NULL);
    InterlockedExchange(&c->gp, MG_NO_PAGE);
    InterlockedExchange(&c->tid, 0);
    if (h) (void)g_nt.close(h);
}

/* Is a thread other than `mine` working on page gp? */
static int mg_page_claimed(uint32_t gp, const MgClaim *mine)
{
    uint32_t i;
    for (i = 0; i < MG_CLAIM_SLOTS; ++i) {
        const MgClaim *c = &g_claims[i];
        if (c != mine && c->tid != 0 && c->gp == (LONG)gp)
            return 1;
    }
    return 0;
}

/* ---- owner word (RR-5) ---------------------------------------------------- */

static LONG64 mg_op_make(DWORD tid, LONG phase)
{
    uint64_t seq = (uint64_t)(uint32_t)InterlockedIncrement(&g_op_seq) & 0x3FFFFFFFu;
    return (LONG64)(((uint64_t)tid << 32) | (seq << 2) | (uint64_t)phase);
}

static LONG64 mg_op_phase_word(LONG64 w, LONG phase)
{
    return (LONG64)(((uint64_t)w & ~(uint64_t)3u) | (uint64_t)phase);
}

/* Is the owner stopped -- suspended by someone, or no longer running? *dead is
 * set when it will never run again. Uses the owner's own claim handle (a
 * full-access duplicate of its pseudo-handle), which stays open for as long as
 * it can hold the word. */
static int mg_owner_stalled(DWORD tid, int *dead)
{
    MgClaim      *c = mg_claim_of(tid);
    HANDLE        h = c ? c->self : NULL;
    MgThreadBasic tb;
    ULONG         count = 0;

    *dead = 0;
    if (!c) {
        *dead = 1;      /* the word outlived its thread's claim */
        return 1;
    }
    if (!h) {
        return 0;       /* cannot tell: never take over */
    }
    mg_zero(&tb, sizeof(tb));
    if (g_nt.query_thread(h, MG_THREAD_BASIC_INFO, &tb, sizeof(tb), NULL) >= 0 &&
        tb.exit_status != MG_STATUS_PENDING) {
        *dead = 1;
        return 1;
    }
    if (g_nt.query_thread(h, MG_THREAD_SUSPEND_COUNT, &count, sizeof(count),
                          NULL) >= 0 && count > 0) {
        return 1;
    }
    return 0;
}

/* After taking the word over from a stalled owner: release every suspension
 * its freeze still holds, so a thread the program is waiting on is not left
 * suspended behind the program's own suspension of the owner. The stalled
 * owner is held suspended meanwhile so its record cannot be freed under us;
 * a suspension it was just about to make is revoked (it undoes that suspend
 * itself when it runs again and finds it has lost the word). */
static void mg_adopt_stolen(LONG64 old, int dead)
{
    MgClaim  *c = mg_claim_of(MG_OP_TID(old));
    HANDLE    h = c ? c->self : NULL;
    MgFreeze *rec;
    ULONG     prev = 0;
    int       held = 0;
    DWORD     i;

    if (!dead) {
        if (!h || g_nt.suspend(h, &prev) < 0) {
            return;     /* it releases its own suspensions when it resumes */
        }
        held = 1;
    }
    rec = g_freeze_rec;
    if (rec && rec->epoch == mg_op_phase_word(old, 0)) {
        for (i = 0; i < rec->count; ++i) {
            MgThr *e = &rec->t[i];
            if (InterlockedCompareExchange(&e->state, MG_TS_NONE,
                                           MG_TS_SUSPENDED) == MG_TS_SUSPENDED) {
                (void)g_nt.resume(e->h, &prev);
            } else {
                (void)InterlockedCompareExchange(&e->state, MG_TS_REVOKED,
                                                 MG_TS_INTENT);
            }
        }
        (void)InterlockedCompareExchangePointer((PVOID volatile *)&g_freeze_rec,
                                                NULL, rec);
    }
    if (held) {
        (void)g_nt.resume(h, &prev);
    }
}

/* Take the owner word. 0 = owned (*mine = the word); 1 = this thread already
 * owns it (re-entry); -1 = a frozen owner made no progress for
 * MG_FROZEN_WAIT_MS. Never blocks on a lock: it waits for the owner, and takes
 * the word over when the owner has been stopped (suspended by the program, or
 * dead) for MG_STEAL_MS while it is not yet frozen. A frozen owner has every
 * other thread suspended, so nothing in the process can be what stops it. */
static int mg_own_acquire(DWORD tid, LONG64 *mine)
{
    LONG64   watched = 0;
    uint64_t seen_at = 0, stall_at = 0;
    uint32_t spin = 0;

    for (;;) {
        LONG64   cur = g_op;
        uint64_t now;
        if (cur == 0) {
            LONG64 w = mg_op_make(tid, MG_PH_ACQ);
            if (InterlockedCompareExchange64(&g_op, w, 0) == 0) {
                *mine = w;
                return 0;
            }
            continue;
        }
        if (MG_OP_TID(cur) == tid) {
            return 1;
        }
        now = mg_now_ms();
        if (cur != watched) {
            watched = cur;
            seen_at = now;
            stall_at = 0;
        } else if (MG_OP_PHASE(cur) == MG_PH_FROZEN) {
            if (now - seen_at > MG_FROZEN_WAIT_MS) {
                return -1;
            }
        } else if (now - seen_at >= 2u) {
            int dead = 0;
            if (mg_owner_stalled(MG_OP_TID(cur), &dead)) {
                if (!stall_at) stall_at = now;
                if (dead || now - stall_at >= MG_STEAL_MS) {
                    LONG64 w = mg_op_make(tid, MG_PH_ACQ);
                    if (InterlockedCompareExchange64(&g_op, w, cur) == cur) {
                        mg_adopt_stolen(cur, dead);
                        *mine = w;
                        return 0;
                    }
                }
            } else {
                stall_at = 0;
            }
        }
        mg_backoff(spin++);
    }
}

static void mg_own_release(LONG64 mine)
{
    (void)InterlockedCompareExchange64(&g_op, 0, mine);
}

/* Wait while ANOTHER thread holds the world frozen. 0, or -1 when that owner
 * made no progress for MG_FROZEN_WAIT_MS. */
static int mg_wait_unfrozen(DWORD tid)
{
    LONG64   watched = 0;
    uint64_t seen_at = 0;
    uint32_t spin = 0;

    for (;;) {
        LONG64   cur = g_op;
        uint64_t now;
        if (MG_OP_PHASE(cur) != MG_PH_FROZEN || MG_OP_TID(cur) == tid) {
            return 0;
        }
        now = mg_now_ms();
        if (cur != watched) {
            watched = cur;
            seen_at = now;
        } else if (now - seen_at > MG_FROZEN_WAIT_MS) {
            return -1;
        }
        mg_backoff(spin++);
    }
}

/* Leave the guard. The claim is dropped BEFORE the frozen phase is checked: an
 * owner that entered the frozen phase either saw this claim (and this thread
 * now sees the frozen phase, re-claims and waits) or did not (and refused its
 * freeze, or had this thread suspended). A thread that cannot be suspended
 * therefore never returns to program code while a page is mid-transition. */
static int mg_handler_leave(MgClaim *c, DWORD tid)
{
    for (;;) {
        LONG64 cur;
        mg_claim_leave(c);
        cur = g_op;
        if (MG_OP_PHASE(cur) != MG_PH_FROZEN || MG_OP_TID(cur) == tid) {
            return 0;
        }
        if (mg_claim_enter(tid, &c) != 0) {
            return -1;
        }
        if (mg_wait_unfrozen(tid) != 0) {
            mg_claim_leave(c);
            return -1;
        }
    }
}

/* ---- freezing the world (RR-15, RR-16, RR-50, RR-51) --------------------- */

/* Per-freeze bookkeeping lives in its own reservation, committed as it grows
 * and never moved (a successor may read it); no process heap is touched. */
static MgFreeze *mg_freeze_alloc(void)
{
    PVOID  base = NULL, cbase;
    SIZE_T reserve = MG_FREEZE_RESERVE, commit = 2u * MG_PAGE_SIZE;
    MgFreeze *fz;

    if (g_nt.alloc_vm(MG_SELF_PROCESS, &base, 0, &reserve, MEM_RESERVE,
                      PAGE_READWRITE) < 0 || !base) {
        return NULL;
    }
    cbase = base;
    if (g_nt.alloc_vm(MG_SELF_PROCESS, &cbase, 0, &commit, MEM_COMMIT,
                      PAGE_READWRITE) < 0) {
        SIZE_T zero = 0;
        (void)g_nt.free_vm(MG_SELF_PROCESS, &base, &zero, MEM_RELEASE);
        return NULL;
    }
    fz = (MgFreeze *)base;                  /* committed memory is zeroed */
    fz->reserved  = reserve;
    fz->committed = commit;
    fz->cap = (DWORD)((commit - offsetof(MgFreeze, t)) / sizeof(MgThr));
    return fz;
}

static int mg_freeze_grow(MgFreeze *fz)
{
    PVOID  base;
    SIZE_T size = 4u * MG_PAGE_SIZE;
    if (fz->count < fz->cap) {
        return 0;
    }
    if (fz->committed + size > fz->reserved) {
        return -1;
    }
    base = (uint8_t *)fz + fz->committed;
    if (g_nt.alloc_vm(MG_SELF_PROCESS, &base, 0, &size, MEM_COMMIT,
                      PAGE_READWRITE) < 0) {
        return -1;
    }
    fz->committed += size;
    fz->cap = (DWORD)((fz->committed - offsetof(MgFreeze, t)) / sizeof(MgThr));
    return 0;
}

/* Resume exactly what this freeze still holds suspended (a successor may have
 * released some already: the compare-exchange makes each resume happen once),
 * close every handle, and free the record. */
static void mg_freeze_release(MgFreeze *fz)
{
    PVOID  base = fz;
    SIZE_T size = 0;
    ULONG  prev = 0;
    DWORD  i;

    for (i = 0; i < fz->count; ++i) {
        MgThr *e = &fz->t[i];
        if (InterlockedCompareExchange(&e->state, MG_TS_NONE,
                                       MG_TS_SUSPENDED) == MG_TS_SUSPENDED) {
            (void)g_nt.resume(e->h, &prev);
        }
        if (e->h) {
            (void)g_nt.close(e->h);
        }
        if (e->h_walk) {
            (void)g_nt.close(e->h_walk);
        }
    }
    (void)InterlockedCompareExchangePointer((PVOID volatile *)&g_freeze_rec,
                                            NULL, fz);
    (void)g_nt.free_vm(MG_SELF_PROCESS, &base, &size, MEM_RELEASE);
}

static int mg_freeze_knows(const MgFreeze *fz, HANDLE h, DWORD tid)
{
    DWORD i;
    for (i = 0; i < fz->count; ++i) {
        const MgThr *e = &fz->t[i];
        if (tid != 0 && e->tid == tid) {
            return 1;
        }
        if ((tid == 0 || e->tid == 0) && h && e->h && g_nt.compare &&
            g_nt.compare(e->h, h) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Suspend one thread and read its Rip. 0 = handled (suspended; terminating and
 * so non-runnable; or unsuspendable, which is judged once the frozen phase is
 * entered); -1 = refuse the freeze; -2 = the owner word was taken over. */
/* ---- suspend rights on the process's own restricted threads -------------
 * A thread whose DACL denies this process THREAD_SUSPEND_RESUME (a program
 * thread created with a restrictive security descriptor) used to stay DENIED,
 * and any DENIED thread outside the guard makes every freeze fail closed.
 * When the process owns such a thread, the walk's MAXIMUM_ALLOWED handle
 * carries READ_CONTROL | WRITE_DAC (owner rights), so the guard can:
 *   1. read the thread's DACL;
 *   2. set a copy with one allow ACE in front, for the process token's user,
 *      granting MG_THREAD_FREEZE_ACCESS only;
 *   3. duplicate the walk's handle asking for those rights. Asking for more
 *      than the source handle holds makes the kernel check the new access
 *      against the (edited) DACL, so no thread id is needed: a thread with an
 *      empty DACL gives the walk no query access to read one;
 *   4. put the original DACL back at once. Access is checked when a handle
 *      is created, so the new handle keeps its rights.
 * Threads the process does not own (injected by an elevated or SYSTEM
 * process, or the console control thread) refuse step 1 or 2 and stay
 * DENIED: the fail-closed rule still applies to them. Everything here is
 * ntdll, uses the freeze record's buffers, and touches no process heap. */
#define MG_SID_MAX 68u
static uint8_t g_mg_user_sid[MG_SID_MAX];
static ULONG   g_mg_user_sid_len = 0;

/* At install, outside any freeze: the token user's SID. */
static void mg_grant_init(void)
{
    HANDLE token = NULL;
    union { TOKEN_USER tu; uint8_t raw[sizeof(TOKEN_USER) + MG_SID_MAX + 16u]; } buf;
    ULONG  got = 0;

    g_mg_user_sid_len = 0;
    if (!g_nt.query_sec || !g_nt.set_sec || !g_nt.open_token || !g_nt.query_token) {
        return;
    }
    if (g_nt.open_token(MG_SELF_PROCESS, TOKEN_QUERY, &token) < 0 || !token) {
        return;
    }
    mg_zero(&buf, sizeof(buf));
    if (g_nt.query_token(token, (ULONG)TokenUser, &buf, (ULONG)sizeof(buf), &got) >= 0) {
        const uint8_t *sid = (const uint8_t *)buf.tu.User.Sid;
        if (sid >= buf.raw && sid + 8u <= buf.raw + sizeof(buf) && sid[0] == 1u) {
            ULONG len = 8u + 4u * (ULONG)sid[1];
            if (len <= MG_SID_MAX && sid + len <= buf.raw + sizeof(buf)) {
                mg_copy(g_mg_user_sid, sid, len);
                g_mg_user_sid_len = len;
            }
        }
    }
    (void)g_nt.close(token);
}

/* 0: e->h now has MG_THREAD_FREEZE_ACCESS (the walk's handle moved to
 * e->h_walk). Nonzero: nothing changed, or the DACL could not be edited. */
static int mg_grant_suspend(MgFreeze *fz, MgThr *e)
{
    uint8_t *old = fz->sd_old, *nsd = fz->sd_new;
    SECURITY_DESCRIPTOR_RELATIVE *osd = (SECURITY_DESCRIPTOR_RELATIVE *)old;
    SECURITY_DESCRIPTOR_RELATIVE *hdr = (SECURITY_DESCRIPTOR_RELATIVE *)nsd;
    const ACL *oacl;
    ACL       *nacl;
    ACE_HEADER *ace;
    ULONG need = 0, acl_off, ace_size, new_acl_size;
    MgThreadBasic tb;
    HANDLE     h2 = NULL;
    LONG       st;

    if (!g_mg_user_sid_len || !e->h || e->h_walk) {
        return -1;
    }
    mg_zero(old, MG_SD_MAX);
    if (g_nt.query_sec(e->h, DACL_SECURITY_INFORMATION, old, MG_SD_MAX, &need) < 0 ||
        need < sizeof(*osd) || need > MG_SD_MAX) {
        return -1;
    }
    if (osd->Revision != SECURITY_DESCRIPTOR_REVISION ||
        !(osd->Control & SE_SELF_RELATIVE) || !(osd->Control & SE_DACL_PRESENT) ||
        osd->Dacl == 0) {
        return -1;   /* a NULL DACL denies nothing: not the case handled here */
    }
    acl_off = osd->Dacl;
    if (acl_off > need || need - acl_off < sizeof(ACL)) {
        return -1;
    }
    oacl = (const ACL *)(old + acl_off);
    if (oacl->AclSize < sizeof(ACL) || oacl->AclSize > need - acl_off) {
        return -1;
    }
    ace_size = (ULONG)(sizeof(ACE_HEADER) + sizeof(ACCESS_MASK)) + g_mg_user_sid_len;
    new_acl_size = (ULONG)oacl->AclSize + ace_size;
    if (new_acl_size > 0xFFFCu || sizeof(*hdr) + new_acl_size > MG_SD_MAX ||
        oacl->AceCount == 0xFFFFu) {
        return -1;
    }

    /* The edited copy: the original DACL with one allow ACE in front. ACEs
     * are evaluated in order, so a deny ACE later in the list cannot take back
     * the rights this one grants. */
    mg_zero(nsd, MG_SD_MAX);
    hdr->Revision = SECURITY_DESCRIPTOR_REVISION;
    hdr->Control  = (SECURITY_DESCRIPTOR_CONTROL)(SE_SELF_RELATIVE | SE_DACL_PRESENT |
                    (osd->Control & (SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED)));
    hdr->Dacl     = (DWORD)sizeof(*hdr);
    nacl = (ACL *)(nsd + sizeof(*hdr));
    nacl->AclRevision = oacl->AclRevision < ACL_REVISION ? ACL_REVISION : oacl->AclRevision;
    nacl->AclSize     = (WORD)new_acl_size;
    nacl->AceCount    = (WORD)(oacl->AceCount + 1u);
    ace = (ACE_HEADER *)(nsd + sizeof(*hdr) + sizeof(ACL));
    ace->AceType  = ACCESS_ALLOWED_ACE_TYPE;
    ace->AceFlags = 0;
    ace->AceSize  = (WORD)ace_size;
    *(ACCESS_MASK *)((uint8_t *)ace + sizeof(ACE_HEADER)) = MG_THREAD_FREEZE_ACCESS;
    mg_copy((uint8_t *)ace + sizeof(ACE_HEADER) + sizeof(ACCESS_MASK),
            g_mg_user_sid, g_mg_user_sid_len);
    mg_copy((uint8_t *)ace + ace_size, (const uint8_t *)oacl + sizeof(ACL),
            (SIZE_T)oacl->AclSize - sizeof(ACL));

    if (g_nt.set_sec(e->h, DACL_SECURITY_INFORMATION, nsd) < 0) {
        return -1;                  /* not the owner: stays DENIED */
    }
    st = g_nt.dup(MG_SELF_PROCESS, e->h, MG_SELF_PROCESS, &h2,
                  MG_THREAD_FREEZE_ACCESS, 0, 0);
    /* Put the program's DACL back whatever happened; one retry. */
    if (g_nt.set_sec(e->h, DACL_SECURITY_INFORMATION, old) < 0) {
        (void)g_nt.set_sec(e->h, DACL_SECURITY_INFORMATION, old);
    }
    if (st < 0 || !h2) {
        return -1;
    }
    if (e->tid == 0) {              /* the walk could not read it */
        mg_zero(&tb, sizeof(tb));
        if (g_nt.query_thread(h2, MG_THREAD_BASIC_INFO, &tb, sizeof(tb), NULL) >= 0) {
            e->tid = (DWORD)(ULONG_PTR)tb.cid.tid;
        }
    }
    e->h_walk = e->h;
    e->h = h2;
    return 0;
}

static int mg_freeze_one(MgFreeze *fz, MgThr *e, LONG64 expect)
{
    ULONG prev = 0;
    LONG  st;
    int   tries;

    for (tries = 0; tries < 3; ++tries) {
        InterlockedExchange(&e->state, MG_TS_INTENT);
        st = g_nt.suspend(e->h, &prev);
        if (st >= 0) {
            if (InterlockedCompareExchange(&e->state, MG_TS_SUSPENDED,
                                           MG_TS_INTENT) != MG_TS_INTENT) {
                (void)g_nt.resume(e->h, &prev);     /* revoked by a successor */
                InterlockedExchange(&e->state, MG_TS_NONE);
                return -2;
            }
            if (g_op != expect) {
                return -2;
            }
        } else if (InterlockedCompareExchange(&e->state, MG_TS_NONE,
                                              MG_TS_INTENT) != MG_TS_INTENT) {
            InterlockedExchange(&e->state, MG_TS_NONE);
            return -2;
        }
        if (st >= 0 || st == (LONG)0xC000004AL /* suspend count exceeded */) {
            /* Suspended (by us, or already at the limit by the program). The
             * context read also waits until the suspension has taken effect. */
            mg_zero(&fz->cx, sizeof(fz->cx));
            fz->cx.ContextFlags = CONTEXT_CONTROL;
            if (g_nt.get_context(e->h, &fz->cx) < 0) {
                return -1;
            }
            e->kind = MG_TK_SUSPENDED;
            e->rip = (ULONG_PTR)fz->cx.Rip;
            return 0;
        }
        if (st == MG_STATUS_ACCESS_DENIED && !e->h_walk &&
            mg_grant_suspend(fz, e) == 0) {
            continue;       /* retry with the granted handle */
        }
        if (st != MG_STATUS_THREAD_IS_TERMINATING) {
            e->kind = MG_TK_DENIED;
            e->rip = (ULONG_PTR)-1;
            return 0;
        }
        /* Past the start of its exit (RR-16): give it a moment and retry. */
        {
            LARGE_INTEGER to;
            to.QuadPart = -(LONGLONG)MG_EXIT_WAIT_MS * 10000;
            (void)g_nt.wait(e->h, FALSE, &to);
        }
    }
    /* Still terminating: it runs no more user code. */
    e->kind = MG_TK_EXITED;
    e->rip = 0;
    return 0;
}

static MgThr *mg_freeze_add(MgFreeze *fz, HANDLE h, DWORD tid)
{
    MgThr *e;
    if (mg_freeze_grow(fz) != 0) {
        return NULL;
    }
    e = &fz->t[fz->count];
    e->h = h;
    e->h_walk = NULL;
    e->tid = tid;
    e->state = MG_TS_NONE;
    e->kind = MG_TK_DENIED;
    e->rip = (ULONG_PTR)-1;
    MemoryBarrier();
    fz->count = fz->count + 1u;     /* published only once filled in */
    return e;
}

/* One pass over the process's threads with NtGetNextThread. MAXIMUM_ALLOWED
 * returns every thread the process can open at all -- including the ones it
 * may not suspend -- so none is skipped silently (RR-15). Returns the number
 * of threads not seen before, or -1 (refuse) / -2 (taken over). */
static int mg_walk_round_nt(MgFreeze *fz, LONG64 expect, DWORD self_tid)
{
    HANDLE cur = NULL;
    int    cur_kept = 0, added = 0, rc = 0;

    for (;;) {
        HANDLE        next = NULL;
        MgThreadBasic tb;
        DWORD         tid = 0;
        MgThr        *e;
        LONG st = g_nt.next_thread(MG_SELF_PROCESS, cur, MAXIMUM_ALLOWED, 0, 0,
                                   &next);
        if (cur && !cur_kept) {
            (void)g_nt.close(cur);
        }
        cur = NULL;
        cur_kept = 0;
        if (st == MG_STATUS_NO_MORE_ENTRIES) {
            break;
        }
        if (st < 0 || !next) {
            rc = -1;
            break;
        }
        cur = next;
        mg_zero(&tb, sizeof(tb));
        if (g_nt.query_thread(next, MG_THREAD_BASIC_INFO, &tb, sizeof(tb),
                              NULL) >= 0) {
            tid = (DWORD)(ULONG_PTR)tb.cid.tid;
        }
        if (tid != 0 ? tid == self_tid
                     : (g_nt.compare && g_nt.compare(next, MG_SELF_THREAD) == 0)) {
            continue;                               /* this thread */
        }
        if (mg_freeze_knows(fz, next, tid)) {
            continue;
        }
        e = mg_freeze_add(fz, next, tid);
        if (!e) {
            rc = -1;
            break;
        }
        cur_kept = 1;
        ++added;
        rc = mg_freeze_one(fz, e, expect);
        if (rc != 0) {
            break;
        }
    }
    if (cur && !cur_kept) {
        (void)g_nt.close(cur);
    }
    return rc != 0 ? rc : added;
}

/* Toolhelp fallback, used only where NtGetNextThread is unavailable. A thread
 * opened by id is checked to belong to this process (an id can be reused by
 * another process's thread), an empty or self-less enumeration is a failure,
 * and a thread that cannot be opened is recorded as unsuspendable (RR-51). */
static int mg_walk_round_toolhelp(MgFreeze *fz, LONG64 expect, DWORD self_tid)
{
    HANDLE  snapshot;
    THREADENTRY32 entry;
    DWORD   process_id = GetCurrentProcessId();
    DWORD   current_thread_id = self_tid;
    int     added = 0, rc = 0, saw_self = 0;

    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return -1;
    }
    mg_zero(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (!Thread32First(snapshot, &entry)) {
        CloseHandle(snapshot);
        return -1;
    }
    do {
        HANDLE th;
        MgThr *e;
        if (entry.th32OwnerProcessID != process_id) {
            goto next;
        }
        if (entry.th32ThreadID == current_thread_id) {
            saw_self = 1;
            goto next;
        }
        if (mg_freeze_knows(fz, NULL, entry.th32ThreadID)) {
            goto next;
        }
        th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | SYNCHRONIZE |
                        THREAD_QUERY_LIMITED_INFORMATION,
                        FALSE, entry.th32ThreadID);
        if (!th) {
            if (GetLastError() == ERROR_INVALID_PARAMETER) {
                goto next;      /* exited after the snapshot */
            }
        } else if (GetProcessIdOfThread(th) != process_id) {
            CloseHandle(th);    /* id reused by another process's thread */
            goto next;
        }
        e = mg_freeze_add(fz, th, entry.th32ThreadID);
        if (!e) {
            if (th) CloseHandle(th);
            rc = -1;
            break;
        }
        ++added;
        if (th) {
            rc = mg_freeze_one(fz, e, expect);
            if (rc != 0) {
                break;
            }
        }
    next:
        entry.dwSize = sizeof(entry);
    } while (Thread32Next(snapshot, &entry));
    CloseHandle(snapshot);
    if (rc == 0 && !saw_self) {
        rc = -1;
    }
    return rc != 0 ? rc : added;
}

/* Walk until a whole pass finds no new thread (RR-50: threads created while
 * the walk ran are picked up by the next pass). */
static int mg_enumerate_other_threads(MgFreeze *fz, LONG64 expect, DWORD self_tid)
{
    uint32_t round;
    for (round = 0; round < MG_WALK_ROUNDS; ++round) {
        int n = g_nt.next_thread ? mg_walk_round_nt(fz, expect, self_tid)
                                 : mg_walk_round_toolhelp(fz, expect, self_tid);
        if (n <= 0) {
            return n;
        }
    }
    return -1;      /* never converged: refuse */
}

/* Every thread that could not be suspended must be parked inside the guard:
 * it holds a claim and, before it returns to program code, re-checks the
 * frozen phase (mg_handler_leave). */
static int mg_denied_all_parked(MgFreeze *fz)
{
    DWORD    i;
    uint32_t k;
    for (i = 0; i < fz->count; ++i) {
        MgThr *e = &fz->t[i];
        int parked = 0;
        if (e->kind != MG_TK_DENIED) {
            continue;
        }
        for (k = 0; k < MG_CLAIM_SLOTS && !parked; ++k) {
            const MgClaim *c = &g_claims[k];
            DWORD  ctid = (DWORD)c->tid;
            HANDLE ch;
            if (!ctid) {
                continue;
            }
            if (e->tid) {
                parked = ctid == e->tid;
                continue;
            }
            ch = c->self;
            if (ch && e->h && g_nt.compare && g_nt.compare(e->h, ch) == 0) {
                parked = 1;
            }
        }
        if (!parked) {
            return 0;
        }
        e->rip = 0;     /* inside the guard, not on a guarded page */
    }
    return 1;
}

/*
 * Freeze every other thread of the process. The caller owns the word (*mine,
 * ACQ phase). Returns 0 with the world frozen and *mine in the FROZEN phase;
 * 1 when the freeze is REFUSED (a thread that cannot be suspended is alive
 * outside the guard, running or idle, the walk does not converge, no memory) -- everything
 * released, the word still owned; 2 when the word was taken over meanwhile --
 * everything released, nothing owned.
 *   1. walk + suspend until a pass finds no new thread, reading each Rip;
 *   2. enter the FROZEN phase (compare-exchange: fails if taken over);
 *   3. walk again until quiet (threads created by a creator not yet frozen);
 *   4. check that every unsuspendable thread is parked in the guard.
 * Nothing here takes a lock, touches the heap, or calls kernelbase.
 */
static int mg_freeze(MgFreeze **out, LONG64 *mine)
{
    MgFreeze *fz;
    DWORD     self = mg_tid();
    int       rc;

    *out = NULL;
    fz = mg_freeze_alloc();
    if (!fz) {
        return 1;
    }
    fz->epoch = mg_op_phase_word(*mine, 0);
    InterlockedExchangePointer((PVOID volatile *)&g_freeze_rec, fz);
    rc = mg_enumerate_other_threads(fz, *mine, self);
    if (rc == 0) {
        LONG64 frozen = mg_op_phase_word(*mine, MG_PH_FROZEN);
        if (InterlockedCompareExchange64(&g_op, frozen, *mine) != *mine) {
            rc = -2;
        } else {
            *mine = frozen;
            rc = mg_enumerate_other_threads(fz, frozen, self);
            if (rc == 0 && !mg_denied_all_parked(fz)) {
                rc = -1;
            }
            if (rc != 0) {
                LONG64 acq = mg_op_phase_word(frozen, MG_PH_ACQ);
                rc = -1;
                if (InterlockedCompareExchange64(&g_op, acq, frozen) == frozen) {
                    *mine = acq;
                }
            }
        }
    }
    if (rc != 0) {
        mg_freeze_release(fz);
        return rc == -2 ? 2 : 1;
    }
    *out = fz;
    return 0;
}

/* Leave the frozen phase and resume exactly what this freeze suspended. */
static void mg_thaw(MgFreeze *fz, LONG64 *mine)
{
    LONG64 thaw = mg_op_phase_word(*mine, MG_PH_THAW);
    if (InterlockedCompareExchange64(&g_op, thaw, *mine) == *mine) {
        *mine = thaw;
    }
    mg_freeze_release(fz);
}

/* Own the word and freeze the world while *state still equals `want`.
 * MG_OK: owned and frozen. MG_RETRY: the state moved (nothing held).
 * MG_FAIL: re-entry, a stuck frozen owner, or a freeze refused for
 * MG_FREEZE_DEADLINE_MS. A refused freeze is never replaced by an unfrozen
 * transition: the caller fails closed. */
static int mg_own_and_freeze(volatile LONG *state, LONG want, MgFreeze **fz,
                             LONG64 *mine)
{
    DWORD    tid = mg_tid();
    uint64_t start = 0;
    uint32_t spin = 96u;

    for (;;) {
        int fr;
        if (mg_own_acquire(tid, mine) != 0) {
            return MG_FAIL;
        }
        if (*state != want) {
            mg_own_release(*mine);
            return MG_RETRY;
        }
        fr = mg_freeze(fz, mine);
        if (fr == 0) {
            return MG_OK;
        }
        if (fr == 1) {
            mg_own_release(*mine);  /* let the unsuspendable thread reach us */
        }
        if (!start) {
            start = mg_now_ms();
        } else if (mg_now_ms() - start > MG_FREEZE_DEADLINE_MS) {
            return MG_FAIL;
        }
        mg_backoff(spin++);
    }
}

/* ---- page transitions (all run with the world frozen) -------------------- */

/* Re-encrypt a known-plaintext page into its resting state (cooperative
 * re-arm; split fallback). Every protection edge is checked; PG_FAILED
 * prevents a later VEH pass from guessing at unknown bytes. `key` is the
 * page's 64-byte key material. A new generation gives the ciphertext its own
 * nonce and tag. */
static int mg_park_plain_page(MemGuardCtx *ctx, uint32_t gp, const uint8_t key[64])
{
    GuardPage *g = &ctx->pages[gp];
    ULONG old = 0;

    InterlockedExchange(&g->state, PG_TRANSITION);
    if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        InterlockedExchange(&g->state, PG_FAILED);
        return -1;
    }
    g->gen += 1u;
    mg_xor_page(g->va, key, g->size, g->gen);
    if (mg_ct_tag(key + 32, gp, g->gen, g->va, g->size, g->ct_tag) != 0) {
        InterlockedExchange(&g->state, PG_FAILED);
        if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
        }
        return -1;
    }
    InterlockedExchange(&g->state, PG_XOR_ENC);
    if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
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
    ULONG old = 0;
    uint32_t k;

    if (mg_protect(S->va, S->virtual_size, PAGE_NOACCESS, &old)) {
        return 0;
    }
    for (k = 0; k < S->page_count; ++k) {
        uint32_t off = k * MG_PAGE_SIZE;
        SIZE_T size = (SIZE_T)((S->virtual_size - off < MG_PAGE_SIZE)
                                  ? (S->virtual_size - off)
                                  : MG_PAGE_SIZE);
        if (!mg_protect(S->va + off, size, PAGE_NOACCESS, &old)) {
            return -1;
        }
    }
    return 0;
}

/*
 * Bring a PG_XOR_ENC page up to plaintext + RX. `prekey` is the page's 64-byte
 * key material, derived by the caller before the world was frozen; it is
 * copied and the copy wiped on every path.
 *   1. authenticate the resting ciphertext (keyed MAC over page, generation and
 *      bytes) before decrypting anything (RR-24);
 *   2. decrypt in place and check the keyed plaintext MAC against the
 *      split-time baseline (a plaintext patched while resident and then
 *      re-encrypted fails here);
 *   3. RX.
 * Returns 0 on success, nonzero on failure (the page is left dark).
 */
static int mg_activate_page(MemGuardCtx *ctx, uint32_t gp, const uint8_t *prekey)
{
    GuardPage *g = &ctx->pages[gp];
    ULONG   old = 0;
    uint8_t tag[MG_MAC_LEN];
    uint8_t key[64];

    if (g->state == PG_ACTIVE) {
        return 0;   /* already resident */
    }
    if (g->state != PG_XOR_ENC || !prekey) {
        return -1;
    }
    mg_copy(key, prekey, sizeof(key));
    /* Page is NOACCESS. Make it writable (non-executable under DEP). */
    if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        mg_zero(key, sizeof(key));
        return -1;
    }
    if (mg_ct_tag(key + 32, gp, g->gen, g->va, g->size, tag) != 0 ||
        !mg_tag_eq(tag, g->ct_tag)) {
        mg_zero(key, sizeof(key));
        if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
        }
        return -1;
    }
    mg_xor_page(g->va, key, g->size, g->gen);       /* decrypt in place */
    if (mg_pt_tag(ctx, gp, g->va, g->size, tag) != 0 ||
        !mg_tag_eq(tag, g->pt_tag)) {
        mg_xor_page(g->va, key, g->size, g->gen);   /* restore ct */
        mg_zero(key, sizeof(key));
        if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
        }
        return -1;
    }
    if (!mg_protect(g->va, MG_PAGE_SIZE, g_mg_exec_prot, &old)) {
        mg_xor_page(g->va, key, g->size, g->gen);   /* restore ct */
        mg_zero(key, sizeof(key));
        if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            /* Ciphertext remains non-executable under PAGE_READWRITE. */
        }
        return -1;
    }
    mg_zero(key, sizeof(key));
    mg_zero(tag, sizeof(tag));
    mg_flush(g->va, g->size);

    g->state = PG_ACTIVE;
    InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                          (LONG64)mg_now_ms());
    return 0;
}

/* Finalize page k of a streaming split. pending[0..avail) holds the section's
 * decompressed bytes from offset k*4096 (plus look-ahead while streaming). The
 * page is relocated, MAC-baselined, encrypted under its derived key (except the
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
    ULONG      old = 0;
    int        tag_rc;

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
    if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_READWRITE, &old)) {
        return -1;
    }
    /* Bytes past the decompressed data keep the image's existing contents,
     * exactly as the whole-section inflate left them. */
    if (data < g->size) {
        mg_copy(sc->page + data, g->va + data, g->size - data);
    }
    tag_rc = mg_pt_tag(ctx, gp, sc->page, g->size, g->pt_tag);
    if (tag_rc == 0 && k != active_local) {
        tag_rc = mg_key_page(sc->master, sc->salt, gp, sc->key);
        if (tag_rc == 0) {
            g->gen = 1u;
            mg_xor_page(sc->page, sc->key, g->size, g->gen);
            tag_rc = mg_ct_tag(sc->key + 32, gp, g->gen, sc->page, g->size,
                               g->ct_tag);
        }
        mg_zero(sc->key, sizeof(sc->key));
        if (tag_rc == 0) {
            g->state = PG_XOR_ENC;
        }
    }
    if (tag_rc != 0) {
        /* The page still holds the image's prior bytes; the caller marks the
         * section failed and darkens it either way. */
        mg_zero(sc->page, MG_PAGE_SIZE);
        if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            return -1;
        }
        return -1;
    }
    mg_copy(g->va, sc->page, g->size);
    mg_zero(sc->page, MG_PAGE_SIZE);
    if (!mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
        return -1;
    }
    return 0;
}

/* Zero the stored AES blob of a section that has split: its pages now live
 * encrypted in place under derived keys, so the blob is dead weight that a
 * snapshot plus the master key would turn back into the whole section. */
static void mg_wipe_stored(GuardSection *S)
{
    ULONG old = 0, tmp = 0;
    if (!S->stored || !S->stored_size)
        return;
    if (!mg_protect(S->stored, S->stored_size, PAGE_READWRITE, &old))
        return;
    __stosb(S->stored, 0, S->stored_size);
    if (!mg_protect(S->stored, S->stored_size, old, &tmp)) {
        /* Zeroed data page left writable; it was never executable. */
        return;
    }
}

/*
 * First-touch of a guarded section, streamed: verify the GCM tag over the
 * stored ciphertext, then -- owner word held and the world frozen --
 * CTR-decrypt + inflate chunk by chunk and finalize each page (relocate, MAC
 * baseline, encrypt under its derived key, write, darken) as soon as it is
 * complete, mark the section SEC_SPLIT and bring the faulting page up RX.
 * Scratch allocation, key derivation and GCM verification happen first, with
 * nothing held. Returns MG_OK, MG_RETRY (someone else split it meanwhile) or
 * MG_FAIL.
 */
static int mg_decrypt_section(MemGuardCtx *ctx, GuardSection *S,
                              uint32_t active_local, int patient)
{
    MgSplitScratch *sc;
    MgFreeze *fz = NULL;
    LONG64   mine = 0;
    SIZE_T   scratch_bytes = sizeof(MgSplitScratch);
    uint8_t  skey[32];
    uint32_t rva_aad = S->rva;
    uint32_t ct_off = 0, in_pos = 0, in_len = 0, dict_ofs = 0;
    uint32_t pend_len = 0, next_page = 0, out_total = 0, reloc_cursor = 0;
    ULONG    old = 0;
    int      rc = MG_FAIL;
    int      frozen = 0;
    int      split_done = 0;

    if (S->stored_size == 0 || S->uncompressed_size == 0) {
        return -1;
    }
    if (S->uncompressed_size > S->virtual_size) {
        return -1;
    }

    /* One split preparation at a time while `patient` (see g_split_preparing). */
    if (InterlockedIncrement(&g_split_preparing) > 1 && patient) {
        InterlockedDecrement(&g_split_preparing);
        return MG_RETRY;
    }
    sc = (MgSplitScratch *)VirtualAlloc(NULL, scratch_bytes,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!sc) {
        InterlockedDecrement(&g_split_preparing);
        return -1;
    }
    if (!lethe_virtual_lock(sc, scratch_bytes)) {
        /* The quota is held by another thread's split scratch: wait for that
         * split (or for its scratch to be released) instead of failing. */
        rc = (GetLastError() == ERROR_WORKING_SET_QUOTA &&
              InterlockedCompareExchange(&g_split_preparing, 0, 0) > 1)
                 ? MG_RETRY : -1;
        mg_zero(sc, scratch_bytes);
        VirtualFree(sc, 0, MEM_RELEASE);
        InterlockedDecrement(&g_split_preparing);
        return rc;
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
     * verified: only now take the owner word and freeze the world for the
     * in-place page writes. */
    rc = mg_own_and_freeze(&S->state, SEC_ENCRYPTED, &fz, &mine);
    if (rc != MG_OK) {
        goto out;           /* MG_RETRY: split by another thread meanwhile */
    }
    frozen = 1;
    rc = MG_FAIL;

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
    split_done = 1;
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

    /* Bring the faulting page up RX, still frozen. */
    {
        uint32_t gp_active = S->first_page + active_local;
        GuardPage *ga = &ctx->pages[gp_active];
        if (!mg_protect(ga->va, MG_PAGE_SIZE, g_mg_exec_prot, &old)) {
            /* Fall back: re-encrypt it so nothing plaintext lingers (keys
             * come from the scratch: nothing is reassembled while frozen). */
            if (mg_key_page(sc->master, sc->salt, gp_active, sc->key) != 0 ||
                mg_park_plain_page(ctx, gp_active, sc->key) != 0) {
                ga->state = PG_FAILED;
            }
            mg_zero(sc->key, sizeof(sc->key));
            goto out;
        }
        mg_flush(ga->va, ga->size);
        ga->state = PG_ACTIVE;
        /* Stamp the activation clock for the cooperative sweep (see GuardPage
         * commentary); one interlocked write, no additional VEH work. */
        InterlockedExchange64((volatile LONG64 *)&ga->last_touch,
                              (LONG64)mg_now_ms());
    }
    rc = MG_OK;

out:
    if (rc == MG_FAIL && !frozen && S->state != SEC_ENCRYPTED) {
        /* Another thread split the section (and wiped the stored blob and,
         * after the last split, the KDF salt) while this one was verifying:
         * the failure is that race, not tampering. Dispatch again. */
        rc = MG_RETRY;
    }
    if (rc == MG_FAIL && frozen && !split_done) {
        S->state = SEC_FAILED;
        (void)mg_dark_section(S);
    }
    if (frozen) {
        mg_thaw(fz, &mine);
        mg_own_release(mine);
    }
    crypto_aes256gcm_stream_end(&sc->gcm);
    mg_zero(sc, scratch_bytes);
    VirtualUnlock(sc, scratch_bytes);
    VirtualFree(sc, 0, MEM_RELEASE);
    InterlockedDecrement(&g_split_preparing);
    return rc;
}

/* Restore an idle (PG_SOFT) page: its plaintext never changed, so making it RX
 * again is invisible to every concurrent reader and needs neither a freeze nor
 * the owner word. The claim on gp (written before the state is read) keeps a
 * frozen sweep from re-encrypting it meanwhile. A read fault proves the page
 * is read as data. */
static int mg_restore_soft(MemGuardCtx *ctx, MgClaim *claim, uint32_t gp,
                           ULONG_PTR access)
{
    GuardPage *g = &ctx->pages[gp];
    ULONG old = 0;

    mg_claim_page(claim, gp);
    if (g->state != PG_SOFT) {
        return MG_RETRY;
    }
    if (!mg_protect(g->va, MG_PAGE_SIZE, g_mg_exec_prot, &old)) {
        return MG_FAIL;
    }
    if (access == 0u) {
        InterlockedExchange(&g->data_page, 1);
    }
    if (InterlockedCompareExchange(&g->state, PG_ACTIVE, PG_SOFT) == PG_SOFT) {
        /* Still in use: idleness is measured from this use, not from the
         * page's activation. */
        InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                              (LONG64)mg_now_ms());
    }
    return MG_OK;
}

static int mg_prot_allows(DWORD p, ULONG_PTR access)
{
    if (access == 8u) {
        return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
               p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }
    return p != PAGE_NOACCESS && p != 0u;
}

/* A fault on a page the guard holds resident (RR-36). The real protection
 * decides: accessible means the fault raced the activation or a restore
 * (resume). The guard never leaves a page it calls ACTIVE inaccessible (a
 * soft evict goes through PG_TRANSITION and publishes PG_SOFT only after the
 * protection change), so anything else is the program's own protection on its
 * own page -- a trap, a patch in progress -- and the fault is the program's. */
static int mg_active_fault(MemGuardCtx *ctx, MgClaim *claim, uint32_t gp,
                           ULONG_PTR access)
{
    GuardPage *g = &ctx->pages[gp];
    MEMORY_BASIC_INFORMATION mbi;
    DWORD prot;

    mg_claim_page(claim, gp);
    if (g->state != PG_ACTIVE) {
        return MG_RETRY;
    }
    mg_zero(&mbi, sizeof(mbi));
    if (g_nt.query_vm(MG_SELF_PROCESS, g->va, 0 /* MemoryBasicInformation */,
                      &mbi, sizeof(mbi), NULL) < 0) {
        return MG_OK;
    }
    prot = mbi.Protect;
    if (!(prot & PAGE_GUARD) && mg_prot_allows(prot & 0xFFu, access)) {
        return MG_OK;
    }
    return MG_FORWARD;
}

/* The split writes every page of a section in place: frozen (see above). */
static int mg_frozen_decrypt_section(MemGuardCtx *ctx, GuardSection *S,
                                     uint32_t local, int patient)
{
    return mg_decrypt_section(ctx, S, local, patient);
}

/* A decrypting activation briefly makes the page RW with mixed contents: it
 * runs with every other thread frozen, so nobody can read a half-transformed
 * page. If the world cannot be frozen it is retried and finally fails closed;
 * it never runs unfrozen. */
static int mg_frozen_activate_page(MemGuardCtx *ctx, uint32_t gp)
{
    MgFreeze *fz = NULL;
    LONG64    mine = 0;
    uint8_t   key[64];
    int       rc;

    /* Derive before taking the owner word: the key scatter takes an SRW lock
     * and HKDF/witness work should not stall other faulting threads. */
    if (mg_derive_page_key(ctx, gp, key) != 0) {
        mg_zero(key, sizeof(key));
        return MG_FAIL;
    }
    rc = mg_own_and_freeze(&ctx->pages[gp].state, PG_XOR_ENC, &fz, &mine);
    if (rc == MG_OK) {
        rc = (mg_activate_page(ctx, gp, key) == 0) ? MG_OK : MG_FAIL;
        mg_thaw(fz, &mine);
        mg_own_release(mine);
    }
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
        uint32_t local, gp, spin = 0;
        uint64_t wait_start = 0;
        MgClaim *claim = NULL;
        DWORD    tid;
        LONG     result;
        int      managed_failure = 0;

        if (fault < lo || fault >= hi) {
            continue;
        }

        local = (uint32_t)((fault - lo) / MG_PAGE_SIZE);
        gp = S->first_page + local;
        tid = mg_tid();

        /* One claim per thread inside the guard. A second entry on the same
         * thread is a fault raised by the guard's own work: fail closed
         * instead of waiting on the owner word it already holds (RR-18). */
        if (mg_claim_enter(tid, &claim) != 0) {
            mg_fail_closed();
        }
        for (;;) {
            /* No lock orders these reads: take the section state first. Once
             * a section has split none of its pages is PG_UNINIT again, so
             * the pair is always a consistent combination. */
            LONG sec_state = S->state;
            LONG page_state = ctx->pages[gp].state;
            int rc;
            if (page_state == PG_ACTIVE) {
                /* Resident: a benign race, a soft evict that raced a restore,
                 * or the program's own protection (RR-36). */
                rc = mg_active_fault(ctx, claim, gp, access);
            } else if (sec_state == SEC_ENCRYPTED) {
                rc = mg_frozen_decrypt_section(
                    ctx, S, local,
                    !wait_start || mg_now_ms() - wait_start < MG_SPLIT_PATIENCE_MS);
            } else if (sec_state == SEC_SPLIT && page_state == PG_SOFT) {
                rc = mg_restore_soft(ctx, claim, gp, access);
            } else if (sec_state == SEC_SPLIT && page_state == PG_XOR_ENC) {
                /* Every decrypting activation runs frozen. A page faulted in
                 * for execution can still be read as data by another thread
                 * (jump tables, constants in code). A read fault marks the
                 * page as data. */
                if (access == 0u) {
                    InterlockedExchange(&ctx->pages[gp].data_page, 1);
                }
                rc = mg_frozen_activate_page(ctx, gp);
            } else if (sec_state == SEC_SPLIT &&
                       (page_state == PG_TRANSITION || page_state == PG_UNINIT)) {
                rc = MG_RETRY;          /* an owner is mid-transition */
            } else {
                rc = MG_FAIL;
            }
            if (rc == MG_OK) {
                result = EXCEPTION_CONTINUE_EXECUTION;
                break;
            }
            if (rc == MG_FORWARD) {
                result = EXCEPTION_CONTINUE_SEARCH;
                break;
            }
            if (rc != MG_RETRY) {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
                break;
            }
            if (!wait_start) {
                wait_start = mg_now_ms();
            } else if (mg_now_ms() - wait_start > MG_FROZEN_WAIT_MS) {
                result = EXCEPTION_CONTINUE_SEARCH;
                managed_failure = 1;
                break;
            }
            mg_backoff(spin++);
        }
        if (mg_handler_leave(claim, tid) != 0) {
            managed_failure = 1;
        }
        /* A read/execute fault in a page owned by this handler is recoverable
         * only when its authenticated transition completes. Returning SEARCH
         * after a GCM/MAC/protection failure lets Windows exception reporting
         * touch the still-NOACCESS instruction page again, recursively
         * redispatching this VEH until STATUS_STACK_OVERFLOW. Memory guard is
         * EXE-only, so terminate this process deterministically once the claim
         * is released; never resume unauthenticated or ambiguously protected
         * code. */
        if (managed_failure) {
            mg_fail_closed();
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

/*
 * Between the program's registration of a FIRST handler and the guard's
 * re-registration ahead of it, the program's handler heads the chain. Another
 * thread's guarded-page fault dispatched in that window calls it first. Two
 * things keep that window from killing the process (found by
 * tests/test_memguard_compat_native.py, vehchurn):
 *
 *  1. The handler's own code page is made resident -- exactly as an execute
 *     fault on it would, through the guard's own handler -- and its idle clock
 *     restarted before it is registered, so calling it in the window does not
 *     fault on its still-encrypted page and recurse through the same handler
 *     until the window closes.
 *  2. The guard also stays registered LAST for the process lifetime
 *     (ctx->veh_last). The re-registration removes the old head entry; a
 *     dispatch already past the new head entry and inside the program's
 *     handler would otherwise walk off the end of the chain without ever
 *     reaching the guard, and the guarded fault became an unhandled access
 *     violation.
 *
 * What stays: in that window the program's handler can be shown a guarded-
 * page fault before the guard resolves it (docs/MEMGUARD_COMPATIBILITY.md).
 */
static void mg_make_handler_resident(void *code)
{
    MemGuardCtx      *ctx = g_ctx;
    EXCEPTION_RECORD  er;
    EXCEPTION_POINTERS ep;
    ULONG_PTR         a = (ULONG_PTR)code;
    uint32_t          i;

    if (!ctx || !code) {
        return;
    }
    for (i = 0; i < ctx->sec_count; ++i) {
        const GuardSection *S = &ctx->secs[i];
        ULONG_PTR lo = (ULONG_PTR)S->va;
        if (a >= lo && a < lo + S->virtual_size) {
            GuardPage *g = &ctx->pages[S->first_page +
                                       (uint32_t)((a - lo) / MG_PAGE_SIZE)];
            if (g->state != PG_ACTIVE) {
                mg_zero(&er, sizeof(er));
                er.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
                er.ExceptionAddress = code;
                er.NumberParameters = 2;
                er.ExceptionInformation[0] = 8u;        /* execute */
                er.ExceptionInformation[1] = a;
                ep.ExceptionRecord = &er;
                ep.ContextRecord = NULL;
                (void)memguard_veh_impl(&ep);
            }
            if (g->state == PG_ACTIVE) {
                InterlockedExchange64((volatile LONG64 *)&g->last_touch,
                                      (LONG64)mg_now_ms());
            }
            return;
        }
    }
}

static PVOID WINAPI mg_add_veh_keep_guard_first(
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    PVOID handle;
    MemGuardCtx *ctx;

    if (first) {
        mg_make_handler_resident((void *)handler);
    }
    handle = g_real_add_veh(first, handler);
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
    PVOID handle;
    MemGuardCtx *ctx;

    if (first) {
        mg_make_handler_resident((void *)handler);
    }
    handle = g_real_add_vch(first, handler);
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

/* A thread that starts while the world is frozen waits here, before any
 * protected code runs. Never blocks indefinitely: a frozen owner that makes no
 * progress for MG_FROZEN_WAIT_MS lets it go (the faulting threads fail closed
 * in that case). */
void memguard_thread_gate(void)
{
    if (g_gate_armed && g_nt_ready) {
        (void)mg_wait_unfrozen(mg_tid());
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

/* Parse the per-pack idle-cadence env override without the CRT; 0 when unset
 * or invalid. The variable's name is patched into g_lethe_markers.env_name at
 * pack time; env_name[0]==0 disables the override entirely. */
static uint32_t mg_env_interval_ms(void)
{
    char  env_name[LETHE_MARKER_ENV_NAME_LEN + 1u];
    char  env_buf[32];
    DWORD env_len, i;
    uint32_t v = 0;

    if (g_lethe_markers.env_name[0] == 0)
        return 0;
    for (i = 0; i < LETHE_MARKER_ENV_NAME_LEN; ++i)
        env_name[i] = (char)g_lethe_markers.env_name[i];
    env_name[LETHE_MARKER_ENV_NAME_LEN] = '\0';
    env_len = GetEnvironmentVariableA(env_name,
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

/* GCM-verify every guarded section's stored blob without decrypting it. */
static int mg_verify_stored_sections(MemGuardCtx *ctx)
{
    crypto_gcm_stream st;
    uint8_t  master[32], skey[32];
    uint32_t i;
    int      rc = 0;

    if (key_scatter_get(master) != 0) {
        mg_zero(master, sizeof(master));
        return -1;
    }
    for (i = 0; i < ctx->sec_count && rc == 0; ++i) {
        GuardSection *S = &ctx->secs[i];
        uint32_t aad = S->rva;
        if (S->stored_size == 0) {
            continue;       /* rejected at first touch, as before */
        }
        if (lethe_derive_section_key(master, ctx->kdf_salt, S->rva, skey) != 0 ||
            crypto_aes256gcm_stream_begin(&st, skey, S->nonce, S->stored,
                                          S->stored_size, S->tag,
                                          &aad, sizeof(aad)) != 0) {
            rc = -1;
        } else {
            crypto_aes256gcm_stream_end(&st);
        }
        mg_zero(skey, sizeof(skey));
    }
    mg_zero(master, sizeof(master));
    mg_zero(&st, sizeof(st));
    return rc;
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
    SIZE_T       off_secs, off_pages, off_keys, off_cands, data_bytes, reserve_total;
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
    /* Every system service the guard uses while frozen comes from ntdll. */
    if (mg_resolve_nt() != 0) {
        return 1;
    }
    mg_grant_init();
    /* Eviction and integrity binding are memguard refinements; a PackInfo
     * that requests them without memguard is malformed (fail closed above). */
    auto_evict = (pi->flags & LETHE_FLAG_MEMGUARD_EVICT) != 0;
    g_mg_exec_prot = PAGE_EXECUTE_READ;
    if (pi->flags & LETHE_FLAG_LOAD_CONFIG)
        g_mg_exec_prot |= PAGE_TARGETS_NO_UPDATE;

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

    key_slots = auto_evict ? mg_auto_slew(page_count) : 64u;

    /* Region layout: [ctx][secs[]][pages[]][sweep_keys[]][sweep_cands[]],
     * carved from one block. */
    if (mg_size_align(sizeof(MemGuardCtx), 8u, &off_secs) != 0 ||
        mg_size_mul((SIZE_T)sec_count, sizeof(GuardSection), &term) != 0 ||
        mg_size_add(off_secs, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_pages) != 0 ||
        mg_size_mul((SIZE_T)page_count, sizeof(GuardPage), &term) != 0 ||
        mg_size_add(off_pages, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_keys) != 0 ||
        mg_size_mul((SIZE_T)key_slots, 64u, &term) != 0 ||
        mg_size_add(off_keys, term, &term) != 0 ||
        mg_size_align(term, 8u, &off_cands) != 0 ||
        mg_size_mul((SIZE_T)key_slots, sizeof(uint32_t), &term) != 0 ||
        mg_size_add(off_cands, term, &data_bytes) != 0 ||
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
    ctx->veh_last     = NULL;
    ctx->secs         = (GuardSection *)(data + off_secs);
    ctx->pages        = (GuardPage *)(data + off_pages);
    ctx->sweep_keys   = (uint8_t (*)[64])(data + off_keys);
    ctx->sweep_cands  = (uint32_t *)(data + off_cands);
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
        mg_rand(ctx->wit_key, sizeof(ctx->wit_key)) != 0 ||
        mg_rand(ctx->pt_mac_key, sizeof(ctx->pt_mac_key)) != 0) {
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
        if (mg_witness_check(ctx, w0, ctx->wit_check) != 0) {
            mg_zero(w0, sizeof(w0));
            mg_free_owned_relocs(ctx);
            mg_zero(data, data_bytes);
            VirtualUnlock(data, data_bytes);
            VirtualFree(region, 0, MEM_RELEASE);
            return 1;
        }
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
            g->gen        = 0;
            g->state      = PG_UNINIT;
            ++gp;
        }
    }

    /* Authenticate every guarded section's stored blob now (RR-28): a
     * tampered build is refused at start, not when (or if) the code is first
     * reached. The decrypt itself stays lazy. */
    if (mg_verify_stored_sections(ctx) != 0) {
        mg_free_owned_relocs(ctx);
        mg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    /* Publish, then register the first-chance VEH BEFORE arming NOACCESS. */
    g_ctx = ctx;
    ctx->veh = AddVectoredExceptionHandler(1 /* first */, memguard_veh);
    if (ctx->veh) {
        /* Also LAST, never moved: a dispatch that a keep-first swap left
         * behind the new head entry still reaches the guard (see
         * mg_make_handler_resident). */
        ctx->veh_last = AddVectoredExceptionHandler(0 /* last */, memguard_veh);
        ctx->vch = ctx->veh_last
                 ? AddVectoredContinueHandler(1 /* first */, mg_continue_handler)
                 : NULL;
        if (!ctx->vch) {
            if (ctx->veh_last) {
                RemoveVectoredExceptionHandler(ctx->veh_last);
                ctx->veh_last = NULL;
            }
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
            RemoveVectoredExceptionHandler(ctx->veh_last);
            RemoveVectoredExceptionHandler(ctx->veh);
            ctx->vch = NULL;
            ctx->veh_last = NULL;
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
            RemoveVectoredExceptionHandler(ctx->veh_last);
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
 * Continuous self-integrity check (stub_hooks.h). Recompute the keyed
 * plaintext MAC of every PG_ACTIVE page and compare it against the split-time
 * baseline (GuardPage.pt_tag). An ACTIVE page is plaintext + immutable
 * PAGE_EXECUTE_READ, so on a clean run its bytes match the baseline. A mismatch
 * means a resident code page was patched behind the guard's back (e.g. via a
 * transient RW VirtualProtect); the MAC is keyed per run, so a patch cannot be
 * made to collide with it (RR-24). Each page is claimed while it is hashed, so
 * a sweep neither softens nor re-encrypts it meanwhile; a page the program has
 * made unreadable is skipped. This is ADDITIVE and read-only: it never
 * advances or rewinds the page-state machine. Returns nonzero on the first
 * mismatch, else 0.
 */
int memguard_verify_active_pages(void)
{
    MemGuardCtx *ctx = g_ctx;
    MgClaim *claim = NULL;
    uint8_t  tag[MG_MAC_LEN];
    uint32_t i;
    int mismatch = 0;

    if (!ctx || !g_nt_ready) {
        return 0;   /* memguard not installed -> nothing to verify */
    }
    if (mg_claim_enter(mg_tid(), &claim) != 0) {
        return 0;
    }
    for (i = 0; i < ctx->page_count; ++i) {
        GuardPage *g = &ctx->pages[i];
        MEMORY_BASIC_INFORMATION mbi;
        if (g->state != PG_ACTIVE) {
            continue;
        }
        mg_claim_page(claim, i);
        if (g->state != PG_ACTIVE) {
            continue;
        }
        mg_zero(&mbi, sizeof(mbi));
        if (g_nt.query_vm(MG_SELF_PROCESS, g->va, 0, &mbi, sizeof(mbi), NULL) < 0 ||
            (mbi.Protect & PAGE_GUARD) || !mg_prot_allows(mbi.Protect & 0xFFu, 0u)) {
            continue;
        }
        if (mg_pt_tag(ctx, i, g->va, g->size, tag) != 0 ||
            !mg_tag_eq(tag, g->pt_tag)) {
            mismatch = 1;
            break;
        }
    }
    mg_zero(tag, sizeof(tag));
    mg_claim_leave(claim);
    return mismatch;
}

/*
 * Memguard activation telemetry. Fills stats_out with a point-in-time snapshot
 * of the page- and section-state counters. Lock-free: each counter is a plain
 * read of a state word, so a snapshot taken during a transition may count a
 * page as PG_TRANSITION (failed_pages). Pure read: never advances or rewinds a
 * page state and never touches the VEH.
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

    if (!ctx) {
        return 0;
    }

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
 * One sweep (a clock / second-chance policy). Takes no lock the fault handler
 * uses; the caller must not be inside the guard.
 *
 *   Phase A (soft, lock-free, nothing frozen): every ACTIVE page whose last
 *   observed use (its activation, or the last soft restore) is ms_threshold
 *   old is made NOACCESS with its plaintext untouched (PG_SOFT). A page in use
 *   bounces back through a lock-free soft restore, which also restarts its
 *   idle clock. The state flips first (compare-exchange), then
 *   the claim table is checked: a page some thread is working on is flipped
 *   back untouched. Any touch faults and the VEH simply restores RX -- no
 *   content changes, so no reader can observe anything partial.
 *
 *   Phase B (hard, frozen): pages that stayed PG_SOFT for a whole sweep
 *   interval are re-encrypted in place. Their keys are derived first, while
 *   every thread still runs (key_scatter takes an SRW lock a frozen thread
 *   could own); with binding, a changed environment fails closed here instead
 *   of re-encrypting under it (RR-41). Then the owner word is taken, the world
 *   frozen (mg_freeze: every other thread suspended, every Rip read, every
 *   unsuspendable thread parked in the guard), and pages that no Rip sits
 *   inside and no thread has claimed are parked. mg_thaw resumes exactly the
 *   threads it suspended. A refused freeze simply skips this sweep.
 *
 * Returns the number of pages re-encrypted.
 */
static int mg_sweep_inner(MemGuardCtx *ctx, uint32_t ms_threshold)
{
    uint64_t      now = mg_now_ms();
    uint32_t      slew;
    uint32_t     *candidates = ctx->sweep_cands;
    uint32_t      cand_count = 0;
    uint32_t      i, k, scanned, softened = 0;
    LONG          epoch;
    int           rearmed = 0;
    int           abort_sweep = 0;
    uint8_t       master[32], salt[32];
    MgFreeze     *fz = NULL;
    MgClaim      *claim = NULL;
    LONG64        mine = 0;
    DWORD         tid = mg_tid();

    AcquireSRWLockExclusive(&g_sweep_serial);
    if (mg_claim_enter(tid, &claim) != 0) {
        ReleaseSRWLockExclusive(&g_sweep_serial);
        return 0;
    }
    slew = ctx->sweep_slew ? ctx->sweep_slew : mg_sweep_slew_cap(ctx->page_count);
    if (slew > ctx->sweep_key_slots) slew = ctx->sweep_key_slots;
    epoch = InterlockedIncrement(&ctx->sweep_epoch);

    /* Phase B candidates first: pages soft since an EARLIER sweep. */
    for (i = 0; i < ctx->page_count && cand_count < slew; ++i) {
        GuardPage *g = &ctx->pages[i];
        if (g->state == PG_SOFT && g->soft_epoch != epoch &&
            g->soft_epoch != 0 && !mg_page_claimed(i, claim)) {
            candidates[cand_count++] = i;
        }
    }
    /* Phase A: round-robin from the cursor so low pages are not favored. */
    for (scanned = 0; scanned < ctx->page_count && softened < 4u * slew; ++scanned) {
        GuardPage *g;
        LONG64 touched;
        ULONG  old = 0;
        i = (ctx->sweep_cursor + scanned) % ctx->page_count;
        g = &ctx->pages[i];
        if (g->state != PG_ACTIVE) continue;
        touched = InterlockedCompareExchange64(
            (volatile LONG64 *)&g->last_touch, 0, 0);
        if (touched == 0) continue;
        if (now - (uint64_t)touched < (uint64_t)ms_threshold) continue;
        g->soft_epoch = epoch;
        /* PG_TRANSITION while the protection changes: PG_SOFT is published
         * only once the page really is NOACCESS, so a page the guard calls
         * ACTIVE is never NOACCESS because of the guard (RR-36). */
        if (InterlockedCompareExchange(&g->state, PG_TRANSITION, PG_ACTIVE) != PG_ACTIVE)
            continue;
        if (mg_page_claimed(i, claim) ||
            !mg_protect(g->va, MG_PAGE_SIZE, PAGE_NOACCESS, &old)) {
            InterlockedExchange(&g->state, PG_ACTIVE);
            continue;
        }
        InterlockedExchange(&g->state, PG_SOFT);
        ++softened;
    }
    if (ctx->page_count)
        ctx->sweep_cursor = (ctx->sweep_cursor + scanned) % ctx->page_count;

    if (cand_count == 0) {
        goto done;
    }
    {
        int krc = mg_key_begin(ctx, master, salt);
        if (krc == MG_WITNESS_MISMATCH) {
            mg_zero(master, sizeof(master));
            mg_zero(salt, sizeof(salt));
            mg_fail_closed();       /* never re-encrypt under a changed witness */
        }
        if (krc != 0) {
            abort_sweep = 1;
        } else {
            for (k = 0; k < cand_count; ++k) {
                if (mg_key_page(master, salt, candidates[k], ctx->sweep_keys[k]) != 0) {
                    abort_sweep = 1;
                    break;
                }
            }
        }
    }
    mg_zero(master, sizeof(master));
    mg_zero(salt, sizeof(salt));

    /* Own the word, then freeze: every other thread suspended, Rips read. */
    if (!abort_sweep && mg_own_acquire(tid, &mine) == 0) {
        int fr = mg_freeze(&fz, &mine);
        if (fr == 0) {
            for (k = 0; k < cand_count; ++k) {
                uint32_t   gp = candidates[k];
                GuardPage *g  = &ctx->pages[gp];
                ULONG_PTR  lo, hi;
                int        covered = 0;

                /* Raced with the VEH (restored, or already parked). */
                if (g->state != PG_SOFT) continue;
                if (mg_page_claimed(gp, claim)) continue;

                lo = (ULONG_PTR)g->va;
                hi = lo + g->size;
                for (i = 0; i < fz->count; ++i) {
                    ULONG_PTR rip = fz->t[i].rip;
                    if (rip == (ULONG_PTR)-1 || (rip >= lo && rip < hi)) {
                        covered = 1;
                        break;
                    }
                }
                if (covered) continue;

                /* mg_park_plain_page does: RW -> encrypt + MAC -> NOACCESS,
                 * with PG_TRANSITION guarding and PG_FAILED on failure. */
                if (mg_park_plain_page(ctx, gp, ctx->sweep_keys[k]) == 0) {
                    /* Reset the clock so a re-activation starts fresh. */
                    InterlockedExchange64((volatile LONG64 *)&g->last_touch, 0);
                    g->soft_epoch = 0;
                    ++rearmed;
                }
            }
            /* Resume exactly what was suspended. */
            mg_thaw(fz, &mine);
        }
        if (fr != 2) {
            mg_own_release(mine);
        }
    }

done:
    mg_zero(ctx->sweep_keys, (SIZE_T)ctx->sweep_key_slots * 64u);
    mg_claim_leave(claim);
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
 * sweep takes the owner word itself, and only freezes the world for phase B. */
static DWORD WINAPI mg_sweep_worker(LPVOID param)
{
    MemGuardCtx *ctx = (MemGuardCtx *)param;
    while (ctx == g_ctx) {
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

    if (!ctx) {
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

    /* MEMGUARD_SWEEP_DEFAULT: one synchronous pass. mg_sweep_inner takes the
     * owner word itself; the caller must not be inside the guard. */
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
     * ``g_ctx == ctx`` before every WaitForSingleObjectEx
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
    if (ctx->veh_last) {
        RemoveVectoredExceptionHandler(ctx->veh_last);
        ctx->veh_last = NULL;
    }
    if (ctx->vch) {
        RemoveVectoredContinueHandler(ctx->vch);
        ctx->vch = NULL;
    }
    mg_free_owned_relocs(ctx);
    g_ctx = NULL;
    mg_free_region(ctx);   /* wipes ctx too -- do not touch ctx afterwards */

    memguard_discard_pending_relocs();
}
