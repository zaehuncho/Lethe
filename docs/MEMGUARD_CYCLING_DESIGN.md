# Memguard cycling — design (2026-11-03)

**Status:** design + telemetry shipped; cooperative-sweep implementation pending.
**Owner:** Isaiah. Author: Claude.

The current memguard architecture activates native code pages *monotonically*: once a
page faults in, it stays plaintext + PAGE_EXECUTE_READ for the module's lifetime. The
README calls this an honest limit — a long-running process can eventually expose every
native page via memory snapshot. This document specifies the single safe cycling path
and explains why faster alternatives are correctness hazards.

---

## 1. Why monotonic is the current design

The author's note in `stub/src/memguard.c` (lines 65-70) is the correct architectural
decision: *"VirtualProtect plus a critical section cannot prove that another core has
stopped executing already-fetched instructions."* Re-encrypting a page a thread is
mid-way through fetching corrupts the instruction stream.

Two cycling approaches have been considered. One is safe. One is not.

### Approach A — Cooperative sweep via SuspendThread (SAFE)
1. `SuspendThread()` every thread except the sweeper.
2. For each suspended thread, `GetThreadContext()` and read `Rip`.
3. For each candidate page: if no thread's `Rip` falls within the page's extent **and**
   no thread's stack unwind touches it, the page is quiet.
4. `VirtualProtect()` quiet page to `PAGE_NOACCESS`, XOR-re-encrypt its bytes, mark
   `PG_XOR_ENC`.
5. `ResumeThread()` all suspended threads.

**Correctness.** During step 4 all other threads are suspended; no instruction fetch can
race the re-encryption. On a later execution, the fault re-arms the page via the
existing VEH path exactly as it does on first activation.

**Cost.** Every sweep stops the world for the duration of thread enumeration + context
read + per-page work. Typical cost: 1-5 ms per sweep on an idle host; higher on hosts
with many threads. Must be scheduled on an interval long enough that the cumulative
jitter is tolerable (the sweeper itself is subject to a slew limit, same as Pulse's
hold-cap).

### Approach B — Downgrade-then-encrypt (UNSAFE, documented as rejected)
Flip the page from `PAGE_EXECUTE_READ` to `PAGE_READONLY`, assume in-flight threads will
fault on their next fetch and re-arm, then re-encrypt pages the sweeper believes are
quiet. The race window between "check all RIPs" and "encrypt the page" is open to any
thread that `JMP`s into the page in the interim; even inside that window a thread may
have already prefetched instructions past the fault point. **Do not implement.**

### Approach C — Explicit lease / interpreter cycling (ALREADY LIVE for VM bytecode)
The authenticated page cache at `stub/src/bytecode_pages.c` cycles VM bytecode because
the interpreter owns every fetch — there is no concurrent native execution to race.
This document does not change that path; it only applies to **native** guarded sections.

---

## 2. API

The telemetry surface is live as of this commit:

```c
typedef struct MemGuardStats {
    uint32_t total_pages;
    uint32_t active_pages;      /* PG_ACTIVE (plaintext + RX)                */
    uint32_t xor_encrypted;     /* PG_XOR_ENC (NOACCESS, XOR-ciphered)        */
    uint32_t uninit_pages;      /* PG_UNINIT (section still AES-encrypted)    */
    uint32_t failed_pages;      /* PG_FAILED / PG_TRANSITION (unrecoverable)  */
    uint32_t total_sections;
    uint32_t split_sections;    /* SEC_SPLIT (at least one page activated)    */
} MemGuardStats;

int memguard_get_activation_stats(MemGuardStats *stats_out);
```

Zero correctness risk — the function reads `g_ctx->pages[].state` under `g_lock` and
never mutates. Hosts can log the ratio `active_pages / total_pages` over time to
measure how fast their particular binary approaches the monotonic residual limit.

**Pending implementation** (next session):

```c
/*
 * Cooperative page eviction (opt-in).
 *
 * ms_threshold: pages that have been PG_ACTIVE for longer than this and that
 *               no thread's Rip currently sits in are candidates for re-arm.
 *
 * mode:  MEMGUARD_SWEEP_DEFAULT  -- single sweep pass, returns count re-armed.
 *        MEMGUARD_SWEEP_SOAK      -- continuous worker thread; the sweep runs
 *                                    at a jittered interval governed by the
 *                                    LETHE_MEMGUARD_IDLE_MS env var (dev
 *                                    builds) or the production default
 *                                    constant (60s). Call once; shutdown
 *                                    tears the thread down.
 *
 * Returns the number of pages re-armed. Safe to call from any thread; the
 * sweeper suspends all threads except its own for the duration of each page's
 * transition and uses the existing g_lock for the state-machine mutation.
 */
int memguard_evict_idle_cooperative(uint32_t ms_threshold, uint32_t mode);
```

**Prerequisites to implement:**

1. **Per-page last-touch timestamp.** Add a 64-bit field to `GuardPage` set via
   `InterlockedExchange64(&g->last_touch, GetTickCount64())` in the VEH when a page
   transitions to `PG_ACTIVE`. One cache-line write, no additional VEH work. Memory
   footprint: 8 bytes × page count — negligible.
2. **Thread enumeration primitive.** `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)` +
   `Thread32First/Next`, filter by `th32OwnerProcessID == GetCurrentProcessId()`,
   `OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, ...)`. Freestanding —
   kernel32 only, no CRT.
3. **Sweeper worker thread.** `CreateThread()` with an event-driven loop (`WaitForSingleObject`
   on a stop event with a timed interval). Lives in the `MemGuardCtx` so `memguard_shutdown`
   can signal + join. Context stored in the existing `VirtualLock`'d guarded region.
4. **Slew limiter.** Per-sweep page count cap (default: ceil(total_pages * 0.1), min 1,
   max 64) so a sweep's worst-case jitter is bounded.

---

## 3. Test plan

Three fixtures, each gated on `tests/test_memguard_cycling_cooperative.py`:

**Fixture 1 — single-threaded correctness.**
Pack a small executable with `--memory-guard` + `LETHE_MEMGUARD_IDLE_MS=200`. Run for
10 seconds in a single-threaded loop that hits one function (hot page) and leaves
other pages idle. Snapshot `MemGuardStats`; assert `active_pages` ratchets up on the
hot page and ratchets DOWN on idle pages after the threshold. Assert zero crashes.

**Fixture 2 — multithreaded correctness (concurrency stress).**
Same packed binary, 8 worker threads each executing a different code path. Sweeper
runs on a 1-second interval. Over 60 seconds, assert zero `EXCEPTION_ACCESS_VIOLATION`
reported by the test harness and zero `PG_FAILED` transitions. Assert the sweeper
successfully re-armed at least one page.

**Fixture 3 — long-soak monotonic check.**
10-minute run with heavy mixed workload. Sample `MemGuardStats` every 30s. Assert
`active_pages` oscillates around a bounded steady-state (within 2x of the per-sweep
hot set) rather than climbing to `total_pages`. This is the test that proves the
honest-limit paragraph no longer applies to this binary.

---

## 4. Rollout

| Phase | Scope | Gate |
|---|---|---|
| **P0 (shipped)** | `memguard_get_activation_stats` + this design doc. | Build green. |
| **P1** | `memguard_evict_idle_cooperative(..., MEMGUARD_SWEEP_DEFAULT)` single-sweep API, no worker thread. Fixture 1 passes. | Fixture 1 green on supported Windows versions. |
| **P2** | Worker thread + `MEMGUARD_SWEEP_SOAK`. Fixture 2 passes. | Fixture 2 green + no measurable jitter in production host SLA. |
| **P3** | Flip default from opt-in to opt-out for all `--memory-guard` builds. | Fixture 3 green + 2 weeks dogfood on owner rig with no faults. |
| **P4** | Update README honest-limit paragraph to describe the cycling guarantee instead of the monotonic residual. | P3 + external security review. |

---

## 5. Open questions

1. **Thread enumeration cost on hosts with hundreds of threads.** Measure before
   defaulting the sweep interval; may need to downgrade to opt-in on high-thread hosts.
2. **Interaction with the tamper monitor.** `tamperguard_install` already walks the
   active-page set via `memguard_verify_active_pages`. The sweeper must not race with
   the tamper monitor's CRC check — share the lock, or add a sweeper-held flag the
   tamper monitor spins on.
3. **CET/XFG compatibility.** On a hardware-shadow-stack process, suspending a thread
   mid-RET could trip CET-SS. Validate that `SuspendThread` + `GetThreadContext` on a
   CET-compat process does not disturb the shadow stack. Likely a non-issue (SuspendThread
   is OS-level), but needs the fixture.
4. **Hot-patch interoperability.** `tools/promote_stub.py` relies on the stub DLL being
   identical byte-for-byte across releases; adding sweeper state to `MemGuardCtx`
   does not change the stub binary layout (ctx is heap-allocated), but confirm.

---

## 6. References

- `stub/src/memguard.c` (lines 65-70 — the honest-limit paragraph the sweeper closes).
- `stub/src/stub_hooks.h` — the API surface.
- `bytecode_pages.c` / `daedalus_paged_vm_test.c` — the authenticated-page lease model
  for VM bytecode (the explicit-fetch-ownership path that already cycles safely).
- README section "Scope & limits" — update when P4 lands.
