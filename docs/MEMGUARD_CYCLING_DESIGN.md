# Memguard cycling — design (2026-11-03)

**Status (2026-11-16):** implemented behind the experimental
`--memory-guard-evict` option (PackInfo flag `0x400`), with native soak and
concurrency fixtures; see §7. Not release-approved.
**Owner:** the maintainer.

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

## 7. As implemented (2026-11-16)

Findings that changed the design while building it:

* The cooperative API was never reachable: `memguard_evict_idle_cooperative`
  is stub-internal (the stub exports only its entry points), so no protected
  program could call it. Eviction is therefore an authenticated pack option
  that starts the worker at install.
* The original sweep could re-arm a page while a thread ran: a failed
  `SuspendThread` was ignored (and the thread was later `ResumeThread`-ed,
  decrementing someone else's suspend count), an unopenable live thread was
  skipped, and threads created after the Toolhelp snapshot ran unsuspended.
* **Pre-existing race, independent of eviction:** activation decrypts a page in
  place under `PAGE_READWRITE`, and the first-touch split inflated the whole
  section under `PAGE_READWRITE`. A thread reading a guarded page *as data*
  (MSVC jump tables, pointer tables in executable sections) during that window
  read half-decrypted bytes. Measured: 1 of 15 runs of the baseline stub crashed
  on a fixture whose threads read a relocated pointer table in an executable
  section (`stub/build` race script; see the report).

What the code does now (`stub/src/memguard.c`):

1. **Clock / second chance.** Each sweep first makes pages that have been
   resident for `>= threshold` NOACCESS *without touching their bytes*
   (`PG_SOFT`). A touch restores RX for the cost of one fault; no reader can
   observe a partial page. A read fault marks the page as data (sticky).
2. **Hard eviction** re-encrypts pages that stayed `PG_SOFT` for a whole sweep.
   Keys are derived first (the key scatter takes an SRW lock), then the
   guard's owner word is taken and `mg_freeze` runs (see §8); pages no Rip
   sits inside and no thread has claimed are re-armed, and `mg_thaw` resumes
   exactly the threads the freeze suspended. (Superseded 2026-12-14: the
   earlier `g_lock` critical section and thread-start gate are gone, §8.)
3. **Frozen transitions.** The first-touch split and every decrypting page
   activation (read *and* execute faults, 2026-12) run under `mg_freeze`. The
   earlier residual -- an exec-fault activation of a page never seen as data,
   racing another thread's first data read of that page (an RVA jump table in
   `.text`), observing the in-place decrypt window -- is closed: the reader is
   suspended at an instruction boundary for the whole transition, and before it
   the page was NOACCESS, so its read faults and waits in the guard. Since
   2026-12-14 a freeze that cannot be established is never replaced by an
   unfrozen transition (§8). Cost (Node workload below): about +0.5 s on top
   of +0.4 s, measured 2026-12-13.
3a. **Thread enumeration (2026-12).** `mg_freeze` enumerates this process's
   threads with `NtGetNextThread` (handles opened directly, cost proportional
   to the program's threads), falling back to the Toolhelp snapshot only when
   that service is unavailable (§8). The Toolhelp snapshot is system-wide;
   on a host with ~8,000 threads it made each freeze cost milliseconds. Measured
   on this machine (Ryzen 7 5800X, Windows 11, ~8,000 threads, node v24.18.1,
   a script loading 24 builtins plus hashing/zlib/sort work): unpacked 0.15 s,
   packed 0.35 s, `--memory-guard` 24.5 s before -> 0.78 s with the per-process
   walk -> 1.25 s with every activation frozen. `tools/bench/bench_memguard.py`
   (48 pages, single thread): wall 61.5 ms -> 11.5 ms; per-page first touch
   20 us -> 54 us (the freeze now taken for execute faults).
4. **Derived page keys.** No per-page key table: `HKDF(master, per-run salt,
   label || page)` from the scattered master key, wiped after use.
5. **Streamed split.** GCM tag verified over the stored unit first, then CTR +
   `tinfl` in 4 KiB / 32 KiB steps; each page is relocated, MAC-baselined, encrypted and
   written under its own one-page RW window. The stored AES blob is wiped after
   the split.
6. **Defaults:** interval 1 s (±10 % jitter, `LETHE_MEMGUARD_IDLE_MS` clamped to
   100 ms–60 s), soft threshold 3 × interval, hard eviction one sweep later,
   per-sweep cap `clamp(total_pages/4, 16, 512)`.
7. **Integrity binding (`--memory-guard-bind`, flag `0x800`).** The per-run page
   salt is stored XOR a keyed 4-lane hash of the stub `.text` (plus, with
   anti-debug, `PEB.BeingDebugged` and `ProcessDebugPort`) taken at install.
   Every page-key derivation recomputes it. Tamper surfaces at the next decrypt
   of a page encrypted *before* the tamper (fail closed on the faulting program
   thread). Since 2026-12-14 the install-time witness is also kept as a keyed
   check value, so any later derivation under a different witness -- a
   decrypt *or* a sweep re-encryption -- fails closed instead of re-encrypting
   pages under the tampered state (RR-41). Hooking `NtQueryInformationProcess` still defeats the debug-port
   fold, as it defeats the existing checks.

Not covered yet: Go (no toolchain on the build machine), Node (not run under
eviction), other Windows builds, clean VMs, Intel CET hardware.

Evidence (this machine: Ryzen 7 5800X, Windows 11 26200; none from other
Windows builds or clean VMs yet):

| Fixture | Test | Result |
|---|---|---|
| 1 single-thread hot/idle | `test_memguard_soak_native.py::test_fixture1_*` | pass |
| 2 multi-thread stress, 8 workers + churn + concurrent table reads, fixed and ASLR | `test_fixture2_*[fixed/aslr]` (2 runs each) | pass |
| CET-SS forced on (`ALWAYS_ON` creation policy, flags `0x105`) | `test_cetcompat_*` | pass |
| first VEH via `GetProcAddress` | `test_first_vectored_handler_*` | pass |
| Rust std threads + `catch_unwind` panics, 100 ms cadence | `test_rust_std_runtime_*` | pass |
| concurrent reads of a guarded pointer table (race script, 40 runs) | baseline stub vs this stub | 6/40 crashed vs 0/40 (also 0/40 with eviction) |
| `--memory-guard-bind`: 1-byte stub `.text` patch from outside | `test_integrity_binding_*` | next decrypt fails closed (exit 13); unbound control runs on |
| `--memory-guard-bind --anti-debug on`: debugger attached after start | `test_debugger_attach_*` | next decrypt fails closed (exit 13); without anti-debug runs on |
| GuardCF input + memory guard (with and without eviction) | `test_cfg_enforced_input_runs_exactly_under_memory_guard`, `test_cfg_stays_enforced_under_memory_guard` | output identical through indirect calls into guarded pages; an indirect call into the middle of a guarded function still fast-fails (0xC0000409) after the page was decrypted and evicted |
| 3 long soak | `test_fixture3_*` (opt-in `LETHE_RUN_NATIVE_MEMGUARD_LONG_SOAK=1`) | see report |
| dump probe | `test_dump_resistance.py` | see report |

## 8. Runtime red-team fixes (2026-12-14)

The runtime red team (REDTEAM_RUNTIME findings RR-5, RR-15/16/18/24/28/36/41/50/51)
broke the concurrency and integrity model of §7. What the code does now:

1. **No lock a suspended thread can hold (RR-5).** The `g_lock` critical
   section and the thread-start gate are gone. Transitions are serialised by
   an atomic owner word (thread id, sequence, phase ACQ / FROZEN / THAW) taken
   by compare-exchange. A waiter takes the word over from an owner that the
   program has suspended (suspend count > 0) or that died, once that has
   lasted 15 ms and the owner is not in the FROZEN phase; the successor
   resumes every thread the stalled owner's freeze still held suspended. Keys
   are derived, and the freeze bookkeeping allocated (its own
   `NtAllocateVirtualMemory` reservation, CONTEXT included), before or outside
   the word; nothing in the guard touches the process heap. Because a split's
   scratch (about 90 KiB, locked in the working set) is prepared outside the
   word, threads that fault into one cold section together would each lock
   one and run out of lock quota; a thread waits up to 250 ms for a split
   already in preparation before preparing its own, and a quota failure while
   another split is in flight waits for it instead of failing closed.
2. **Claims.** Each thread inside the guard holds a claim slot (thread id,
   page, a duplicated handle to itself). A second entry on the same thread is
   a fault raised by the guard's own work and fails closed (RR-18). A sweep
   skips claimed pages. A thread leaving the guard drops its claim and then
   re-checks the FROZEN phase, so a thread the freeze could not suspend never
   returns to program code while a page is mid-transition.
3. **The freeze (RR-15, RR-16, RR-50, RR-51).** `NtGetNextThread` with
   `MAXIMUM_ALLOWED` returns every thread the process can open at all, so a
   thread whose DACL denies suspend access (the console control thread, an
   injected thread) is seen instead of skipped. Each is suspended with
   `NtSuspendThread` and its context read. A thread past the start of its exit
   is waited on for 2 ms and retried, then treated as exited. Walks repeat
   until a pass finds nothing new (at most 8), the word enters FROZEN, and the
   walk repeats once more. A thread whose suspend is denied is taken over when
   the process owns it (item 4a). A thread that still could not be suspended
   must be parked in the guard (hold a claim); otherwise the freeze is
   refused. The Toolhelp
   fallback (only when `NtGetNextThread` is missing) checks each thread's
   owning process and treats an empty or self-less snapshot as failure.
4. **A refused freeze is a failure, never a reason to run unfrozen.** A
   decrypting activation or a split retries its freeze for up to 5 s, then the
   process exits with code 13 (fail closed). A sweep simply skips the pass.
   The refusal does not depend on what the unsuspendable thread is doing: its
   `Rip` cannot be read, so the guard cannot tell an idle thread from one
   running guarded code. **Any** thread the process cannot suspend that is
   alive and not parked in the guard -- even one that only calls
   `Sleep(INFINITE)` -- makes the next decrypting activation exit 13 after
   5 s, and while it exists the sweep re-encrypts nothing (idle pages are made
   NOACCESS but stay plaintext). Programs that ran before can therefore stop
   when such a thread exists: a thread injected by an elevated or SYSTEM
   process (security software, for example), or one whose DACL carries an
   OWNER RIGHTS entry that takes away the owner's right to change it. The
   console control thread is not measured. Reproduction: the fixture's
   `idle 2` thread (an OWNER RIGHTS ACE granting only `SYNCHRONIZE`) only
   sleeps; the next call into an untouched code section exits 13 after about
   5.2 s. Pinned by `test_idle_unsuspendable_thread_fails_the_next_activation_closed`
   in `tests/test_memguard_soak_native.py`.
4a. **Taking over the program's own restricted threads.** A thread whose DACL
   denies the process suspension used to count as unsuspendable, so a program
   that only created one (`D:(A;;0x101800;;;WD)`, idle) exited 13 after 5 s.
   When the process owns the thread, the walk's `MAXIMUM_ALLOWED` handle
   carries the owner's `READ_CONTROL | WRITE_DAC`, and `mg_grant_suspend`:
   reads the DACL; sets a copy with one allow ACE in front for the process
   token's user, granting only suspend, get-context, synchronize and limited
   query; duplicates the walk's handle asking for those rights (the kernel
   checks them against the edited DACL); and writes the original DACL back
   at once. A handle keeps the rights it was created with, so the freeze
   proceeds. Everything is ntdll (`NtQuerySecurityObject`,
   `NtSetSecurityObject`, `NtDuplicateObject`, `NtOpenProcessToken`,
   `NtQueryInformationToken`) on the freeze record's buffers, with no process
   heap; the stub gains no import. The DACL is changed for the duration of
   three system calls; a program that inspects its own thread DACL in that
   window would see the extra ACE.
   Measured with the merged stub: the restrictive-DACL idle host exits 42 in
   about 1 s under `--memory-guard`, with eviction and with bind (3 of 3 runs
   each, before: 13 after 5.2 s). The red team's race hosts with DACL readers
   (`r2_u_evict_dacl`, `r2_u_mg_dacl`, `u_evict_dacl`, `u_mg_dacl`) now run to
   completion with 0 bad reads, crashes or hangs in 12 of 12 runs (before:
   exit 13 in every run). DACLs come back byte-identical, including an empty
   DACL and a protected DACL with a deny ACE
   (`tests/test_memguard_thread_grant_native.py`).
5. **ntdll services only while frozen (RR-18).** Protection changes, suspend,
   resume, context reads, waits and handle closes go through ntdll exports
   resolved at install, so a program hook on the kernel32/kernelbase wrappers
   placed in a cold guarded page is not reached from inside the guard.
6. **Keyed page MACs (RR-24).** The CRC-32 page checks are gone. Each page key
   is 64 bytes from HKDF: a Kalypso key and a page MAC key. Every encryption
   uses the page's next generation as its nonce and stores
   `HMAC(page MAC key, "LMGC" || page || gen || ciphertext)[:16]`, checked
   before decrypting; the split-time plaintext baseline is
   `HMAC(per-run key, "LMGP" || page || plaintext)[:16]`, checked after
   decrypting and by the tamper monitor's resident-page check. Tags compare in
   constant time.
7. **Install-time authentication (RR-28).** Every guarded section's stored
   blob is GCM-verified at install (tag only); the decrypt itself stays lazy.
8. **Real idleness.** A soft restore re-stamps the page's last use, so a page
   in use is not softened again until it really idled for the threshold.
9. **The program's own protection (RR-36).** A soft evict holds the page in
   `PG_TRANSITION` while it changes the protection, so a page the guard calls
   ACTIVE is never NOACCESS because of the guard. A fault on a resident page
   that is inaccessible is therefore the program's (a trap, a patch in
   progress) and is passed on to the program's handlers.

Measured with the red-team reproductions (this machine, shared with other
work; timing-sensitive results can shift under load):

| Reproduction | Before | After |
|---|---|---|
| suspend a thread inside the guard, then run cold code (`suspdead`, mg/evict/bind) | 7 of 9 runs hung | 0 of 15 hung, 300 of 300 suspensions survived |
| freeze races: DACL readers, console ctrl thread, thread churn (`race`, `race2`, `ctrlrace`) | bad reads in 9 of 9 runs (ctrl, race2 DACL, race2 churn) | 0 bad reads in 39 runs; DACL and ctrl runs exit 13 (fail closed): an unsuspendable thread outside the guard refuses every freeze, whatever it is doing |
| hook on `VirtualProtect` in a cold page (`hookvp 0`) | hung | completes |
| program's own NOACCESS trap on resident code (`trap`) | mg hung; evict: handler never called | both: handler called, correct result |
| page forge with the CRC fixed (`mg_page_forge.py`, plain and bind+evict) | forged code executed | detected, exit 13 |
| resident-page patch with the CRC fixed (`--active`) | not detected | detected, exit 13 |

Residual limitations (documented, not fixed):

* **RR-17:** the kernel never raises a user exception, so a system call that
  reads a non-resident guarded page (for example `WriteFile` from a code page)
  fails instead of activating it.
* **RR-36 (partial):** a program that makes its own cold page executable with
  `VirtualProtect` executes ciphertext; a hot patch of guarded code fails
  closed (exit 13) at the next check.
* **RR-37:** the suggested fix (no process heap and no guard lock on exit
  paths) is in, but not proven: with `ExitProcess` while other threads are
  inside the guard, the red-team host ran its exit-time TLS callback in 10 of
  10 runs under `--memory-guard` and with binding, and in 99 of 100 runs
  under eviction (1 timeout, not reproduced in the next 90 runs; the machine
  was shared with other work). The pre-fix stub skipped the callback in 3 of
  10 bind runs.
* **RR-38:** activation cost grows with the number of threads; a starved
  low-priority thread can stretch a freeze.
* **RR-39 (partial):** the CONTEXT buffer is no longer on the faulting
  thread's stack, but the handler (HKDF, HMAC, dispatch) still needs a few KiB
  of it; a thread running within that margin of its stack limit overflows only
  when packed. In the red-team host this is one recursion level better than
  before under `--memory-guard` and no better under `--memory-guard-evict`; at
  the limit the packed program now exits 13 instead of raising a stack
  overflow.
* **RR-49:** the guard delays a memory snapshot, it does not prevent a
  targeted read: an outside process can make the guard decrypt every page
  (one remote thread per page, about 70 ms in total), and suspending the
  sweep thread keeps them plaintext. Treat it as anti-snapshot only.
* **Fail-closed scope (owner decision: narrowed).** The program's own
  restricted threads are taken over (item 4a). A thread the process still
  cannot suspend that is outside the guard -- even an idle one -- blocks every
  freeze; the next decrypting activation exits 13 after 5 s (item 4). Threads
  owned by another account (SYSTEM, an elevated injector) stay unsuspendable.
* **Vectored-handler registration window (2026-12-16).** While the program
  registers a FIRST vectored exception or continue handler, that handler heads
  the chain until the guard re-registers ahead of it; a guarded-page fault
  another thread raises in that window is shown to the program's handler
  before the guard resolves it. It can no longer crash the process (§9).

## 9. Application compatibility (2026-12-16)

`docs/MEMGUARD_COMPATIBILITY.md` lists what was checked against real
application behaviour -- program VEHs first and last, vectored continue
handlers, unhandled-exception filters and an in-process crash reporter, SEH,
C++ exceptions, a JIT with dynamic unwind data, early and late threads,
thread pools, fibers, and a long concurrent stress -- with and without
eviction, and what is not covered. It found one bug, fixed in
`stub/src/memguard.c`:

* **Keep-first swap stranded a guarded fault.** The wrapper that keeps the
  guard's handler first registered the program's handler, re-registered the
  guard at the head, then removed the old guard entry. A thread whose guarded
  fault was dispatched in between sat inside the program's handler when the
  old entry went away, walked off the end of the chain, and died with an
  unhandled access violation (2/40 runs under `--memory-guard`, 9/40 under
  eviction, in a program that registers handlers while other threads run
  cold code). The guard is now also registered LAST for the process lifetime,
  and a program FIRST handler's code page is made resident before it is
  registered; 0/40 each after. The fail-closed scope of §8 item 4 is
  unchanged.

## 6. References

- `stub/src/memguard.c` (lines 65-70 — the honest-limit paragraph the sweeper closes).
- `stub/src/stub_hooks.h` — the API surface.
- `docs/MEMGUARD_COMPATIBILITY.md` — application-behaviour coverage (§9).
- `bytecode_pages.c` / `daedalus_paged_vm_test.c` — the authenticated-page lease model
  for VM bytecode (the explicit-fetch-ownership path that already cycles safely).
- README section "Scope & limits" — update when P4 lands.
