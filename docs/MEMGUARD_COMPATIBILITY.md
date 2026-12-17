# Memory guard -- application compatibility (2026-12-16)

**Scope:** `--memory-guard` and `--memory-guard --memory-guard-evict` (EXE only).
`--memory-guard-bind` is not covered here; it graduates with anti-debug.
**Status:** evidence from one development machine only (below). A gate row
moves to proven only with clean-Windows (Windows Sandbox) capture evidence.

The design and the concurrency model are in `docs/MEMGUARD_CYCLING_DESIGN.md`
(§7, §8). This document records which real-application behaviours have been
checked against the guard, how, and what is still not covered.

## 1. Method

`tests/memguard_compat_fixture.py` generates and builds (CMake + Visual Studio
2022 x64, static CRT, C++ `/EHsc`, `/guard:cf-`) a first-party console program
that behaves the way real applications do around the guard's machinery.
`tests/test_memguard_compat_native.py` packs it twice -- `--memory-guard`, and
`--memory-guard --memory-guard-evict` with the sweep running every ~100 ms
(soft-evict after 300 ms idle, re-encrypt about 100 ms later) -- and requires
**exactly** the unpacked program's output: every result, every handler
counter, every exit code.

* Every handler, filter, callback, fiber and thread procedure lives in its own
  executable section (`#pragma code_seg`), so the first time it runs its page
  is still encrypted and `PAGE_NOACCESS`: the guard has to activate it from
  inside exception dispatch, the unhandled-exception filter, the thread pool,
  a fiber switch or a TLS callback.
* 64 generated functions of about one page each give the sweep many pages to
  re-arm and the workloads many pages to fault back in.
* Each scenario runs twice in one process with a 700 ms idle gap, so under
  eviction the second pass faults re-armed pages back in from inside the same
  handlers.
* Handler counters (`counter K` in the fixture protocol) count access
  violations on an address inside the program image that reached a program
  handler. They are 0 unprotected and must stay 0 packed: a guarded-page fault
  must never be visible to program code (one documented exception, §4).

Run it (about 3.5 minutes on the development machine):

```
set LETHE_RUN_NATIVE_MEMGUARD_COMPAT=1
set LETHE_NATIVE_STUB_PATH=<worktree>\stub\build\Release\lethe_stub_x64.dll
python -m pytest -q -p no:faulthandler -p no:cacheprovider tests/test_memguard_compat_native.py
```

Without the gate the native tests skip; `test_fixture_source_is_complete`
always runs. `LETHE_MEMGUARD_COMPAT_STRESS_ITERS` sets the stress length
(default 12000 iterations per thread, 8 threads, two passes).

**Sweep interval in tests.** Since marker variance, the stub reads its
interval override from an environment variable whose *name is drawn per pack*
(`Variance.env_name`); `LETHE_MEMGUARD_IDLE_MS` is only the source
placeholder and has no effect on a packed program. The compatibility tests
pack with a known `Variance` and set that name. (The older soak tests in
`tests/test_memguard_soak_native.py` still set `LETHE_MEMGUARD_IDLE_MS`, so
they run at the default 1 s interval.)

## 2. Covered

| Behaviour | Scenario | guard | evict |
|---|---|---|---|
| Program VEH registered FIRST repairs its own read faults (lazy commit: NOACCESS page -> RW, CONTINUE_EXECUTION); a VEH registered LAST repairs write faults on read-only pages and claims PAGE_GUARD hits; a vectored CONTINUE handler counts the resumptions; 1 and 6 threads | `veh` | identical | identical |
| A thread registers and removes a FIRST VEH and a FIRST VCH in a tight loop while 6 threads run cold code, C++ throws and SEH faults | `vehchurn` | identical (was: crash, §3) | identical (was: crash, §3) |
| `SetUnhandledExceptionFilter` filter repairs faults on worker threads that have no handler of their own | `uef` | identical | identical |
| Crash reporter: top-level filter reads the faulting instruction bytes, optionally writes an in-process minidump (`MiniDumpWriteDump`, `MiniDumpNormal`), returns EXECUTE_HANDLER; crash on the main thread, or on a worker while 4 threads run guarded code | `crash 0..3` | same report line, same dump result, same exit code (0xC0000005), 3 runs each | same |
| SEH: `__try/__except` around an access violation and `RaiseException`, `__finally` run by the unwind, an `__except` filter returning EXCEPTION_CONTINUE_EXECUTION after repairing the page; filters and handlers in separate cold sections | `seh` | identical | identical |
| C++: throw across frames in three sections, `throw;` rethrow, RAII destructors during unwind, `std::exception_ptr` capture and rethrow; 1 and 6 threads | `cxx` | identical | identical |
| JIT: VirtualAlloc RW, write code, flip to RX, execute; `RtlAddFunctionTable` unwind data, and an exception raised in guarded code unwinding *through* the JIT frame to an `__except`; W^X re-patch (RX -> RW -> RX); free | `jit` | identical | identical |
| Threads created early: from a C++ static initialiser and from the program's own TLS callback (`DLL_PROCESS_ATTACH`, before the CRT is initialised); the TLS callback runs guarded code for every thread attach | `threads` (`early`) | identical | identical |
| Threads created late: `CreateThread`, `_beginthreadex`, `CREATE_SUSPENDED` then resumed, `ExitThread` called from a guarded page | `threads` (`late`) | identical | identical |
| Thread pool: `TrySubmitThreadpoolCallback`, `CreateThreadpoolWork` + `SubmitThreadpoolWork`, `QueueUserWorkItem` callbacks in a cold section | `threads` (`pool`) | identical | identical |
| Fibers: `ConvertThreadToFiber`, 4 fibers round-robin per thread on 1 and 4 threads, C++ and SEH exceptions inside fibers, FLS callbacks run by `DeleteFiber` | `fiber` | identical | identical |
| Long concurrent run: 8 threads x 12000 iterations x 2 passes mixing all of the above plus thread create/join churn and thread-pool round trips | `stress` | identical, about 34 s; no readable code page ever left residency (checked after pass 1, after idle and after pass 2) | identical, about 34 s; pass 1 left 44-87 code pages readable, 1.5 s idle re-armed all but 4, and pass 2 faulted every re-armed page back in (5 runs; the test requires at least one, checked at fixed points). Sampled every 250 ms while the threads ran, readable pages swung between 62 and 106 and 19-44 pages came back after being re-armed (reported, only required to be non-zero) |

Development machine: AMD Ryzen 7 5800X, Windows 11 build 26300, Visual
Studio 2022 (MSVC v143), stub built from this branch. Full module: 27 passed.

## 3. Bug found and fixed: keep-first swap stranded a guarded fault

The loader routes the program's `AddVectoredExceptionHandler` /
`AddVectoredContinueHandler` (static import and `GetProcAddress` result)
through a wrapper that registers the program's handler and then re-registers
the guard ahead of it, removing the guard's old entry. Between those two
steps the program's new handler heads the chain. A thread whose guarded-page
fault was dispatched in that window called the program's handler first; when
the swap then removed the old guard entry, that thread's walk ended after the
program's handler without reaching the guard, and the guarded fault became an
unhandled access violation (0xC0000005). `vehchurn` crashed in 2 of 40
(`--memory-guard`) and 9 of 40 (`--memory-guard-evict`) runs.

Fix (`stub/src/memguard.c`):

1. The guard's handler is also registered **last**, once, for the process
   lifetime (`ctx->veh_last`; removed on every install rollback and at
   shutdown). A dispatch the swap leaves behind the new head entry still
   reaches the guard.
2. Before a program FIRST exception or continue handler is registered, its
   code page is made resident through the guard's own fault path (as an
   execute fault: claims, freeze, fail-closed unchanged) and its idle clock
   restarted (`mg_make_handler_resident`). Calling it in the window cannot
   fault on its own encrypted page and recurse through itself until the
   window closes.

After: 0 of 40 runs crash in each mode, 0 of 30 more under eviction at
100 ms. Regression tests: the `vehchurn` scenario (native) and
`test_keep_first_swap_cannot_strand_a_guarded_fault` (source contract, always
runs).

## 4. Residual, documented

* **Registration window.** While a program registers a FIRST vectored
  exception or continue handler, its handler heads the chain until the guard
  re-registers ahead of it (a few microseconds). A guarded-page fault another
  thread raises in that window is shown to the program's handler before the
  guard resolves it. A handler that returns EXCEPTION_CONTINUE_SEARCH for
  faults it does not recognise (the normal contract) changes nothing; one that
  claims every access violation could mis-handle it. `vehchurn`, which
  registers in a tight loop while 6 threads fault, shows the churn handler
  1 to 29 such faults per run (8 runs); a program that registers once at startup is
  not exposed. Closing it fully would need every other thread stopped inside
  ntdll's handler-list lock, which risks deadlock; not done.
* **Handlers registered by other modules.** Only the protected image's own
  imports and its `GetProcAddress` results are filtered. A DLL that registers
  a FIRST vectored handler through its own imports stays ahead of the guard
  and is shown every guarded-page fault first (unchanged by this work).
* The fail-closed freeze scope of `MEMGUARD_CYCLING_DESIGN.md` §8 item 4 is
  unchanged: a thread the process cannot suspend that is outside the guard
  makes the next decrypting activation exit 13 after 5 s.

## 5. Not covered

* Other runtimes: .NET/CLR, JVM, Go (no toolchain), Node/V8 under eviction,
  Chromium/Electron sandboxes; Rust std is covered by
  `test_memguard_soak_native.py`.
* Out-of-process crash reporters (Crashpad, WER LocalDumps, procdump) and
  minidumps that include code memory (`MiniDumpWithCodeSegs`,
  `MiniDumpWithFullMemory`): a non-resident guarded page is NOACCESS and
  `ReadProcessMemory` fails on it, so such dumps lack those code bytes. Only an
  in-process `MiniDumpNormal` is covered.
* Kernel reads of guarded pages (RR-17), programs changing the protection of
  or patching their own code (RR-36), self-modifying or self-hashing code.
* Fiber switches from inside an exception handler; user-mode scheduling.
* This fixture with CET shadow stacks forced on or with `/guard:cf` (both are
  covered for the soak fixture in `test_memguard_soak_native.py`), and with a
  fixed image base (ASLR build only).
* Other Windows builds, other CPUs, a clean VM / Windows Sandbox. The release
  gate needs that capture; nothing here is clean-machine evidence.
