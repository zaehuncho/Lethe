# Anti-debug: how DR0-DR3 are read, and which checks are safe to default on

Anti-debug is experimental and off by default (`--anti-debug {on,off}`,
`LETHE_FLAG_ANTIDEBUG` = `0x04`). The code is `stub/src/antidebug.c`; call
sites are `stub/src/pe_loader.c` and `stub/src/stub_main.c`; the runtime
re-checks belong to the tamper monitor (`stub/src/tamperguard.c`).

**What it does not stop (red-team RR-4).** Every check is a documented query,
a PEB byte or a timing measurement. A debugger written with the source clears
`PEB.BeingDebugged` when the process is created, answers the
`NtQueryInformationProcess` debug classes from one breakpoint in ntdll, hides
DR0 from the probe thread and passes all of them; the red team built one in a
few dozen lines. These checks, the tamper monitor included, stop casual
debugging and make a tracer cost a few hours; they are not a barrier to
someone with this repository. Protection of virtualized code against such a
tracer depends on the VM redesign (RT-8), not on anything here.

**What the timing checks no longer stop.** The RDTSC gates and the tamper
monitor's schedule check deliberately give up a detection to avoid a false
positive, and that trade is a documented limit here. A device whose two
adjacent TSC reads already cost more than `RDTSC_UNMEASURABLE` in
`stub/src/antidebug.c` carries no timing signal; the gates do not fire on it
at all. A loaded machine resets the schedule check's starved-window run (it
must be idle for three consecutive windows) and extends the heartbeat deadline
fourfold, so a debugger that also loads every core can starve the monitor
without tripping it. Both are the intended trade -- killing a paying user's
launch is worse than missing one -- but they mean the timing checks are not
evidence on a busy guest.

**What a detection looks like (red-team RR-52).** An EXE that detects a
debugger or tampering exits with code **13** (`LETHE_EXIT_DETECTED`,
`stub/src/stub_hooks.h`), after one `OutputDebugString` line of the form
`Lethe: <source>: debugger or tampering detected, exiting with code 13`. Every
detector -- the start-up battery, the tripwires before the entry point, the
tamper monitor and the memory guard -- now hands off to one function,
`lethe_fail_closed()` in `stub/src/failclosed.c`, which wipes the key
material, reports, tears down the memory guard and terminates. It exists in
one place because the four former exit paths differed: one called
`ExitProcess` (which runs the protected program's DLL detach routines and TLS
callbacks after the program was supposed to be dead), one wiped nothing, and
none shared a guard, so two simultaneous detectors could race and a lifted
call failing on the revoked key could `__fastfail` with `0xC0000409` and
replace the detection's exit code. A protected DLL writes the same line ending
`refusing the DLL load` and fails its load instead: `lethe_fail_closed_dll()`
is the host-safe variant. Exit code 1 still means a loader failure that is not
a detection (a corrupt or mismatched pack).

**What the tamper monitor's integrity check covers (red-team RR-40,
narrowed).** The keyed check covers the stub's own `.text` and its `.rdata`
(the VM opcode tables and other constants), but not the stub's import address
table, which sits inside that `.rdata`. The IAT is written by the Windows
loader, and other software in the process may rewrite it legitimately: some
overlay and capture DLLs, and Windows' compatibility shims, point the main
module's IAT slots at a forwarding function in their own DLL. While the IAT was covered,
such an overlay killed a clean program with code 13. Security products mostly
hook inline, in kernel32, kernelbase or ntdll, which the monitor never covered
and still does not. The detection given up is a redirected IAT slot (for
example `CheckRemoteDebuggerPresent` pointed at a function that lies); patching
the same export inside kernel32 or ntdll gives an attacker the same result at
the same cost and was never detected (RR-4), so covering the slots did not
raise the bar. Two narrower rules were rejected: accepting only slots that
point into a mapped image (`MEM_IMAGE`) stops nothing, because a slot can point
at a "return 0" sequence in any loaded DLL, and it still kills hook libraries
that build their thunks in private memory; covering only the slots the stub's
own checks use keeps the APIs overlays and security tools hook most
(`VirtualProtect`, `CreateThread`, `WaitForSingleObject`, `LoadLibrary`).

How it works: before `antidump_erase_headers()` clears the import directory,
the loader calls `tamperguard_note_stub_imports()`, which records the span of
the stub's IAT from its import descriptors (each `FirstThunk` array through its
zero terminator). The span must form one block (no wider than the slots it
holds plus one qword per DLL), lie inside the read-only section that holds
`__imp_CheckRemoteDebuggerPresent`, and contain that slot; otherwise the
monitor refuses to arm and the packed program does not start (fail closed). The
keyed check then covers `.text` and the parts of that section before and after
the IAT.

Evidence: `tests/test_tamper_monitor_native.py` injects a first-party overlay
DLL 1.5 s after start. It IAT-hooks the stub's `WaitForSingleObject` slot (a
forwarding function in the DLL's image) and inline-hooks
`kernel32!QueryUnbiasedInterruptTime` (a 5-byte `jmp` to a relay page next to
kernel32, as MinHook does), and confirms the monitor calls through both. The
program runs to the end (42). A stub built from the commit before this change
exits 13 with the IAT hook alone and 42 with the inline hook alone. With the
overlay's hooks in place, a CRC-preserving patch of the stub `.text` and a
one-byte patch of `.rdata` outside the IAT are each still detected (13). These
are first-party hooks written for the test. No real overlay, capture tool,
compatibility shim or security product has been run against a protected
program yet; that remains part of the clean-Windows acceptance capture.

## 1. The hardware-breakpoint read

DR0-DR3 are read through a suspended cross-thread probe, never by the thread
under test itself. `GetThreadContext(GetCurrentThread(), ...)` is documented-
invalid: `processthreadsapi.h` says a thread cannot get a valid context for
itself, and the target must be suspended with `SuspendThread` before the
call. Two self-reads (the startup `check_hardware_breakpoints` and
`antidbg_tripwire_hwbp`) were replaced:

- `check_hardware_breakpoints(is_dll)` duplicates a handle to the calling
  thread, registers the probe's start routine as a CFG call target
  (`ad_allow_probe_call_target`, `SetProcessValidCallTargets`), spawns
  `antidbg_hwbp_probe_thread` (an `endbr64` landing pad in
  `cet_wrappers.asm` that tail-jumps to `antidbg_hwbp_probe_thread_impl`),
  and joins it. The probe suspends the caller, reads
  `CONTEXT_DEBUG_REGISTERS`, resumes it, and exits `AD_HWBP_EXIT_SET` only
  when DR0-DR3 are nonzero. Every probe failure reads as "not detected" —
  the module's rule is cannot-read, do-not-false-positive.
- The target is never left suspended: a `ResumeThread` failure terminates
  the process rather than leave a thread this stub suspended.
- DLL mode is excluded: a DLL entry runs under the loader lock, which the
  probe's start routine needs before it can run, so start-and-join would
  deadlock (see "Dynamic-Link Library Best Practices"). No other documented
  way to read the loader thread's debug registers exists, so the check is
  absent rather than approximated.
- The join is unbounded on purpose: the one stall that matters is the probe
  stopping between suspend and resume, and there the caller is itself
  suspended, so a timeout could not fire; anywhere else a timeout would only
  leave a stray thread.

`tests/test_stub_safety_contracts.py` pins the contract: no
`GetThreadContext(GetCurrentThread()` in the translation unit, the probe
suspend/read/resume shape, the CET shim and the DLL exclusion.

## 2. Proposed safe defaults (recommendation only — nothing enabled)

`--anti-debug` stays off by default; this section records which checks are
candidates for a later default-on decision and why. The split is
"documented fact" vs "inference": a check is default-safe only when it can
never fire on a machine where no debugger is attached.

**Default-safe (fire iff a user-mode debugger is attached):**

| Check | Basis |
|---|---|
| `IsDebuggerPresent` (PEB `BeingDebugged`) | Documented API; Windows sets the byte on attach and clears on detach. |
| `CheckRemoteDebuggerPresent` / `NtQIP(ProcessDebugPort)` | Reports the kernel's debug port. The port itself cannot be cleared from user mode, but the answer can: the query runs through ntdll in the debuggee's own address space, so a debugger that breaks on `NtQueryInformationProcess` and returns "no port" defeats it (red-team RR-4). It survives only plugins that zero `BeingDebugged` and nothing more. |
| `NtQIP(ProcessDebugObjectHandle)` | Same debug-object fact with the same caveat; class `0x1E` is undocumented, so keep it a secondary signal, not a sole trigger. |

A default-on profile limited to the first two documented calls has no
"no debugger present" false positive. True positives an end user can still
meet: Visual Studio F5 / WinDbg / x64dbg, `procdump` attach modes, a JIT
debugger via `AeDebug`, and children of a `DEBUG_PROCESS` launcher (debuggee
inheritance). Those deserve a documented bypass story before any default-on.

**Keep opt-in (can fire with no debugger attached):** the per-check
false-positive review against named end-user conditions (VMs, crash
reporting, ETW, shims, overlays, accessibility, Remote Desktop, load,
non-debugger launchers) is `docs/ANTIDEBUG_FALSE_POSITIVES.md`.

| Check | False-positive scenario |
|---|---|
| Hardware breakpoints DR0-DR3 | Per-thread state any handle-holder can arm with no debugger: a program's own data-breakpoint diagnostics, an injected overlay/profiling/security module. Since the false-positive review only a slot DR7 enables counts, and a data watch on the export data of ntdll/kernel32/kernelbase (export address filtering) does not. |
| Instrumentation module names | Name heuristic — legitimate tools share the engines (Dr. Memory, coverage harnesses, automation); an unrelated DLL may carry a listed name. |
| Parent-process image name | Name heuristic. `devenv.exe` ("Start Without Debugging", IDE external tools) is off the list since the false-positive review, and a parent created after the process (a recycled PID) is not matched; a launcher renamed to a listed debugger still trips it. |
| All four timing gates (RDTSC trivial, RDTSC-API, QPC, RDTSC/QPC crosscheck) | Hypervisor RDTSC interception/rescaling, CPU rate caps and power transitions, x64 emulation, VM pause/live migration, an EDR hook single-stepping the measured region. Min-of-N narrows but does not make timing deterministic; the crosscheck now needs three diverging rounds in a row. |

**Removed (red-team RR-42):** checks 2 and 3, `PEB.NtGlobalFlag` heap bits
and heap `Flags`/`ForceFlags`. The loader sets them when a process is
*created* under a debugger and they stay set after that debugger detaches, so
a launcher that starts the program under a debugger and lets go before the
entry point made every protected program exit with no debugger present. They
also fired on Global Flags (`gflags`) and AppVerifier settings, were cleared by
the `_NO_DEBUG_HEAP` environment variable, and read zero on segment-heap
processes; they added nothing over check 1. They are not part of any profile.

The scattered tripwires (`antidbg_tripwire_peb`, `_ntgf`, `_hwbp`, `_rdtsc`)
repeat checks 1, 6, 5 and 10 at separate call sites; they belong to the same
profile as their source checks. `antidbg_tripwire_ntgf` keeps its historical
name but now queries the debug port (check 6), for the same reason checks 2
and 3 were removed.

When a future change does pick defaults, the clean profile is
`IsDebuggerPresent` + `CheckRemoteDebuggerPresent` — checks 1 and 4 of
`antidbg_check()` — leaving the other checks behind a
stronger opt-in flag. `--v1-release` should keep refusing anti-debug until
then.
