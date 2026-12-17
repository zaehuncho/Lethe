# Anti-debug false-positive review

`--anti-debug` is being promoted to an approved opt-in. The bar for that is
not detection strength (the README and `docs/ANTIDEBUG_DESIGN.md` already say
the checks stop casual debugging, not a tracer written with this source); it
is that **no check fires on a legitimate end-user machine**. A false positive
is a paying user's program exiting with code 13 (or a protected DLL refusing
its load) with no debugger attached.

This document lists every check the stub performs when `LETHE_FLAG_ANTIDEBUG`
(`0x04`) is set, and every place its result is consumed, against the
legitimate conditions an end user's machine can be in. Each check gets one
verdict:

- **safe** -- it cannot fire on any condition below; the reasoning is given.
- **fixed** -- it could fire on a condition below; the stub was changed so it
  no longer does, while it still detects what it is documented to detect.
- **residual** -- a remaining case that is not an end-user condition, stated
  so a publisher can decide.

Code: `stub/src/antidebug.c` (checks), `stub/src/pe_loader.c` and
`stub/src/stub_main.c` (start-up call sites), `stub/src/tamperguard.c`
(runtime battery, `--tamper-monitor` only), `stub/src/memguard.c` (witness,
`--memory-guard-bind`), `stub/src/daedalus_vm.c` (VM-entry environment word).
Native evidence: `tests/test_antidebug_false_positives_native.py` (this
review), `tests/test_tamper_monitor_native.py` (debugger true positives and
the detach-at-loader-breakpoint launcher), `tests/test_memguard_soak_native.py`
(`test_anti_debug_clean_launches_never_false_positive`, 100 launches under
parallel load).

## Legitimate conditions considered

| # | Condition | What it changes in the process |
|---|---|---|
| C1 | Hyper-V root (VBS / Windows 11 default), Windows Sandbox, Hyper-V, VMware, VirtualBox, other VMs | `rdtsc` may trap to the hypervisor (six-figure cycle cost), the TSC may be offset or rescaled, the VM can be paused or migrated; the kernel reports a kernel debugger as enabled when Hyper-V is active |
| C2 | Windows Error Reporting and crash dumps (WerFault, Task Manager "Create dump file", other tools that read memory without attaching) | another process opens this one for `PROCESS_VM_READ` and writes a minidump; nothing attaches as a debugger |
| C3 | ETW tracing and sampling profilers (WPR/xperf, Visual Studio CPU Usage, PerfView) | periodic sampling interrupts and stack walks; no debug port, no DLL in the process |
| C4 | Application Verifier, GFlags, app-compat shims (`__COMPAT_LAYER`, Compatibility tab) | `verifier.dll`/`vf*.dll` or `AcLayers.dll` load; kernel32 APIs are hooked (version lies and more); Verifier and GFlags set `NtGlobalFlag` heap-debug bits |
| C5 | Accessibility tools and screen readers (Narrator, NVDA, JAWS, Magnifier) | UI Automation and WinEvent hooks; NVDA/JAWS load helper DLLs into GUI processes |
| C6 | Security products and overlays (EDR/AV, Exploit protection, Steam, Discord, OBS, NVIDIA) | DLLs injected before the entry point; inline hooks on ntdll/kernel32/d3d; Exploit protection's export address filtering watches the export tables of ntdll/kernel32/kernelbase |
| C7 | Remote Desktop | session and display redirection only |
| C8 | Slow or heavily loaded machines, laptops on battery, sleep/resume | preemption at any instruction, long run-queue waits, frequency changes, a suspend between two clock reads |
| C9 | Child of a non-debugger parent (Explorer, cmd, PowerShell, services, scheduled tasks, installers and launchers that exit first, Visual Studio "Start Without Debugging") | the parent image name and the parent PID the process records |

## Start-up battery

`antidbg_check()` runs at the EXE/DLL entry before decryption and again
mid-unpack (step 5b in `pe_loader.c`); the four tripwires repeat single
checks at other points of the unpack. A hit wipes the key and exits 13 (an
EXE) or refuses the load (a DLL).

| Check | What it reads | Verdict |
|---|---|---|
| 1. `PEB.BeingDebugged` (also `antidbg_tripwire_peb`) | the byte Windows sets on debugger attach and clears on detach | **safe** |
| 2-3. `PEB.NtGlobalFlag` heap bits, heap `Flags`/`ForceFlags` | -- | **fixed earlier** (removed, RR-42) |
| 4. `CheckRemoteDebuggerPresent` | the kernel debug port | **safe** |
| 5. Hardware breakpoints DR0-DR3 (also `antidbg_tripwire_hwbp`; EXE only) | the entry thread's debug registers, read by a probe thread | **fixed** (this review) |
| 6. `NtQIP(ProcessDebugPort)` (also `antidbg_tripwire_ntgf`) | the kernel debug port | **safe** |
| 7. `NtQIP(ProcessDebugObjectHandle)` | the kernel debug object | **safe** |
| 8. Instrumentation modules | `frida-agent.dll`, `frida-gadget.dll`, `dynamorio.dll`, `pinvm.dll`, `HookLibraryx64.dll` loaded | **safe** (residual noted) |
| 9. Parent process image name | the creating process's basename | **fixed** (this review; residual noted) |
| 10. RDTSC trivial-op gate (also `antidbg_tripwire_rdtsc`) | min-of-24 cycle cost of one add | **safe** (device floor, fixed earlier) |
| 11. RDTSC around `GetTickCount64` | min-of-12 cycle cost of an API call | **safe** (device floor) |
| 12. QPC wall-clock gate | min-of-5 wall time of 20k adds, limit 50 ms | **safe** |
| 13. RDTSC vs QPC crosscheck | ratio identity of two clocks over two workloads | **fixed** (this review) |
| -- `KdDebuggerEnabled`, `SystemKernelDebuggerInformation` | -- | **fixed earlier** (never added: true under Hyper-V, C1) |
| -- INT3 scan of stub `.text` | -- | **fixed earlier** (removed: MSVC pads with `0xCC`) |

### 1, 4, 6, 7 and the debug-channel reads -- safe

`BeingDebugged`, the debug port and the debug object are set only while a
user-mode debugger is attached (or, for a child created with `DEBUG_PROCESS`,
while its parent's debugger is attached to it -- a real debugger). None of C1
to C9 attaches one: WerFault and Task Manager dump through
`MiniDumpWriteDump` with an open handle (C2); ETW and sampling profilers do
not use the debug API (C3); Verifier and shims hook APIs but do not attach
(C4); overlays, screen readers and security products inject DLLs and hooks,
not a debug port (C5, C6); a hypervisor or a kernel debugger does not touch
the process's debug port (C1); timing and launchers are irrelevant (C7-C9).
The RR-42 launcher that starts a program under a debugger and detaches at the
loader breakpoint leaves none of them set
(`test_detach_at_loader_breakpoint_runs_normally`).

The kernel-debugger queries that DO fire under Hyper-V were never shipped;
the heap-flag checks that fired under Verifier/GFlags and after a detached
launcher were removed (RR-42).

Not false positives but worth a line in support material: a support engineer
who attaches a debugger to a running protected program -- including dump tools
in attach mode such as `procdump -e`, and a postmortem/JIT debugger
registered under `AeDebug` after a crash -- sees exit 13. Task Manager's
"Create dump file" reads memory without attaching and is unaffected.

### 5. Hardware breakpoints -- fixed

**Before.** Any nonzero DR0-DR3 counted. Two legitimate conditions tripped it:

- *A disarmed slot.* An address left in a debug register whose DR7 enable
  bits are clear cannot trigger. On this Windows build a DR0 set with DR7 = 0
  does not reach the probe, but a DR0 left with only DR7's LE bit set (a tool
  that disarms a slot by clearing its L/G bits alone) does, and it read as a
  breakpoint and exited 13.
- *An export-table watch (C6).* Export address filtering protects the export
  tables of ntdll, kernel32 and kernelbase against shellcode that walks them;
  EMET's EAF did it with hardware watches on the export tables of ntdll and
  kernel32 in every thread, and security software that guards the export
  tables can use the same shape. Exploit protection keeps an EAF mitigation that administrators can
  enable per program; whether a given Windows build implements it with debug
  registers or with guard pages is not verified here, so the stub handles the
  debug-register form. With such a watch armed by a non-debugger, the probe
  exited 13.

**Now** (`ad_debug_registers_armed`, used by the start-up probe and the
runtime pool channel alike): a slot counts only when its DR7 local or global
enable bit is set, and a data watch (R/W = write or read/write) whose address
lies inside the export data directory of ntdll, kernel32 or kernelbase does
not count. The verdict is taken after the target thread is resumed, because
the module lookup may take a loader lock the suspended thread holds.

**Still detected:** every enabled execute breakpoint, wherever it points
(including on ntdll code), and every enabled data watch on the protected
program or anywhere outside those three export tables. Native controls:
`test_armed_breakpoints_are_still_detected`.

**Residual.** A program that arms hardware breakpoints on its own main thread
(an in-house watchpoint diagnostic) trips the runtime pool channel under
`--tamper-monitor`; the start-up probe runs before any program code, so it
cannot. A non-debugger tool that arms an execute breakpoint on the entry
thread is indistinguishable from a debugger and still exits 13; none of the
products named under C6 is known to do that (they hook inline).

### 8. Instrumentation modules -- safe (residual)

The match is an exact module basename through `GetModuleHandleA`. The listed
names are the agents of Frida, DynamoRIO and Intel Pin and ScyllaHide's hook
library; they are present only when someone deliberately instruments the
process. Overlays (`GameOverlayRenderer64.dll`, `DiscordHook64.dll`,
`graphics-hook64.dll`, NVIDIA's capture modules), screen-reader helpers
(`nvdaHelperRemote.dll`), Verifier (`verifier.dll`, `vf*.dll`), shims
(`AcLayers.dll`) and EDR modules carry other names. A benign DLL injected
before the entry point runs normally, and the same bytes named `dynamorio.dll`
still exit 13 (`test_injected_benign_dll_runs_normally`).

**Residual:** a developer who runs the protected build under Dr. Memory,
DrCov or Intel SDE/Inspector (DynamoRIO/Pin based) gets exit 13. That is
instrumentation, which the check exists to report; developers profile the
unprotected build.

### 9. Parent process image name -- fixed (residual)

**Before.** The list included `devenv.exe`, and the parent PID was trusted
blindly.

- *Visual Studio "Start Without Debugging" (Ctrl+F5) and external tools
  (C9).* They make `devenv.exe` the parent of a program no debugger is
  attached to; every protected program started that way exited 13
  (`test_launcher_named_devenv_runs_normally` failed on the old stub). When
  Visual Studio does debug, its debugger attaches and checks 1, 4, 6 and 7
  see it, so the name added nothing. `devenv.exe` is off the list (and its
  encrypted string is gone from `daedalus_str_data.h`).
- *A reused parent PID (C9).* The recorded parent PID is the creator's ID at
  creation time. Installers, updaters and game launchers often exit right
  after starting the program; Windows then reuses the ID, and if the process
  that receives it is named like a debugger the program was matched against
  a stranger. The stub now compares creation times
  (`ad_process_created_before_self`): a "parent" created after this process
  cannot be its parent and is not matched.

**Still detected:** a program launched by `x64dbg.exe`, `x32dbg.exe`,
`x96dbg.exe`, `ollydbg.exe`, `windbg.exe`, `ida.exe` or `ida64.exe` that is
still running (`test_launcher_named_like_a_debugger_is_still_detected`).

**Residual:** an unrelated launcher deliberately named like one of those
debuggers trips it. No end-user launcher carries those names.

### 10-12. Timing gates -- safe

All three take the **minimum** over several short windows, so to fire, every
window must be slow. A preemption, an interrupt, an ETW sampling interrupt, a
VM exit or a sleep inflates one window; it cannot inflate all of them (C3,
C8). The RDTSC gates (10, 11 and the tripwire) compare against a measured
device floor (two adjacent TSC reads) and do not fire at all on a device whose
floor exceeds `RDTSC_UNMEASURABLE`, which is what a hypervisor that traps
`rdtsc` looks like (C1). The QPC gate's 50 ms limit is three orders of
magnitude above the ~30 us workload on real hardware; x64 emulation on Arm and
full-system emulators stay far under it. Shims and hooks on `GetTickCount64`
(C4, C6) add nanoseconds, not the 500k-cycle limit.

Native evidence: twenty launches per variant with every logical CPU
oversubscribed twice at equal priority, and three launches at below-normal
priority while every CPU is busy at normal priority (the program then runs
only in starvation-boost slices) -- all exit 42.

### 13. RDTSC vs QPC crosscheck -- fixed

**Before.** One pair of measurements decided the verdict. The QPC reads
bracket the TSC reads, so a context switch, a VM pause, a sleep/resume (C1,
C8) or a TSC read on a core whose counter lags after a migration that lands
*between* the two clocks' reads skews that pair by an arbitrary amount on an
honest clock. A long enough stall also overflowed the 64-bit cross products,
and a backwards TSC interval wrapped to a huge value. The probability per
launch is small but nonzero on a loaded machine and needs only one bad
interleaving.

**Now** the check fires only when `XCHK_ROUNDS` (3) consecutive rounds all
diverge past 4x; an agreeing or unjudgeable round ends it with "clean". A
backwards or zero interval is unjudgeable. The cross products are compared in
128 bits.

**Still detected:** a clock hooked or virtualized to defeat timing gates
(constant or clamped delta, one spoofed source) breaks the ratio identity on
every round, not just one.

## Runtime consumers

| Consumer | Reads | Verdict |
|---|---|---|
| Tamper-monitor battery (`antidbg_run_runtime_battery_with_pool`, `--tamper-monitor`) | `CheckRemoteDebuggerPresent`; debug port/object/flags agreement; RDTSC gate 10; DR0-DR3 of the entry thread through the pool | **safe** / **fixed** (DRs as check 5) |
| ntdll syscall-stub shape | prologue bytes of `NtQueryInformationProcess`/`Thread` | **safe**: EDRs hook these on clean machines (C6), so it adds suspicion weight 0 and never decides |
| VM-entry environment word (`antidbg_env_word`) | `BeingDebugged`, debug-channel agreement, monitor heartbeat and suspicion | **safe**: the anti-debug channels are debugger-only; the heartbeat channel is behind the monitor's load-tolerant gate |
| Memory-guard bind witness (`--memory-guard-bind` with `--anti-debug`) | `BeingDebugged` and the debug port, at install and on every page operation | **safe**: both change only on debugger attach/detach |

The debug-channel agreement reads three classes. `ProcessDebugFlags` is
sticky after a debugger that *created* the process detaches, so it only
corroborates: it votes "debugged" only when the port or the object does
too, and never creates a disagreement alone. The port and the object are set
only by an attached debugger, so a disagreement needs a debugger mid-attach,
mid-detach or a spoofed answer.

The memory-guard witness changes when a debugger attaches after start, by
design (RR-41). The support note under checks 1-7 applies: attaching any
debugger, including a JIT debugger after a crash, ends the program with 13.

The ntdll shape, the environment word and the memory-guard witness do not
read debug registers, module names, parent names or timing, so the fixes
above do not change them.

## Conditions by verdict

| Condition | Checks that could react | Result | Evidence |
|---|---|---|---|
| C1 Hyper-V root / VBS | timing (trap cost), kernel-debugger queries | safe (floor; queries never shipped) | every native test runs on a VBS host (HypervisorPresent = true) |
| C1 Windows Sandbox, VMware, VirtualBox | timing gates, crosscheck | safe / fixed (13) | analysis; Sandbox capture is the maintainer's (`docs/RELEASE_SCAN_RUNBOOK.md`) -- the native file runs there unchanged, elevated, which also enables the ETW tests |
| C2 WER and crash dumps | none (no attach) | safe | `test_after_another_process_crashed_runs_normally` (crash of another process; dbghelp dump of another process during start-up) |
| C3 ETW tracing, sampling profilers | timing (interrupts) | safe | `test_under_etw_trace_session_runs_normally`, `test_under_wpr_cpu_sampling_runs_normally` (elevated only; skipped on a standard user) |
| C4 Verifier, GFlags | heap flags | fixed earlier (removed) | RR-42 |
| C4 app-compat shims | hooked kernel32 APIs | safe | `test_app_compat_shim_layer_runs_normally` (RunAsInvoker, HighDpiAware, Win7RTM, WinXPSP3, DisableThemes) |
| C5 accessibility tools | module names | safe | analysis; injected-DLL test covers the mechanism |
| C6 overlays, injected modules | module names | safe | `test_injected_benign_dll_runs_normally` (with a positive control) |
| C6 export address filtering | hardware breakpoints | fixed | `test_export_table_data_watch_runs_normally` (ntdll, kernel32, kernelbase) |
| C6 leftover disarmed debug register | hardware breakpoints | fixed | `test_disarmed_debug_register_runs_normally` |
| C6 EDR hooks on ntdll | stub shape | safe (weight 0) | analysis |
| C7 Remote Desktop | none | safe | analysis |
| C8 heavy load, starvation | timing gates, crosscheck | safe / fixed (13) | `test_heavy_cpu_load_runs_normally`, `test_starved_low_priority_launch_runs_normally`, memguard soak |
| C8 sleep/resume mid-check | crosscheck | fixed | analysis (one round cannot decide any more) |
| C9 cmd, PowerShell | parent name | safe | `test_launched_by_cmd_runs_normally`, `test_launched_by_powershell_runs_normally` |
| C9 Explorer | parent name | safe | `test_launcher_named_like_the_shell_runs_normally` |
| C9 Visual Studio Start Without Debugging | parent name | fixed | `test_launcher_named_devenv_runs_normally` |
| C9 launcher that exits first | parent PID reuse | fixed | `test_child_of_an_exited_launcher_runs_normally` |
| C9 scheduled task | parent name/access | safe | `test_launched_by_a_scheduled_task_runs_normally` (opt-in: `LETHE_ANTIDEBUG_FP_SCHTASKS=1`, it creates and deletes a per-user task) |
| C9 service | parent name | safe | analysis: the parent is `services.exe`, which is not on the list (an unopenable parent is no match either) |
| debugger launcher that detaches at the loader breakpoint | heap flags, debug flags | fixed earlier | `test_detach_at_loader_breakpoint_runs_normally` |

## What did not change

- No check was added and none was strengthened; the only behavioural changes
  are the three fixes above, each of which removes positives.
- Nothing evades or disables a security product: the export-table exclusion
  stops the stub from *reacting* to a mitigation, it does not touch the
  mitigation.
- The RR-4 limit stands: a tracer that clears `BeingDebugged` at creation,
  answers the debug-port queries from an ntdll breakpoint and hides DR0 from
  the probe passes every check.

## Running the native proofs

```
set LETHE_NATIVE_STUB_PATH=<worktree>\stub\build\Release\lethe_stub_x64.dll
set LETHE_NATIVE_SAMPLE_EXE=<repo>\tests\build\sample_exe.exe
python -m pytest -q -p no:faulthandler -p no:cacheprovider tests/test_antidebug_false_positives_native.py
```

`LETHE_ANTIDEBUG_FP_RUNS` sets launches per condition (default 5; the load
tests use at least 10). The two load tests take about five minutes on a
16-thread machine. On the stub before this review (d402c26) the devenv,
disarmed-DR and three export-watch tests fail with exit 13 and every other
test that ran passes (the load, ETW and scheduled-task tests were not
repeated on it).
