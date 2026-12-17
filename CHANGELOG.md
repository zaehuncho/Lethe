# Changelog

All notable changes to Lethe are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-17

### Changed
- **DLL packing is a release path, on par with EXE packing.** The v1 profile
  (`--v1-release`, gate `--scope v1`) now covers unmanaged x64 EXEs and DLLs
  with the experimental options off; `--scope v1` replaces `--scope v1-exe`
  and a promoted stub records `production_scope: "v1"`. DLL packing needs no
  acknowledgment: `--enable-experimental-dll` is accepted and ignored for one
  release, and `LETHE_ENABLE_EXPERIMENTAL_DLL` is no longer read. The v1 gate
  requires the DLL corpus rows and a clean-Windows capture of a packed DLL
  (`vm_matrix_run.ps1 -DllHost`, `--dll-vm-matrix`,
  `--release-dll-artifact`) next to the EXE's. `roundtrip.ps1` and
  `production_corpus.ps1` take `-V1` (packs every EXE and DLL with
  `--v1-release`) in place of `-ExeOnly`. The VM, memory guard, anti-debug
  and server shard stay experimental in both modes (see the next entry for
  what 1.0.0 promotes).
- **Experimental features have a promotion path.** Promotion means approved
  opt-in: a promoted option is allowed in `--v1-release` builds but stays off
  unless the publisher asks for it. **All five runtime-hardening options are
  promoted for 1.0.0**: `--anti-debug`, `--memory-guard` (with
  `--memory-guard-evict` or `--memory-guard-bind`), `--tamper-monitor` and
  `--process-hardening` are allowed with `--v1-release`. Each was proved by its
  own Windows Sandbox capture of a `--v1-release` pack plus its native corpus
  checks. **Selected-function virtualization is promoted too**, for the
  functions the lifter accepts: `--v1-release` allows `--virtualize-function`
  and `--selection-args` in the default block format, always verifies every
  selected function at pack time, and uses the bundled stub unless
  `--stub-path` names another; it needs no experimental acknowledgment there.
  `--virtualize-paged`, `--virtualize-all` and `--skip-lift-verification`
  stay outside v1. The lifter and Unicorn install with the new `virtualize`
  dependency group (`uv sync --frozen --no-dev --group virtualize`).
  **`--strict-dll-search`, `--virtualize-paged`, `--virtualize-all` and
  compile-time LLVM obfuscation are promoted as well**, each with its own
  gate row (`hardening.strict_dll_search`, `virtualization.paged_format`,
  `virtualization.whole_program`, `obfuscation.compile_time`), native corpus
  lanes and Sandbox capture. Paged and whole-program packs set new PackInfo
  build-record bits (`FLAG_DVM_PAGED_FORMAT` 0x4000,
  `FLAG_DVM_WHOLE_PROGRAM` 0x8000; the stub accepts them only with
  `FLAG_PAGED_DVM`) so the gate can tell the variants apart from the packed
  file. Obfuscation leaves no mark in a packed file: its lane builds
  `obfuscation/tests/release_fixture.cpp` plain and obfuscated with
  `tools/obfuscation_fixture.py` and checks both, and the capture packs that
  checked build (`vm_matrix_capture_all.ps1 -ObfuscatedInput
  -ObfuscationRecord`). `--llvm-obf-*` hints are accepted with
  `--v1-release`. Only the server shard stays experimental.
  - The gate row `hardening.runtime_layers` is split into
    `hardening.anti_debug`, `hardening.memory_guard` (with eviction),
    `hardening.memory_guard_bind`, `hardening.tamper_monitor` and
    `hardening.process_hardening`. A row is proven only when its native corpus
    checks pass and its own clean-VM matrix
    (`release-evidence/vm_matrix_feature_<suffix>.json`) validates for the
    packed EXE named by `--release-feature-artifact ROW=PATH`, whose flags must
    carry the feature (new `--feature-vm-matrix-dir`). Bind is promoted only
    with or after anti-debug and the memory guard.
  - Promoting a row is one reviewed change: add it to
    `packer/container.V1_PROMOTED_ROWS` and remove it from
    `tools/production_gate.V1_EXCLUDED_FEATURES`. `tests/test_v1_promotion.py`
    keeps the two consistent, and the gate refuses to run when they disagree.
  - `tests/production_corpus.ps1` adds per-feature hardening lanes
    (`<kind>.hardening.<feature>.pack/.runtime`); with `-V1` it runs only the
    promoted rows' lanes.
  - Capture: `vm_matrix_run.ps1 -Feature hardening.<suffix>` records the row in
    the evidence, and `vm_matrix_validate.py --expected-feature` refuses
    evidence for another feature or none. The new `vm_matrix_capture_all.ps1`
    captures the release EXE, the release DLL and all five features in one
    Windows Sandbox session; `-Pack` builds the per-feature EXEs and records
    their flags and hashes in `features.json`.
- **Pack-time lift verification (1.1).** Every function a pack virtualizes is
  run as original x64 and as lifted bytecode from deterministic generated
  states (`lifter/lift_verify.py`). A divergence, or a function for which no
  state could be compared, refuses the pack before materialization
  (`lift_verification_failed`). The pack writes a coverage report naming the
  instruction forms the states did not exercise. Flags the last instruction
  left architecturally undefined (after `BSR`, `MUL` and the like) are not
  compared; the application corpus caught that false refusal. The x64 reference engine is
  Unicorn, a GPL-2.0 development dependency Lethe never ships: by default
  verification runs when it is installed and the pack report says whether it
  ran. `--require-lift-verification` makes it mandatory,
  `--skip-lift-verification` turns it off with a warning, and a v1 release
  build always requires it.
- `--tamper-monitor` no longer covers the stub's import address table (RR-40,
  narrowed). Overlay and capture DLLs and Windows compatibility shims point the
  main module's IAT slots at forwarding functions in their own DLL, which made
  a clean program exit 13. Covering the slots only caught a redirected import,
  which an attacker gets at the same cost by patching the export itself, which
  the monitor never covered. The stub's `.text` and the rest of its `.rdata`
  stay under the keyed check; a malformed or misplaced IAT span makes the
  monitor refuse to arm. Real third-party overlays, shims and security
  products have not been tested yet.
- `--process-hardening` keeps the application folder in the default DLL
  search (RR-14, decided; `docs/PROCESS_HARDENING.md`) and prints a note at
  pack time saying so. New experimental `--strict-dll-search` (requires
  `--process-hardening`, EXE only, PackInfo flag `0x2000`): once the program's
  imports are loaded, a later bare-name `LoadLibrary` of a system DLL name binds
  System32. The program's own not-yet-loaded DLLs then need an explicit
  `LoadLibraryEx` search flag or a full path, and delay-loaded app-folder DLLs
  fail. Neither mode covers the static imports of the program's own app-folder
  DLLs; `/DEPENDENTLOADFLAG:0x800` does. Not part of `--v1-release`.

### Fixed
- Stub provenance works in SHA-256 Git repositories. Commit ids of 64 hex
  digits are accepted wherever a commit is checked, and the digest of the
  stub's native sources is computed from SHA-1 blob ids derived from the file
  content, so a SHA-256 checkout of the same sources gives the same digest as
  the development repository that promoted the stub.
- Tamper monitor: the protected program's TLS callbacks saw a thread attach
  for a thread the stub created. The monitor reads hardware breakpoints on a
  private one-thread pool, which Windows creates asynchronously; under CPU load
  it arrived after the program's TLS callbacks were live (the sample EXE's TLS
  check failed 74 of 80 loaded runs). The stub now waits for the pool worker
  before the program's TLS goes live and hides it from the program's thread
  callbacks, like the monitor's own worker (0 of 80;
  `tests/test_tamper_monitor_tls_native.py`).
- Memory guard: a crash when the protected program registers a FIRST vectored
  exception or continue handler while other threads run code that is not yet
  resident (2 of 40 runs with `--memory-guard`, 9 of 40 with eviction; now 0
  of 40 each). The guard also stays registered as the LAST vectored handler
  and makes a program FIRST handler's code page resident before registering
  it. A FIRST handler can still be shown one guarded-page fault in the
  microsecond window before the guard re-registers in front of it; it no
  longer crashes the process. New opt-in suite
  `tests/test_memguard_compat_native.py` (`LETHE_RUN_NATIVE_MEMGUARD_COMPAT=1`):
  program VEHs, handler churn, unhandled-exception filters, an in-process
  crash reporter with a minidump, SEH, C++ exceptions, a JIT with dynamic unwind
  data, early and late threads, the thread pool, fibers and a concurrent
  stress give exactly the unprotected results (`docs/MEMGUARD_COMPATIBILITY.md`).
- `--anti-debug`: three false positives removed after a review of every check
  (`docs/ANTIDEBUG_FALSE_POSITIVES.md`, new native suite
  `tests/test_antidebug_false_positives_native.py`). Only a debug-register slot
  that DR7 enables counts, and a data watch on the export data of ntdll,
  kernel32 or kernelbase (the export-address-filtering mitigation's shape) is
  ignored. `devenv.exe` is no longer a debugger parent, so Visual Studio's
  "Start Without Debugging" runs, and a parent created after the program (a
  reused process ID) is ignored. The RDTSC/QPC crosscheck fires only when
  three rounds in a row disagree.
- Leak audit (red-team R3-S-3 in the static pass): an overlay kept unchanged
  is reported however short or plain it is, and copied header fields that
  differ from the toolchain defaults (image version, Win32VersionValue, OS
  and subsystem version, stack and heap sizes) are reported as metadata.
- Documentation no longer overstates what dumping and static reading cost
  (red-team pass 3): a launch-bound build protects the file, not a licensed
  run, and one dump of a memory-guard or VM build gives the master key and a
  copy that runs with no server (README "Scope and limits", threat model
  §7a); the VM's per-build opcode shuffle and operand masks vary the format
  but are read back from the file (VM_REDESIGN Decision 4,
  VM_STAGE5_VERIFICATION, the generator docstrings).
- Shard server (red-team R3-S):
  - A device that deregisters frees its slot, but a new device on other
    hardware taking it now spends the license's yearly migration budget;
    before, deregister then register moved a single seat between any number
    of machines with no token (R3-S-2). Re-registering on the same hardware
    stays free.
  - The built-in `serve` gives each connection 10 s and serves at most 256
    at once; idle or slow connections held a thread each, without bound
    (R3-S-3).
  - `verify` charges and audits a license only for a signed envelope
    (R3-S-6), and a refused `issue` that has not proven its license is
    audited without it (R3-S-7).
  - MCP: `lethe_select` no longer writes files through abbreviated options
    or a dash-led path, and `extra_args` may not hold `--` (R3-S-5, -8).
- An EXE's export table does not survive packing (it lies in encrypted
  section data, and a header entry pointing at it would give scanners a
  garbage table), so plugins linked against the host EXE, GPU drivers
  reading `NvOptimusEnablement` and N-API addons lost their symbols with no
  word in the output. The pack now prints a warning with the input's export
  count, in text and in `--json` `warnings` (red-team R3-C-2).
- Packing a signed input drops its Authenticode signature (documented);
  the pack now says so in a warning, in text and in `--json` `warnings`
  (red-team R3-C-12).
- `--virtualize-all` failed on its own generated tail-exit approval when a
  selected function is split into fragments and the tail call sits in a
  later fragment ("tail-exit instruction RVA must lie inside its selected
  function"); approvals are now checked against every range of the
  function, and `t_misc_md`, `t_fixed_md`, `t_laano_md` and `t_nohe_md` now
  pack and run like the originals (red-team R3-C-9).
- Refusals are one line with a stable `--json` error code and a remedy
  (red-team R3-C-9): the extended DLL characteristic 0x80 is named
  (`IMAGE_DLLCHARACTERISTICS_EX_HOTPATCH_COMPATIBLE`, relink without
  `/HOTPATCHCOMPATIBLE`; every System32 tool) with code
  `unsupported_extended_dll_characteristics`; a TLS template over 4 KiB
  (`tls_template_too_large`) says to move large thread-local buffers to the
  heap; an unacknowledged coverage gap (`virtualization_coverage_gap`) lists
  the `--virtualization-gap` flags to add; a Guard CF/XFG preservation
  blocker (`virtualization_cfg_preservation_blocked`) names the functions to
  leave native.
- A packed program whose import DLL is missing (or lacks an imported
  function) exited 1 silently; it now exits with the status the Windows
  loader uses for the original program: 0xC0000135 (DLL not found),
  0xC0000139 / 0xC0000138 (procedure / ordinal not found), 0xC0000142 or
  0xC000007B (red-team R3-FUZZ-11). The stub does not name the DLL, since
  the import table is not left readable in the output.
- Pack boundary (red-team R3-FUZZ-8, -9, -10): an input shorter than its
  headers is refused as "not a PE file" instead of `struct.error`; messages
  name the user's input instead of the private `.source` snapshot, and clean
  refusals no longer carry a traceback tail into `--json`'s `error.detail`.
  Input and output paths outside the ANSI code page pack (LIEF is handed
  bytes, for the stub as well), and a failed pack removes the output folders
  it created. Output paths that end in a separator (the EXE was written as a
  file named like the folder), name an alternate data stream (two stray
  empty files were left), resolve to the stub DLL (it was overwritten), or
  are an existing folder (raw `PermissionError`) are refused up front.
- Resources (red-team R3-FUZZ-3): the payload decided "never encrypt" by
  the name `.rsrc` while the analyzer and assembler found the resource
  section by the RESOURCE directory, so a renamed `.rdata`, a stripped
  resource directory or resources in a section named otherwise packed into
  an output with a hole ("not a valid Win32 application") or a late,
  unrelated refusal. All three now use the directory RVA, and
  `report.validate_packed` refuses an output whose sections are not
  contiguous or that SizeOfImage does not cover.
- Imports (red-team R3-FUZZ-4): `pe_analyze` walks the import descriptors
  the way the Windows loader binds them (to the first descriptor whose Name
  or FirstThunk is zero, names and ordinals from the lookup table, slot `i`
  at `FirstThunk + 8 * i`) and refuses the input when LIEF reads the table
  differently, when an IAT slot lies outside a mapped section, when two
  slots overlap, or when a base relocation targets an IAT slot (the loader
  relocates before it binds; the stub binds first). Inputs with a short
  import directory Size, a raised FileAlignment, garbage in the on-disk IAT
  terminator, or a relocation on an IAT slot packed "OK" and crashed.
- Section headers (red-team R3-FUZZ-5, -6): a section with PointerToRawData
  0 is zero-filled, as the loader does, instead of being filled with the
  file's headers (the packed program hung); VirtualSize 0 means
  SizeOfRawData (the packed program exited 1). Section bytes LIEF returns
  are checked against the file. A load-config slot (such as the /GS cookie)
  in such zero-filled memory is refused with a message saying so.
- TLS (red-team R3-FUZZ-7): the callback array is read to its null entry
  and more than 1,024 callbacks are refused; LIEF stopped at 3,000 without
  saying so and the packed program ran fewer callbacks.
- Malformed inputs (red-team R3-FUZZ-8): FirstThunk outside the image (one
  value raised `struct.error`, another packed into a program that exited 1)
  and SizeOfImage of 2 GiB or more (`struct.error`) are refused; a
  SizeOfImage past the last section, which left a hole before the stub's
  sections and an output Windows would not load (R3-FUZZ-3), is refused.
- `pe_analyze.analyze_pe` reads the file itself and hands LIEF the bytes,
  so input paths outside the ANSI code page parse (R3-FUZZ-9).
- Exception tables (red-team R3-FUZZ-2): `pe_analyze` walks
  `UNW_FLAG_CHAININFO` chains iteratively, validates each record once and
  shares parent records, and refuses chains deeper than 32 links. A 124 KB
  input with 8,000 entries on a 900-link chain took 38 s and 1.5 GB to pack;
  a 2,000-link chain raised `RecursionError`. Both are now refused at once.
- `--tamper-monitor` killed every program built with `/guard:cf` before its
  own code ran (0xC0000409, fast fail 0xa): the monitor's one-time pool setup
  reached a stub callback through a CFG-checked call before that callback
  was registered as a valid target. It now sets up without a callback
  (red-team R3-M-3). `tests/test_tamper_monitor_cfg.py` packs a CFG program.
- Build ID (red-team R3-S-1): a certificate table is accepted only where
  Authenticode puts it, 8-byte aligned, after every section's data and
  ending the file. Before, bytes inserted after the security directory and
  claimed as the table were left out of the hash, so a different program
  could carry a published build's ID and the native broker would release to
  it. Signed and unsigned builds keep their IDs. Python
  (`packer/orchestrator.py`) and the native broker (`broker/src/codec.c`)
  apply the same rule.

### Changed
- Stub provenance (red-team R3-PROV): promotion refuses build environments
  that change the compile without Git or the CMake cache recording it
  (`_CL_`, `LINK`, `CMAKE_*`, MSBuild import properties, `Directory.Build.*`
  above the build, per-user MSBuild imports), requires exactly its own flags
  and every stub option at its release value, and records the Windows SDK
  version and `native_sources_sha256`, a digest of the stub's native inputs
  that `bootstrap/` now belongs to. That digest lets a checkout without the
  development history check the stub. `tools/verify_stub_provenance.ps1` no
  longer requires HEAD to be the promoted commit, no longer crashes on a
  clean tree, and checks the tracked DLL itself. `lethe.py doctor` judges the
  stub with the packer's rule. The production gate refuses a release
  artifact packed with a different stub, guest signature claims the artifact
  contradicts, and a guest list shorter than the release guests in any scope;
  manifest and evidence readers reject duplicate JSON keys.
- Release-candidate workflow (red-team R3-CI-1, -5): inputs are validated
  before anything from the checkout runs, the commit must already be on
  `main`, and the job runs in the `release` environment. The workflow policy
  check in `tools/release_check.py` accepts only canonically pinned `uses:`
  lines (also in local composite actions) and rejects `pull_request_target`,
  `workflow_run`, comment triggers, `write-all`, self-hosted runners,
  `docker://` actions and `${{ }}` inside `run:` scripts (R3-CI-6).
  Self-hosted runners are ruled out for the public repository (R3-CI-2).
- The clean-VM matrix requires one Windows 11 guest, 24H2 or 25H2
  (`w11-24h2|w11-25h2`; a required name may now list alternatives), and
  `scripts/vm_matrix_run.ps1 -Hypervisor sandbox` captures that guest in a
  fresh Windows Sandbox: it turns Defender on, refreshes signatures from
  Microsoft, runs the same guest harness, and stops the Sandbox. The guest
  harness also finds Defender's scanner under Program Files, where it lives
  until Defender's first platform update.

- CLI: `lethe.py` has commands. `pack` stays the default, so
  `lethe.py {input} {output}` and every existing flag work unchanged, and text
  output is byte-for-byte what it was. New: `identify`, `audit`, `select` and
  `report` (the tools under `tools/`), `doctor` (checks Python, the
  dependencies, the core, the stubs, the broker and the platform) and
  `commands`. Every command takes `--json` and then prints only JSON on
  stdout; `pack` errors carry one of 26 stable codes. Schemas, exit codes and
  codes: docs/CLI.md. `tools/virtualization_select.py` gains `--json`.

- Release gate: the clean-VM matrix needs one guest, Windows 11 25H2 (build
  26200), instead of W10-22H2, W11-23H2 and W11-24H2. W10-22H2 and W11-24H2
  remain recognised optional guests, each held to its exact base build, and
  any guest in the matrix that fails still blocks the release.
  `RELEASE_ENGINEERING_V2.md` §2.1 records why and what coverage is lost.

### Added

- MCP server: `cli/mcp_server.py` offers `doctor`, `commands`, `pack`,
  `identify`, `audit`, `report` and `select` as MCP tools. Each runs the
  matching `lethe.py ... --json` in a child process, so a tool can do only
  what the command line does. A terminal UI, `cli/tui.py`, drives the same
  commands: a form for the pack options, results in words, F-key commands.
  New optional dependency groups: `mcp`
  (`mcp>=2.3,<3`) and `tui` (`textual>=8.2,<9`); plain packing needs neither.

- Large frames: functions whose prologue is the MSVC
  `mov eax, N; call __chkstk; sub rsp, rax` idiom are virtualized through a
  second bridge entry, `daedalus_x64_enter_common_large`, with a 96 KB guest
  stack window that it commits page by page before the VM runs. The probe is
  recognized only by the CRT `__chkstk`'s exact bytes and only in that exact
  shape; the VM skips it. All other functions keep the 4 KB entry. On
  `OrionNative.exe`, 4,308 of 4,353 candidates lift (45 rejected, from 52);
  lifter/BAIL_HEATMAP.md round 10.

- Lifter: `paddq`/`psubq`, `sqrtpd`, `cvtss2sd`, `cvtsd2ss`, `cvtpd2ps`,
  `movss`, `ptest`, 32-bit `bsr`, and `bt`/`bts`/`btr`/`btc` on memory with a
  register bit offset (the bit-string form; the locked form still bails). Three
  host-executed VM opcodes back them: `f32tof64` (0xCC) and `f64tof32` (0xCD),
  MASM leaves around CVTSS2SD and CVTSD2SS under the live MXCSR, and `bsr32`
  (0xDD), the host's `bsr r32`. New opcodes are appended to the shuffle table,
  so every existing opcode keeps its wire byte for a given seed. The float32
  models match the live CPU on every corpus case. On `OrionNative.exe`, 4,301
  of 4,353 candidates lift (52 rejected, from 56); lifter/BAIL_HEATMAP.md
  round 9.

- `tools/virtualization_select.py --acknowledge-padding-gaps`: with
  `--emit-args`, the argument file also acknowledges the coverage gaps verified
  to be nothing but INT3/NOP filler (the same check as `lethe.py
  --virtualize-all --acknowledge-padding-gaps`, now shared from
  `lifter/selection.py`). Any other gap is still the owner's to acknowledge; the
  tool prints it as a ready `--virtualization-gap` flag and never writes it. On
  the sample EXE this takes 28 gaps to acknowledge by hand down to 8.
- `--memory-guard` (with or without eviction) accepts /guard:cf programs; it
  refused them before. The loader already registers the exact call-target
  inventory, and that works while guarded pages are no-access (measured:
  `SetProcessValidCallTargets` succeeds on no-access and read-write image
  pages, and protection changes keep image bitmap entries). The guard now
  brings pages up as `PAGE_EXECUTE_READ | PAGE_TARGETS_NO_UPDATE` on such
  images, like the loader's final protections, so decrypt and eviction cycles
  cannot rewrite the bitmap on hosts that would. Native proof: CFG programs run
  identically, and an indirect call into the middle of a guarded function still
  fast-fails. Measured on Windows 11 build 26300 only.

### Fixed (virtualization)

- XFG images: a selected function the source never declared as an indirect-call
  target (MSVC writes no type hash before it; the first function of `.text` has
  no slot at all) no longer blocks the pack. Its thunk gets the zero hash, which
  no XFG call site expects, so an indirect call to it still fails as it would
  have in the source. A declared target with no readable hash still blocks.
- `tools/virtualization_select.py` costs a selection in the format packs use
  (basic-block envelopes since the VM redesign); it had kept sealing 1 KiB
  pages and under-reported generated data (83,472 vs 117,152 bytes on the EH
  corpus). `--paged` costs a `--virtualize-paged` pack; the report names the
  format. Each function's bytecode cost is now the planner's own sealed size.
- The opt-in native virtualization proofs pass on the integrated tree: the EH
  corpus (`LETHE_RUN_NATIVE_VM_CORPUS=1`, both tests) and the runtime proof
  (`LETHE_RUN_NATIVE_VM_E2E=1`), which now checks the envelope against the
  build's per-build page magic.

### Security

- Every runtime detection ends the process through one function. Four paths
  used to terminate four different ways: the tamper monitor wiped, reported
  and called `TerminateProcess(13)`; the anti-debug exit called
  `ExitProcess(13)`, which still runs the protected program's DLL detach
  routines and TLS callbacks; the memory guard called `TerminateProcess`
  without wiping or reporting; the anti-debug key wipe only wiped. None shared
  a guard, so two detectors firing together could race, and a lifted call
  failing on the revoked key could `__fastfail` with `0xC0000409` before the
  detection's exit and replace the code (about 1 run in 8 under load, never
  alone). `stub/src/failclosed.c` is now the only implementation: first thread
  wins an atomic, the rest park; wipe scattered key, wipe PackInfo key,
  report, memory-guard shutdown, `NtTerminateProcess` -> `TerminateProcess` ->
  `__fastfail`, always `LETHE_EXIT_DETECTED` (13). A packed DLL refusing its
  load uses the host-safe variant, which never blocks a real termination (the
  termination takes the word over, and the load failure clears it only if it
  still owns it). The memory guard passes
  `LETHE_FC_IN_MEMGUARD` so it does not re-enter its own teardown from the
  fault handler that is failing closed. A DLL host still survives a refused
  load (`lethe_fail_closed_dll`). The Daedalus VM's failed-call wait now uses
  the shared flag, so a memory-guard or startup anti-debug detection gives a
  failing lifted call the same answer as the tamper monitor's. The
  `SuspendThread` probe's failed `ResumeThread` -- unrecoverable, and it must
  not leave a thread suspended -- takes the same path instead of
  `TerminateProcess(ERROR_INVALID_DATA)`.
- The timing checks no longer kill clean runs under load. The RDTSC gates in
  `stub/src/antidebug.c` measured an absolute 200,000/500,000-cycle window,
  which a guest that traps `rdtsc` and a laptop throttling under full-core
  load both exceed: both looked exactly like a single-stepping debugger.
  They now weigh a measured device floor (the minimum of two adjacent
  lfence-serialized TSC reads) and require four times it, and they do not fire
  at all on a device whose floor is already past `RDTSC_UNMEASURABLE` -- that
  device carries no timing signal. The tamper monitor's schedule check only
  counts a starved window when the system was idle during it
  (`GetSystemTimes`), and requires three in a row instead of two; the VM
  heartbeat deadline is extended fourfold once under load. A worker thread
  that has exited still fails closed at any load. Both trades are documented
  in `docs/ANTIDEBUG_DESIGN.md` and `docs/STATUS.md`: on a busy machine the
  timing checks are not evidence.
- `tests/test_tamper_monitor_load.py` repeats every detection and a clean
  run under full-core load, measuring the exit code and the false-positive
  rate. Opt-in via `LETHE_RUN_LOAD_SOAK=1` because it monopolises the machine.
- DLL planting the original program is not exposed to (red-team RR-3, RR-11,
  RR-14). Every packed EXE used to import `bcrypt.dll` statically. It is not a
  KnownDLL, so a `bcrypt.dll` placed next to the EXE loaded before the stub
  ran, even with every protection on, and on launch-bound (KR2) packs it saw
  the plaintext shard. The packed import table now names only KnownDLLs:
  `kernel32.dll` and `bcryptprimitives.dll`, whose `ProcessPrng` replaces
  `BCryptGenRandom` and is still bound by the loader before a packed DLL's
  `DllMain`. The KR2 code (`launch_release.c`, `key_release_crypto.c`) binds
  CNG at run time from `%SystemRoot%\System32\bcrypt.dll` by full path
  (`bootstrap/system_bcrypt.h`). The stub also loads the protected EXE's
  imports with the program's own load-config `DependentLoadFlags`, and a
  forwarder's target with the exporting module's flags, as the Windows loader
  does. A program linked `/DEPENDENTLOADFLAG:0x800`, or one importing
  `ws2_32`'s forwarders into `mswsock`, no longer loads a planted copy when
  packed. Stubs must be rebuilt; the build generates a `bcryptprimitives`
  import library from `stub/src/bcryptprimitives.def`.
- `--process-hardening` now pins the default DLL directories before the
  program's imports load, not after, and loads an import that exists in
  System32 from System32 even when the application folder holds a DLL of the
  same name. As a result, PATH and the current directory no longer satisfy the
  program's static imports under this option. Its PreferSystem32Images policy
  is still set, but set at run time it does not stop planting in the
  application folder on current Windows (it works only when a launcher sets it
  at process creation). A `LoadLibrary` the program itself makes later by bare
  name still searches the application folder first. The code comments and the
  README that claimed otherwise are corrected.
- Memory guard (`--memory-guard`, experimental): runtime red-team fixes.
  - The guard no longer holds a lock that a suspended thread can own. A
    program that suspended a thread inside the fault handler used to deadlock
    every later fault (RR-5: 7 of 9 red-team runs hung, 0 of 15 now).
    Transitions are serialised by an atomic owner word, which is taken over
    from an owner the program has suspended or that died. The handler and the
    freeze use no process heap. Idle eviction now measures real idleness.
    Threads that fault into the same cold section at once no longer each lock
    a ~90 KiB split scratch: preparation waits up to 250 ms for another
    thread's split, and a working-set lock-quota failure while another split
    is in flight waits instead of failing closed (16 threads touching a cold
    section failed closed in 2 of 8 processes before the change).
  - Freezing the program is complete and fails closed. The thread walk uses
    `MAXIMUM_ALLOWED`, so threads whose DACL denies suspension (the console
    control thread, injected threads) are seen, not skipped. It repeats until
    a pass finds nothing new. Exiting threads are waited on. A thread that
    cannot be suspended must be parked inside the guard. A freeze that cannot
    be established is retried for 5 s and then the process exits with code 13;
    the transition never runs unfrozen. The Toolhelp fallback checks thread
    ownership and treats an empty snapshot as failure (RR-15, RR-16, RR-50,
    RR-51). Red-team race runs went from bad reads in 9 of 9 to 0 in 39.
    A program thread whose DACL denies the process suspension is taken over:
    the process owns it, so the guard adds one allow ACE for its own user
    (suspend, get-context, synchronize, limited query), duplicates a handle
    with those rights and writes the original DACL back at once, all through
    ntdll. Compatibility cost: a thread the process still cannot suspend that
    is outside the guard, even an idle one (its instruction pointer cannot be
    read), makes the next decrypt of a cold page exit 13 after 5 s. A program
    with such a thread (injected by an elevated or SYSTEM process, or with an
    OWNER RIGHTS entry that takes away the owner's right to change its DACL)
    ran before and now stops. The console control thread is not measured.
  - Re-entry into the guard on the same thread fails closed. While the world
    is frozen only ntdll services are used, so a program hook on
    `VirtualProtect` in a cold page no longer deadlocks the process (RR-18).
  - Page integrity uses keyed per-page MACs (HMAC-SHA256, 16-byte tags) in
    place of CRC-32. Every encryption gets a new generation nonce and tag.
    The tamper monitor's resident-page check uses the same plaintext MAC. A
    ciphertext forge with the CRC fixed used to execute and is now detected
    (RR-24).
  - With `--memory-guard-bind`, a live witness that differs from the
    install-time witness fails closed before any decrypt or sweep
    re-encryption (RR-41).
  - Every guarded section's stored blob is GCM-verified at startup; the
    decrypt stays lazy (RR-28).
  - A fault on a resident page that the program itself made inaccessible (a
    page trap) is passed to the program's handlers. Under `--memory-guard` it
    used to loop forever, and under eviction it was swallowed (RR-36,
    partial).
  - Documented, not fixed: system calls that read non-resident guarded pages
    (RR-17); a program's own `VirtualProtect` of a cold code page (RR-36);
    exit-time callbacks (RR-37); activation cost per thread (RR-38); handler
    stack use (RR-39: one recursion level better under `--memory-guard`, no
    better with eviction, and at the limit the program exits 13 instead of
    raising a stack overflow); an outside process forcing pages resident
    (RR-49). See `docs/MEMGUARD_CYCLING_DESIGN.md` §8.
  - The stub gains `crypto_hmac_sha256_2` (HMAC-SHA256 over two buffers).
- **Code-hash key binding rebuilt (red-team RR-1, RR-2, RR-8, RR-27).** The
  unpack key is now `aes_key_enc XOR HKDF-SHA256(ikm = measurement ||
  shard_term, kdf_salt, per-pack codehash domain)` where the measurement is
  the stub's own measurement of the mapped image, taken once before any IAT
  call: the whole mapped stub `.text` page-rounded so file slack is covered,
  the mapped headers (ImageBase, CheckSum and the certificate directory
  zeroed, so signing after packing stays valid), the TLS directory and
  callback array, the import descriptors with DLL names, lookup thunks and
  hint/name entries, and the base-relocation table. The metadata envelope's
  AES-GCM AAD binds the same measurement. Consequences:
  - The one-step repair is dead in every mode: patching the stub and
    rewriting the 32 stored key bytes no longer yields a running build,
    because the measurement sits inside the KDF input (a preimage problem,
    not an XOR repair) and the re-derived key cannot re-seal the metadata
    to the edited image. Verified natively: both the original XOR re-mask
    and a measurement-aware re-mask exit 1; a byte flipped in `.text` slack
    exits 1; unmodified controls exit 42.
  - Server-shard builds: the shard term is an HKDF input, not an XOR term,
    so the re-mask cannot be computed at all without the shard; replaying a
    legitimately acquired broker frame no longer helps.
  - Non-shard builds remain re-sealable by someone willing to fully decrypt
    and re-pack; that is the accepted limit and is documented in the README.
  - The tamper monitor and memory guard validate the stub `.text` against
    the derive-time measurement instead of a snapshot of live memory at
    install time, so a patch applied before monitor installation is caught
    rather than adopted as the baseline (RR-8).
  - Load-config shadow slots: the protected program's /GS cookie is
    regenerated with a CSPRNG at load (48-bit, never the default), and
    CFG/XFG pointer slots accept only loader-written values inside ntdll's
    allocation or the authenticated original -- a file edit can no longer
    fix the stack cookie to a constant (RR-27). Legitimate loader values in
    ntdll's trailing trampoline page past its header SizeOfImage are
    accepted via `VirtualQuery` allocation membership.
  - Packer and stub pin the derivation to shared vectors
    (`tests/test_code_binding.py`, `stub/tests/crypto_kat_test.c`); mixing
    this release's packer with an older stub fails closed.

- Launch-bound (KR2) builds: the unpack key now folds in
  HKDF-SHA256(shard, per-pack anchor domain, baked release key) instead of
  `shard XOR SHA-256(domain || key)`. This removes one route only: with the
  linear fold, a shard holder could swap the baked release key for their own
  and sign releases carrying a compensated shard, with no other change to the
  file (red-team RT-23, case K3). It does **not** stop a shard holder from
  running the build with no server, so red-team RT-1 and RT-2 stay open,
  partly mitigated: the stored key term (`aes_key_enc`) is a free XOR term
  that nothing authenticates, so whoever knows the shard can swap the key and
  rewrite that term to pair the build with a shard of their own (checked on a
  native pack: it runs from self-signed releases). Knowing the shard also
  gives the whole unpack key, so the build can be decrypted offline. Only
  keeping the shard away from licensed devices would close these (red-team
  RT-3), and a software-only stub cannot fully do that. The packer
  (`container.kr2_anchor_fold`) and the stub (`lethe_kr2_anchor_fold`) share
  a pinned test vector. Static `VSG3` builds are unchanged. A launch-bound
  build needs a packer and stub from the same release; mixing this release's
  stub with an older packer (or the reverse) fails closed.
- The stub's Daedalus VM programs (the key-derivation program) now sit in the
  stub's `.text`, inside the code-hash key binding, instead of `.rdata`, so an
  edit to a program in a packed EXE fails closed the way an edit to the stub's
  machine code does (red-team RT-21, first part). The binding holds no secret:
  an edit plus a rewrite of `aes_key_enc` from the old and new `.text` hash
  (all in the file) is not caught, for programs and machine code alike. The
  packer writes the per-pack derivation info before hashing and refuses a
  stub whose program lies outside `.text`, so stubs built before this change
  must be rebuilt. Code injected into the program still runs before the stub
  refuses; an opcode allowlist is separate work.
- Shard server: every build now has a publisher-signed **mode** (red-team
  RT-3 routes A and C, RT-16, RT-50). The packer signs `mode` (`static` or
  `kr2`) and, for `kr2`, the pack's KR2 HKDF salt and info domains into the
  `store` publication (transcript protocol 2), and the server records them in
  the `builds` row (schema v4, additive). `/grant` refuses a launch-bound
  build and `/release` a static one (`403 build_mode_mismatch`, audited), so a
  licensed device or a broker that lost the `<exe>.vsg.json` sidecar can no
  longer fetch a launch-bound build's shard in plaintext through `/grant`.
  A publication without a mode is refused (`400 build_mode_required`), and a
  recorded mode never changes (`409 build_conflict`). `/release` seals with
  the recorded domains; relayed `kr2_salt_domain`/`kr2_info_domain` must equal
  them (`400 kr2_domain_mismatch`, audited) instead of being trusted. Builds
  published before schema v4 have no mode and are refused by both endpoints
  (`403 build_mode_unknown`) until they are republished or the operator runs
  `build set-mode`. `tools/dev_shard_gate.py` follows the new store contract
  and never dev-grants a launch-bound shard.
- Static (VSG3) server-shard mode is deprecated (RT-4). `lethe.py
  --server-shard` without `--shard-release-pubkey` is refused unless
  `--allow-static-server-shard` is given, which prints a warning that a static
  shard can be replayed by anyone who captures one frame. The static path
  itself is unchanged.
- Docs: `shard_server/README.md` states the launch-bound guarantee as it is
  (it stops capture of the pipe, network or a release and unlicensed use; a
  licensed device can still obtain the shard with a key of its own) and
  describes static mode as obfuscation-grade.
  `docs/SHARD_V3_COMPLETE_DESIGN.md` §5 row 3 no longer cites a rotation
  counter and a `test_vsg3_replay.py` that do not exist: VSG3 replay is not
  prevented. `docs/shard_backend_v3.yaml` lists the mode fields, the relayed
  KR2 domains and the new error codes.

### Documentation (runtime red-team: claims corrected)

- Tracing is withdrawn as a feature: it is **not implemented** in this
  release. `tracing/` is a prototype nothing calls, so no packed output
  carries a per-customer identifier and a leaked build cannot be traced
  (red-team RR-6). The README, `tracing/lethe_tracing.py`, `docs/STATUS.md`
  and `docs/SHARD_V3_COMPLETE_DESIGN.md` §11 now say so and describe it as
  planned work. The module docstring records what a real design needs: a
  keyed, collusion-resistant mark inside the decrypted payload, authenticated
  under a key the customer never holds; stub-level variance is not evidence
  (RR-22).
- bind is withdrawn as a protection: it is **not enforced, a reference
  manifest tool only**. Nothing embeds the manifest and no stub verifier
  exists, so a swapped first-party DLL runs (RR-7). The `bind/lethe_bind.py`
  docstring records the requirements for the planned verifier (RR-12): hash
  through a handle that denies write and delete sharing, load by full path
  while the handle is held, pin the import closure, and verify the signature
  as a mandatory step against a key in the stub's hashed code.
- The README's per-build variance highlight and `docs/MARKER_VARIANCE.md` now
  say that marker variance removes fixed literals, not recognisability, and
  that the fingerprint gate checks literals only (RR-21). No packing
  behaviour changed.
- README "Scope & limits": anti-dump is rated cosmetic (an automatic dumper
  rebuilds a runnable EXE in under a second, RR-34); stub string encryption
  is described as light obfuscation (RR-32); and non-shard packs are stated
  to be unpackable statically, the code-hash binding being an integrity
  mechanism only (RR-45). `docs/PE_UNIVERSAL_READINESS.md` §10 no longer
  says CodeView and POGO data are stripped: the packed header does not
  reference them, but they stay in the original sections and are readable
  once unpacked.
- The README's AV-posture line now says the stub never writes its own code,
  instead of "no self-modifying `.text`": the protected program's code is
  written at unpack and, with the memory guard, per page (RR-48). It also
  notes the loader's API-name hashing.

### Added

- String encryption for programs built through the LLVM obfuscation pass
  (`-lethe-strenc` / `LETHE_OBF_STRENC=1`, recorded by
  `lethe.py --llvm-obf-strings`; off by default). Narrow and wide string
  constants are stored XORed with a per-string keystream from the build seed
  and decrypted in place on first use by each function that needs them,
  exactly once under races. Strings referenced from global initializers,
  `naked` or `lethe_skip` functions, and externally visible strings are left
  alone. It keeps strings out of the file, not out of memory. The oracle runs
  every corpus program with it alone and with every transform, at every level
  and across seeds; a new corpus program covers wide strings, 32 threads
  racing to one string's first use, and the cases it must skip.
- Every pack carries a documented 64-byte Lethe identity record at file offset
  `0x80`: magic `LETHE-ID`, record version, container format, kind (EXE or DLL)
  and packer version, with a CRC-32 (`packer/identity_record.py`). The PE header
  moves from `0x80` to `0xC0` to make room; Windows ignores the area. Lethe
  output is meant to be recognisable, and the record lets analysts and security
  vendors say so without inferring it from layout. It holds nothing about the
  protected program, the options or the customer, and it is a label, not proof.
  `tools/identify_lethe.py` reads it (and still wants the pack layout behind
  it), and `tools/rules/lethe.yar` is a YARA rule for it. See
  `docs/IDENTIFYING_LETHE_OUTPUT.md`.
- `tools/identify_lethe.py` and `tools/payload_leak_audit.py`: recognise Lethe
  output, and check that a pack does not reveal the program it protects.

- `broker/`: a native Windows shard broker (`lethe_broker.exe`, C, static
  CRT). Ed25519 device key sealed under a non-exportable TPM key (software
  KSP fallback with a warning), TLS client key a non-exportable TPM P-256 key,
  WinHTTP TLS 1.3 pinned to the deployment CA through an exclusive-root chain
  engine, DPAPI state. Register, run (static and launch-bound), migrate, HWID,
  telemetry. See `broker/README.md`.
- Shard server: `issue`, `rechallenge` and `migrate` accept an optional
  P-256 `tls_pubkey`, always signed by the device key; the device CA then
  issues an ECDSA-signed P-256 client certificate carrying the Ed25519 device
  key in extension 2.25.332957310303676094815961787495707748257, from a new
  P-256 issuer appended to `tls/device-ca.pem` (existing deployments are
  upgraded on start).

### Security (tamper monitor and anti-debug)

None of this stops a tracer written with Lethe's source (red-team RR-4): such
a tracer clears `PEB.BeingDebugged` at creation and answers the debug-port
queries from one breakpoint in ntdll, and every check here is defeated that
way. Protecting virtualized code against it depends on the VM redesign (RT-8).
`docs/ANTIDEBUG_DESIGN.md` now says so, and no longer claims the debug-port
answer cannot be changed from user mode.

- `--tamper-monitor`: virtualized functions now depend on the monitor being
  alive (red-team RR-19). The worker publishes a heartbeat after every clean
  tick; each Daedalus VM entry checks it and, if it is older than 2.5 s, waits
  up to 4 s for a fresh one, then fails closed. It also fails closed if the
  worker thread has exited. A stop event signalled other than by the stub's
  own shutdown is tamper too. On a 30 s virtualized host with the final
  stub, suspending the worker was detected 2 of 2 times (5.5-6.3 s),
  terminating it 2 of 2 (1.5-2.1 s) and signalling its stop event 2 of 2
  (immediately); with the stub before this change each ran to the end. The gate also reads `PEB.BeingDebugged` on the calling
  thread, so a program under an ordinary debugger stops at its first
  virtualized call instead of at the worker's first tick (the owner's sample
  ran to the end under one before; it now exits 13 in about 10 ms). The
  heartbeat is plain process memory: a process that can write memory can keep
  it fresh. This closes the one-call attacks, not memory forgery.
- `--tamper-monitor`: the stub self-check is keyed. It was an unkeyed CRC32
  that a patch could compensate with four bytes of padding, with the reference
  value next to the context the red team found by scanning for
  `{image_base, stub .text, size}` (RR-19). It is now HMAC-SHA256 (through
  HKDF-SHA256 with a per-run random key) truncated to 128 bits, kept in its
  own locked allocation. It now covers the stub's `.rdata`, which holds the
  stub's import address table and the VM's tables, as well as its `.text`
  (RR-40): a changed `.rdata` byte and a changed IAT slot are each detected
  2 of 2 (116-302 ms), where before they were not. (The IAT slots were later
  taken out of coverage again because overlays and shims hook them; see the
  `--tamper-monitor` entry under Changed.) A CRC-preserving `.text`
  patch is detected 2 of 2. The monitor still does not cover the program's own code or
  data, the Daedalus bytecode or page cache, or other threads' debug
  registers; `--help`, the README and `docs/STATUS.md` say so.
- `--tamper-monitor`: a debugger's event stream can no longer starve the
  monitor unnoticed (RR-20). Under a stream of debug events a thread's long
  timed wait rarely expires (measured with no Lethe involved: 1 of 10 expected
  500 ms timeouts at about 17k events/s; 100 ms waits still expired 7 of 50).
  The worker now waits in 100 ms slices, runs its checks when the jittered
  0.5-1.5 s interval is due, and counts the slices that ran in each 4 s window.
  Two windows in a row in which fewer than 25% ran, while the process used at
  least 5% of a CPU, fail closed; a whole-process stop uses no CPU and is not
  counted. A debugger that hides from every check and single-steps the program
  (12k-20k events/s) is now detected after 12-15 s of stepping (7 of 7); before
  it ran for the whole 40 s (1 of 1). A slower event stream leaves the worker
  enough wake-ups to run its checks, which catch any debugger that does not
  hide. Margin, measured on a shared 16-thread machine: a probe with the same
  schedule at the same priority never fell below 87% of its due slices in 112
  four-second windows with 0, 32 and 64 CPU-bound processes running; 48 of 48
  sixty-second runs of virtualized hosts with the monitor (alone, with
  `--anti-debug on`, and with `--process-hardening`) exited normally under the
  same loads; and 2 of 2 runs survived three 8 s whole-process suspends. The
  worker runs at `THREAD_PRIORITY_HIGHEST`. Other lanes were using the machine,
  so the load was not controlled; a load that starves normal-priority threads
  of a higher-priority process for over 8 s was not tested.
- `--anti-debug`: checks 2 and 3 (PEB `NtGlobalFlag` heap bits, heap
  `Flags`/`ForceFlags`) are removed, and the `ntgf` tripwire now queries the
  debug port (RR-42). The loader sets those flags when a process is created
  under a debugger and they stay set after it detaches, so a launcher that
  detached at the loader breakpoint made every protected program exit with no
  debugger present: 3 of 3 such runs now exit normally (exit 0 before).
- A detection is now visible (RR-52). An EXE exits with code 13
  (`LETHE_EXIT_DETECTED`, the code the memory guard's verification failure
  already used) after one `OutputDebugString` line,
  `Lethe: <source>: debugger or tampering detected, exiting with code 13`.
  Before, the start-up checks exited with 0 and the monitor with 13 and no
  message. A DLL writes the same line ending `refusing the DLL load` and fails
  its load as before. Exit code 1 still means a loader failure that is not a
  detection.
- Comments and docs (RR-53): the anti-debug header no longer says the debug
  port and debug object checks catch attach-after-start (with `--anti-debug`
  alone, a later attach is not caught; the monitor catches it). The
  `x32dbg.dll` and `x64dbg.dll` module names are removed (the first can never
  load into a 64-bit process; the second is the debugger's own DLL). The
  stale `docs/STATUS.md` row about `GetThreadContext(GetCurrentThread())` and
  the `cet_wrappers.asm` count of landing pads are corrected, and
  `docs/ANTIDEBUG_DESIGN.md` no longer cites a `check_debugger_documented()`
  that does not exist.

### Security (brokers)

- All three brokers (`lethe_broker.exe`, `tools/shard_broker.py`,
  `tools/dev_shard_broker.py`) refuse to run a server-shard build without its
  launch config (`<exe>.vsg.json`, or `--vsg PATH`) instead of guessing the
  mode from an `LKR2ANCH` image scan, which could fetch a launch-bound build's
  shard with `grant`. A `--vsg` path that does not exist is an error. Builds
  packed before the launch config existed must be re-packed. (RT-16)
- Launch configs larger than 64 KiB, or that repeat a name, are refused by
  both readers; the native reader also refuses escaped names and any mode
  other than exactly `"static"` or `"kr2"`. (RT-38)
- `lethe_broker.exe run` holds the EXE open (`FILE_SHARE_READ` only) from
  measuring it until the program is created, and starts it by the handle's
  final path, so the file granted is the file started. (RT-35)
- `lethe_broker.exe` stops a launch-bound program that sends no hello within
  30 s instead of waiting forever. (RT-38)
- The VSG3 frame (and, natively, the shard) is wiped as soon as it is written
  to the program, before the broker waits for it; the native broker keeps
  both on a locked page. The Python broker documents the copies it cannot
  wipe. (RT-18)
- `lethe_broker.exe` verifies the server against the pin from a WinHTTP
  callback before the request line is written: a peer outside the pin no
  longer receives the request headers. (The TLS 1.3 client certificate, whose
  subject is the license ID, is still sent in the handshake when such a peer
  asks for it; documented in `broker/README.md`.) (RT-54)
- `lethe_broker.exe` refuses paths longer than `MAX_PATH` instead of using a
  truncated one. (RT-52)
- `tools/shard_broker.py` keeps the pinned CA's PEM text in its sealed state
  (states that hold only the path are upgraded on their next run), so
  replacing the pin file later changes nothing; `ShardClient.connect` accepts
  PEM text as the pin. (RT-53)

### Security (shard server: device bindings)

Red-team findings RT-9, RT-10, RT-17, RT-25, RT-26, RT-27, RT-33, RT-37 and
RT-51. Schema v4 (added in place on start): `bindings.tls_pubkey`,
`bindings.slot_held`, `activation_codes.binding_id`.

- A binding records the P-256 TLS key it registered with. Certificates
  presented for it (`grant`, `release`, `verify`, `telemetry`, `rechallenge`,
  and the new `deregister`) must be on that key, so an Ed25519-form
  certificate or one on another key is refused (`client_certificate_mismatch`).
  `issue` and `rechallenge` refuse a different `tls_pubkey`
  (`tls_key_mismatch`) unless the request comes over the current certificate;
  otherwise the device needs a migration token. A copy of the device's
  Ed25519 seed no longer gets a certificate of its own. Bindings from before
  v4 record the first `tls_pubkey` they are issued or rechallenged with.
- Re-issuing a bound device needs proof of its device key: a new `signature`
  field over the issue request (the reference client always sends it), or the
  `tls_signature` the native broker already sends. Otherwise 401
  `device_signature_invalid`; a new device may still register without it.
- Small-order and non-canonically encoded Ed25519 public keys are refused
  wherever a device or publisher key is loaded (`issue` and `migrate`
  answer 400 `malformed_request`).
- `device revoke` keeps the device's slot occupied (`slot_held`) and turns on
  activation codes for the license, and the revoked key gets an error that no
  longer invites it to register again. New `device release ID KEY` frees the
  slot. An activation code now enrols one device (`activation_code_used` for
  any other); codes minted before v4 have no device recorded and enrol one
  more. README: "Dropping one device".
- `issue:license` is charged only for a new device whose license or code
  checked out; re-issues have their own `issue:binding` bucket (default 10 per
  hour), charged after the device-key proof. Forged codes and bare-UUID
  requests no longer lock a license's devices out.
- A published cutoff is never weakened: a later soft cutoff at the same
  counter leaves a hard one in place and does not restart a soft one's grace
  period (it can still be escalated to hard). `license update --downgrade` is
  refused for a license that is not active.
- Activation codes: the expiry recorded when a code was minted is enforced,
  so a code re-signed with the activation key cannot outlive it.
- New `POST /api/shard/v3/deregister` (`ShardClient.deregister`): a device
  signs away its own binding and its slot is free at once, for a broker's
  `forget` or a `register` over an existing registration.
- A superseded envelope of a device that is still bound is refused with
  `401 envelope_expired` instead of `403 license_revoked` (`verify` says
  `rechallenge`; `telemetry` and `deregister` still answer `license_revoked`).
  Both brokers refresh on that code, so another holder of the device seed
  re-issuing on the device's own TLS key no longer locks the native broker
  out: its next launch rechallenges, then re-issues with its own keys
  (RT-37, the lockout half). Still open for RT-37: the native broker's
  `forget` does not deregister, and a registration whose keys are lost keeps
  its slot until the vendor issues a migration token or releases it.

### Security (shard server: HWID drift and refusal auditing)

- `hwid_drift` no longer skips the first refresh after `drift_window_days`
  (RT-29). That refresh starts a new window from the vector the binding holds
  and is itself checked against it, so a binding can no longer move 70 of 100
  hardware weight in one request at the boundary. Each window allows at most
  `drift_max_changed_weight`.
- Grants and releases are now held to the same drift budget as refreshes and
  are refused with `hwid_drift_exceeded` above it (RT-30). Before, any score
  of 50 or more got the shard.
- HWID scoring weights changed from cpu 30 / board 25 / OS 20 / drive 15 /
  MAC 10 to board 30 / OS 25 / cpu 20 / drive 15 / MAC 10 (RT-30). `cpu_id`
  is the processor model string, the same on every machine with that CPU, so
  a machine that shared only the CPU model scored 55 and got grants. It now
  scores at most 47. Board-plus-NIC and drive-plus-OS repairs (40 each) still
  fit one drift window. The weight bytes in the HWID hash are unchanged, so
  brokers, device signatures and stored bindings are unaffected; scores and
  `changed_weight` values in audit rows use the new weights from now on.
- Grant and release refusals after the request body is parsed are now
  audited and counted by `failure_burst`/`failure_burst_ip` (RT-32, RT-24).
  This covers malformed or forged envelopes, bad device signatures,
  certificate mismatches, KR2 license/device/`requested_at` mismatches and the
  per-device rate limit. The per-IP rate limit bounds these rows and is not
  itself audited. A refusal is charged to a license only once the envelope's
  server signature verifies.
- A KR2 release whose client ephemeral key is not a P-256 point now gets
  `400 malformed_request` before the shard is opened from the vault. It used
  to get a 500 after the vault was opened (RT-24).

### Security (shard server: data key, key files, CRL)

- Shard server, data key (RT-13): `keys rotate-data-key` makes a new data key
  and re-seals every stored shard under it in one database transaction, under
  every `[kms]` mode (`secrets = "local"` or `"wrapped"`). The database records
  which key its shards are sealed under (`meta.data_key_id`, an HMAC that
  reveals nothing), the server refuses to start with any other, and a server
  still running on the old key refuses to store. A run cut short is finished
  or undone by running it again. `init` under `[kms]` always wraps a freshly
  generated key, and the KMS migration (`keys rewrap`) now replaces a
  plaintext `data.key` with a new wrapped one instead of wrapping the same
  key, so a pre-migration backup opens nothing stored afterwards; the README
  tells operators to destroy those backups. A data key supplied in
  `LETHE_SHARD_DATA_KEY` is not rotated (the command says how to move it).
- Shard server, missing keys (RT-34): a missing release key, activation key,
  device CA key, P-256 issuer key or device CA certificate is now an error
  for `serve` and every CLI command, never silently replaced by a new key.
  Only `init` and the new `keys create release|activation|device-ca` make
  one, and `keys create` refuses to replace a key that exists.
- Shard server, file permissions (RT-15): the data directory, `keys/`,
  `secrets/`, `tls/` and `shard.db` are created owner-only: on Windows with
  an explicit, protected DACL (this account, SYSTEM, Administrators; nothing
  inherited), on POSIX `0700` / `0600`. On Windows the server refuses to
  start while a key, secret or the database is readable or writable by a
  broad group (Everyone, Users, Authenticated Users, ...), and the new
  `keys protect` repairs an existing deployment. The README's Windows
  quickstart moved from `C:\ShardServer` to `%LOCALAPPDATA%\LetheShard`.
- Shard server, CRL (RT-14): CRL entries are signed once per license, state
  and cache bucket and then served from memory, and license IDs the server
  does not know share one signed entry per bucket (license
  `00000000-0000-0000-0000-000000000000`, reason `unknown_license`, refused
  by the client), so unauthenticated CRL requests can no longer spend the
  KMS Sign quota that launch-bound releases need. IP rate limits count an
  IPv6 client by its /64.

### Fixed (packer and stub loader: runtime red-team review)

- Container format 3: each by-name import entry now also carries an
  independent 32-bit name check, and the stub takes an export only when the
  import hash and the check both match, on the linear and the indexed export
  lookup. Before, a second preimage of the 32-bit import hash (found in under
  a second) in the same DLL was silently called instead of the import
  (red-team RR-31). Packs need a stub of the same format; the packer refuses
  a mismatched stub.
- The stub matches an imported or forwarded-to DLL by its full base name
  after the hash, and never takes the main EXE for a DLL. Before, an EXE
  renamed so that its name hashed like `kernel32.dll` (for example
  `ibd12bfew.exe`) failed to start (RR-47).
- Packed DLLs: every import slot the Windows loader filled from the plaintext
  outer import table is checked against the authenticated import before it
  is copied into the protected IAT, and the DLL fails to load on a mismatch.
  Before, renaming an outer import (for example to `GetTickCount`) put that
  function into the protected IAT (RR-29).
- The stub refuses an `original_size_of_image` that is zero, larger than the
  mapped image, or reaching into the stub or the metadata, and refuses a
  section descriptor whose target lies in the headers or whose stored data
  lies inside the original image. Before, a tier-2 edit that enlarged it let
  sections and TLS callbacks land outside the image (RR-30).
- Any failure after the first protected section is restored now zeroes every
  restored section, the failing one included, before the stub exits. Before,
  a failure in import resolution, TLS setup or a later step, or an inflate
  failure after authentic decryption, left decrypted code and data in memory
  at exit (RR-25, RR-46).
- The stub refuses an outer (stub) TLS directory whose raw template is
  smaller than the 4112-byte block it writes into each thread's slot. Before,
  shrinking it in the file (no key needed) made the stub overflow the
  OS-allocated block: a crash, or silent heap corruption (RR-10).
- TLS dispatch: the protected callback recipe is read-only once set up; the
  TLS base, recipe and slot pointers and the (masked) original entry point
  live in a page of the stub that is read-only after start-up; each callback
  must start in an executable protected section and, in a CFG image, be a
  listed call target; dispatch fast-fails on an out-of-image callback or
  entry point. Before, one 4-byte write into the read-write recipe sent the
  next thread's callback to a function CFG does not list (RR-13).
- Unstripped MinGW EXEs pack without `--keep-overlay`: a COFF symbol and
  string table after the last section is no longer counted as overlay. The
  packer drops it and says so; a truncated one is refused with advice to
  strip the input. Before, the only remedy shipped every symbol name in the
  clear (RR-9).
- MSVC `/DELAYLOAD` EXEs whose delay-load module handle sits in the zero-fill
  part of a writable section (such as `.data`) are accepted; a handle in
  read-only zero fill or outside every section is still refused (RR-33).
- The packed EXE keeps the input's `IMAGE_FILE_LARGE_ADDRESS_AWARE` bit.
  Before, `/LARGEADDRESSAWARE:NO` programs became large-address-aware and
  could get pointers above 2 GB (RR-35).

### Changed

- Anti-debug: the two `GetThreadContext(GetCurrentThread(), ...)` self-reads
  are gone. DR0-DR3 are now read the documented way — a short-lived probe
  thread suspends the caller, reads `CONTEXT_DEBUG_REGISTERS` and resumes it
  (a thread may not read its own context, and the target must be suspended
  first). The probe start routine is an `endbr64` landing pad in
  `cet_wrappers.asm`, registered as a CFG call target when CFG is enforced.
  The check is absent in DLL mode: a start-and-join there would deadlock on
  the loader lock, and no other documented read exists. Every probe failure
  reads as "not detected" — the module keeps its cannot-read,
  do-not-false-positive rule. `docs/ANTIDEBUG_DESIGN.md` records the probe
  contract and which checks are candidates for a later default-on decision
  (recommendation only — anti-debug stays off by default).
- Selected-function virtualization now uses authenticated `DVSB` basic-block
  envelopes by default; `--virtualize-blocks` remains a compatibility alias
  and `--virtualize-paged` selects the older 1 KiB page envelope. On the
  owner corpus this costs about 1.8% more pack time and +2,048 bytes
  (+0.85%) in the packed output; benchmark call costs are documented in
  `docs/VM_REDESIGN.md`.

Performance. Measurements are from the development machine (Ryzen, Windows 11
26200, ~8,600 system threads); medians of interleaved runs, from
`tools/bench`.

- Startup: AES-256-GCM and SHA-256 in the stub use AES-NI with PCLMULQDQ,
  and SHA-NI, when CPUID reports them. A faster portable path covers the
  rest. A native known-answer test pins both engines to the `cryptography`
  library.
- Startup: sections are inflated with the vendored libdeflate 1.26
  decompressor (MIT, unmodified, `stub/src/libdeflate`) instead of miniz.
  Section inflate is about 1.8x faster: node.exe 218.9 to 120.2 ms, gh.exe
  96.7 to 52.4 ms. miniz remains for memory guard and CRC-32.
- Startup: TLS for threads that already exist is seeded from a
  process-local snapshot (`PssCaptureSnapshot`, a documented kernel32 API
  since Windows 8.1). The system-wide toolhelp walk is now only the
  fallback. For node.exe this phase fell from 52.7 to 0.14 ms; the toolhelp
  walk costs about 6 us per thread on the whole machine.
- Combined startup overhead versus the unpacked program, from before these
  changes to now: node.exe +4.1 s to +0.20 s, gh.exe +1.5 s to +85 ms, a
  64 MiB probe +3.3 s to +156 ms.
- Import resolution looks names up in a sorted export index instead of a
  linear scan.
- Virtualized functions: the VM reads instructions in place from the
  authenticated page and no longer reports false page crossings.
  Bytecode pages are now 1 KiB (were 256 B). That cuts a lifted
  5-instruction loop from 4,018 to 472 ns per iteration and a
  17-instruction body from 18.2 to 9.8 us. One decrypted page stays
  resident per running VM call, so the plaintext window grows from 256 B to
  1 KiB. The largest sealable program grows from 1 MiB to 4 MiB.
- Packing compresses sections in parallel (byte-identical output) and
  computes the PE checksum faster. `--level` defaults to 6 (was 9). On
  node.exe's sections, level 9 is 0.4-0.5% smaller and 1.9-3.2x slower to
  compress, and it does not inflate faster.

### Security

- Daedalus interpreter hardening (red-team RT-42, RT-43, RT-56, RT-21 part 2):
  - The stub's own programs (`daedalus_vm_exec`) now stop after
    `DVM_MAX_STEPS` (1,000,000) in every build. Before, only `DVM_ROLLING_V2`
    builds had this watchdog, and `L: jmp L` hung the shipped build. Lifted
    functions still have no step budget, because a native loop may
    legitimately run for a long time.
  - The reserved tier-2 fault/cleanup opcodes (0xA0-0xA9) and `jmp_import`
    (0xB1) now fault in every build. Their scaffolding is compiled only with
    `DVM_TIER2_FAULT_OPS`, which no build defines. Its `fault_handler_dispatch`
    bound is now computed in 64 bits; a table offset of 0xFFFFFFF8 used to wrap
    and crash with an access violation.
  - `halt` returns -1 for any operand above 0x7FFFFFFF. Before, it truncated
    to `int`, so `halt 0x1_0000_0000` read as success.
  - Each entry point runs under its own opcode allowlist. Lifted code
    (`daedalus_vm_exec_x64*`) cannot run the raw-memory `n_*` natives or
    `n_call_ptr`. The stub's own programs cannot run lifter-only opcodes.
- `daedalus/daedalus_ref.py` now follows the C interpreter (RT-57):
  - Out-of-range `jz`/`jnz` targets fault whether or not the branch is taken.
  - New `run_status()` and `halt_status()` implement the HALT range check.
  - `max_steps=None` models lifted code, which has no step budget.
  - New per-context `OPCODE_ALLOWLISTS`.
  - The rolling encoder and both rolling decoders now share one validity
    table that mirrors `dvm_roll_opcode_valid`. They refuse `call_import`,
    `jmp_import` and the reserved opcodes, as the stub does.
- Rolling bytecode docs (RT-20): the docstrings, the C header comments,
  `README.md` and the internal red-team brief no longer claim that rolling
  containers cannot be decoded statically. The seed and leader table are
  stored in clear, so rolling is obfuscation only, and it is off in the shipped
  configuration. The rolling scheme itself is unchanged.
- New tests: `tests/test_daedalus_vm_robustness.py`, plus the native harness
  `stub/tests/daedalus_vm_robustness_test.c`.

### Added

- Virtualization: 64-bit DIV/IDIV, LZCNT, 64-bit BSR, CMPXCHG with a memory
  destination (LOCK or not), CPUID, XGETBV and STOS/REP STOS now lift,
  through thirteen new VM opcodes (canonical `0xD0..0xDC`, appended so
  existing opcodes keep their shuffled bytes). A 64-bit divide raises
  `STATUS_INTEGER_DIVIDE_BY_ZERO` / `STATUS_INTEGER_OVERFLOW` at the
  division as natively, and a fault part-way through REP STOS presents the
  CPU's RCX/RDI. On the production target 4,286 of 4,328 functions are
  liftable (was 4,269). Measured on one AMD Zen 3 only.
- **Per-pack marker variance.** Every constant that previously fingerprinted
  a build is now drawn fresh per pack from a 32-byte seed
  (`packer/variance.py`): the PackInfo magic, all HKDF/AAD domain strings
  (`LETHE-META-AAD2`, the four `LetheDvm*` domains, the KR2 code-hash and
  section-binding infos), the `DVPG`/`VSG3`/`LCFGRT1` magics, the runtime
  `.lcfg`/`.lpdata` section-name checks, the memguard env knob name, the
  tamperguard self-test vector, and every generated section name
  (`.lcfg`, `.lvdvrt`, `.lrel2`, `.ldbg`, `.limp`, `.rdata2`, `.lvtx`,
  `.lvtd`). The stub carries them in a 384-byte `g_lethe_markers` block
  (`stub/src/markers.[ch]`, ABI v2) that the packer locates via a
  compile-time sentinel and overwrites at pack time — the sentinel never
  survives into output. The KR2/server-shard literals ride the same block:
  the `VSH4`/`VSG4` frame magics, the two KR2 HKDF domains, and the
  `lethe-kr2-anchor` key-mask domain all vary per pack, and the packer
  overwrites the `LKR2ANCH` sentinel in `g_kr2_anchor` with a seed-derived
  tag. Because the broker shares those wire constants, the packer emits a
  `<exe>.vsg.json` sidecar (magics + domains, hex) that the broker reads
  instead of scanning the image for `LKR2ANCH`; `--vsg` selects a config
  stored elsewhere. The broker relays the KR2 domains in the release
  request body so the shard server seals with the same per-pack domains
  the stub derives. The derive_key bytecode's baked HKDF info is
  scan-patched the same way. The stub's dormant export residue
  (`lethe_stub_x64.dll`, `StubExeEntry`, `StubDllMain`,
  `daedalus_x64_enter_common`, the preload ABI names) is zeroed at graft
  time; runtime never reads it.
- `tools/fingerprint_audit.py` is the negative gate: it fails if any
  historical marker literal survives into a packed output, and
  `--divergence` asserts two packs share neither marker bytes nor section
  names. Policy note: this is variance, not deception — every byte written
  is the genuine constant of that build; no fabricated content is added.
  Residual literals kept on purpose: the `VR`/`VS` rolling magics and
  `LCFGIDX1` (baked-program parity inside generated bytecode) and the
  operator-chosen `--shard-license-id` (pick opaque values).

### Fixed (release tooling)

- The clean-VM matrix could prove `release.clean_vm_matrix` for any
  artifact, stub or age. Evidence now records `stub_sha256` and
  `source_commit`, and all VMs must agree on them. The gate accepts the
  matrix only when all of these hold:
  - it names the stub being judged;
  - its commit is an ancestor of HEAD, with no source changes since
    outside `release-evidence/`, `docs/` and `stub/prebuilt/`;
  - it is at most 14 days old;
  - each guest's build matches its W10/W11 name;
  - with `--release-artifact`, it covers that exact file.
- `scripts/vm_matrix_run.ps1` (VMware) ignored `-LaunchTimeoutSec` and
  reported crash dumps older than the launch. A `.vmx` path given as
  `-TargetVm` produced an evidence name the validator rejected. The launch
  now runs inside the guest harness with the timeout enforced, only dumps
  written after the launch count, and `-VmName` or the `.vmx` base name
  names the evidence. Hyper-V capture accepts `-Credential`.
- The Hyper-V capture recorded "clean" when Defender was not running.
- `docs/RELEASE_SCAN_RUNBOOK.md` now runs top to bottom, ending with the
  evidence commit and then promotion.

### Fixed

- Lifter (red-team RT-22): dead-flag elimination removed live flags across an
  8/16/32-bit SHL/SHR/SAR/ROL/ROR/SHLD/SHRD whose immediate count masks to
  zero (32, 96, 160, 224). The CPU masks those counts to 5 bits and changes
  no flag; the liveness analysis masked with 63 and recorded a flag kill, so
  `cmp; shl ecx, 32; setb` read a stale CF. The analysis and the emitters now
  take the masked count from one helper.
- Lifter (RT-47): `pushw imm8`, `pushw imm16` and `leavew` (66-prefixed) were
  lifted as their 64-bit forms, moving RSP by 8 where the CPU moves it by 2.
  PUSH, POP and LEAVE are now lifted only in their 64-bit operand-size
  encodings (checked on the instruction code, not the mnemonic), in the
  emitters and the stack analysis alike; the other forms stay native.
- Lifter (RT-48): a virtualized DIV/IDIV reported the true #DE cause where
  Windows, which decodes the divisor itself, reports something else (an
  AH/CH/DH/BH divisor is read from SPL/BPL/SIL/DIL, a memory divisor without a
  base register is always divide-by-zero, repeated prefixes are misread). Those
  encodings now stay native, so the status is the native one on every
  Windows build; canonical register and base-register memory divisors are
  still virtualized and report the same status as native.
- Lifter oracle (RT-49): `oracle.check` and friends now require the lifted
  program to HALT with 0, `check` compares all sixteen XMM registers, every
  checker takes `init_flags` to seed CF/PF/ZF/SF/OF in both engines, and
  `check_fault` requires a #DE at a DIV/IDIV with the Windows status, the
  GUEST_RIP and the register, flag and memory state at the fault (it accepted
  any fault and any nonzero HALT). Layouts that map guest memory over the
  reference VM's synthetic windows are refused. New random-state tests
  (`tests/test_lifter_random_state.py`) cover the instruction shapes the
  red-team mutation run found untested, and `tests/test_lifter_flag_liveness.py`
  compares random sequences with `optimize_flags` on and off.
- A fault inside a virtualized function was reported at an interpreter
  address with interpreter registers. Frame handlers, filters, the
  unhandled-exception filter and WER now see the original instruction's
  address, GPRs, RSP and XMM registers; a handler that resumes the fault
  retries the guest access. Vectored exception handlers still see the
  interpreter.
- Divide-by-zero or quotient overflow in a virtualized 8/16/32-bit DIV/IDIV
  terminated the process. They now raise `STATUS_INTEGER_DIVIDE_BY_ZERO` /
  `STATUS_INTEGER_OVERFLOW` at the division, as the native instruction does.
- Ordinary MSVC/Rust/Node executables were rejected as "malformed Guard CF":
  a load config with CFG instrumentation but no `GUARD_CF` header bit (CRT
  objects linked without `/guard:cf`) is valid and runs with CFG off. The
  packed output now keys CFG off the header bit, as the loader does, and no
  longer turns CFG on for images that never had it.
- Large executables exited with status 1 at startup: the stub locked its
  metadata buffers without raising the working-set floor, so `VirtualLock`
  hit `ERROR_WORKING_SET_QUOTA`. Every loader lock now grows the floor on that
  error and retries once; any other lock failure still aborts startup.
- Go executables were rejected because the Go linker emits an exception table
  that is not fully sorted. Only overlapping entries are rejected now; the
  table is sorted before the stub registers it.
- Inputs with an overlay (appended archives, launcher scripts, installer
  payloads) were packed with the overlay silently dropped. They are now
  refused with an explanation unless `--keep-overlay` is passed, which
  appends the overlay unchanged.
- The stub was linked with `/CETIBT`, which MSVC ignores (`LNK4044`), while the
  docs claimed CET-IBT preservation. The flag is removed and the docs and the
  stub self-check now state that only CET Shadow Stack is declared.
- A packed CFG DLL failed to initialise in a host process that does not
  enforce CFG (`SetProcessValidCallTargets` returns `ERROR_INVALID_PARAMETER`
  there). The stub skips call-target registration when the process does not
  enforce CFG or the image has no targets.
- GNU-linked DLLs were rejected because their import address table is 4-byte
  aligned. The packer and the stub's preload check now accept that alignment.
- Relocation-free `DYNAMIC_BASE` DLLs (pure export forwarders such as
  `python3.dll`) were rejected at pack time and again at load time. Only
  `DYNAMIC_BASE` combined with `RELOCS_STRIPPED` is rejected now.

- `--memory-guard` terminated ordinary large programs with exit status 13: the
  first fault into a guarded section locked a section-sized scratch buffer
  without raising the working-set floor. Memory guard now shares the loader's
  quota-aware lock (`stub/src/lock_quota.h`).
- `--memory-guard` crashed programs that register their own first-in-line
  vectored exception handler after startup (Node, the Go runtime). That handler
  ran ahead of the guard's, on a page that was still inaccessible, and recursed
  until the stack was exhausted. The image's imported
  `RtlAddVectoredExceptionHandler` now goes through a wrapper that re-registers
  the guard first.
- `--memory-guard` corrupted Go programs: after the guard resolved a page
  fault, Go's vectored continue handler treated the resumed access violation as
  its own panic and rewrote R8/R9. The guard now keeps a continue handler of
  its own first, which claims exactly the faults the guard resolved.
- `--tamper-monitor` killed any program built with Control Flow Guard at
  startup (`0xC0000409`): the monitor's worker thread was not a valid CFG call
  target. The stub now registers it before starting the thread.
- `--tamper-monitor` made the protected program's thread attach/detach TLS
  callbacks fire for the monitor's own worker thread. The loader's TLS
  dispatch now skips that thread.
- `scripts/vm_matrix_run.ps1` could not drive a VMware guest: it never passed
  the password of an encrypted VM (`LETHE_VMWARE_VM_PASS`), assumed `vmrun.exe`
  was on `PATH`, did not wait for VMware Tools, read the artifact path in the
  guest from a variable that was never set, and recorded "clean" when Defender
  was not running. `-SkipRevert` tests the guest in its current state.
- CI's "Build shard bootstrap" step could not configure: the bootstrap requires
  `LETHE_ORION_ACTIVATE_SHA256` and CI did not pass it. CI now binds the
  documented test digest.

### Added

- `--virtualize-all` virtualizes every function the lifter and its proofs
  accept in one step, with `--virtualize-exclude` and `--virtualize-hot-list`
  to keep chosen functions native. It needs the same acknowledgements as a
  saved selection. Coverage gaps are never acknowledged for you: the error
  lists the exact `--virtualization-gap` flags to add.
  `--acknowledge-padding-gaps` covers the gaps that are verified to be only
  `int3`/`nop` filler.
- The lifter virtualizes `movsd xmm, m64` and `movsd m64, xmm`, with
  Unicorn differential tests. On the production target, liftable functions
  rose from 3,693 to 3,806 of 4,328 (`lifter/BAIL_HEATMAP.md` round 4).
- The lifter virtualizes `psrldq`/`pslldq xmm, imm8` and
  `cvtdq2pd xmm, xmm/m64`. The conversion is exact and uses integer VM ops.
  Liftable functions on the production target rose from 3,806 to 3,887
  (round 5).
- The lifter virtualizes SSE2 scalar double code: `addsd`, `subsd`, `mulsd`,
  `divsd`, `maxsd`, `minsd`, `sqrtsd`, `comisd`, `ucomisd`, `cvtsi2sd` and
  `cvttsd2si`. Twelve new VM opcodes run the host instruction under the
  thread's own MXCSR. A stub built before this change cannot run them, and
  packing against one is refused. `tools/stub_mxcsr_audit.py` verifies that a
  built stub touches floating-point state nowhere else.
- Functions with a language handler can now be virtualized when a native
  call returns straight into their epilogue. The `add rsp / pop / ret` bytes
  at that return address stay native so stack unwinding is unchanged.
- With both, liftable functions on the production target rose from 3,887 to
  4,244 of 4,328 (98.1%, `lifter/BAIL_HEATMAP.md` round 6).
- The lifter virtualizes the 128-bit AND, OR and AND-NOT families (`pand`,
  `andps`, `orpd`, `pandn` and kin) and the qword unpacks (`unpcklpd`,
  `unpckhpd`, `punpcklqdq`, `punpckhqdq`), and all of these plus the XOR
  family now take a 128-bit memory operand. Liftable functions on the
  production target rose from 4,244 to 4,269 (98.6%, round 7).
- `tools/bench/`: repeatable benchmarks for startup (per-phase stub timing
  with `-DLETHE_BENCH_TIMING=ON`), VM dispatch and page size, memory-guard
  first touch, and packing. `promote_stub.py` refuses a timing build.
- CTest runs every native harness in `stub/tests` (anti-dump fault
  injection, key-scatter concurrency, bytecode pages, paged VM, crypto KAT on
  both engines, inflate differential), with vectors from the pytest
  generators.
- Opt-in native proofs: DLL forwarded, ordinal-only and 600 named exports
  through static and dynamic consumers, plus virtualized functions inside a
  packed DLL (`LETHE_RUN_NATIVE_DLL_EXPORTS=1`). Also a relocation delta
  above 32 bits and a sorted export index (`LETHE_RUN_NATIVE_EXPORT_INDEX=1`).
- Diagnostic stub builds (`-DLETHE_ENABLE_DIAG=ON`) record the source line and
  last error of the check that rejected the image (`S=99` in `lethe_diag.txt`).
- `tools/dev_shard_gate.py` and `tools/dev_shard_broker.py`: a loopback-only
  development gate and broker for the V3 server-shard protocol, so a
  shard-gated build can be packed, uploaded, granted and launched locally.
  Not a production backend: shards are held in memory and grants are
  unauthenticated.

### Security (shard server audit log)

- `audit prune` refuses to run unless the whole chain verifies, and
  compaction re-verifies every row it deletes, deletes only skeletons that
  this run's retention record covers, and binds the anchor to that record.
  Rows flagged pruned behind the server's back are reported instead of being
  deleted and anchored over. `audit head` exits 1, printing nothing to stdout,
  when the chain does not verify. (RT-11)
- `audit head` exports the head's time, tier, `retained_until_ms` and the
  anchor's seq. `retained_until_ms` is the earliest time compaction could
  remove the head: once every row up to it has expired, and never (`null`)
  if one of them is a chain record or kept forever, which under the default
  retention is every head. `audit verify --expect-head` fails when the anchor
  moved past a recorded head before that time, when no retention record
  covers it, when the anchor moved back, or when an old `SEQ:HASH` head was
  compacted away. (RT-12)
- Rows written before schema v3 are chained only by the new `audit
  backfill`, run once by the operator; starting the server and `audit verify`
  no longer chain anything, and `audit verify` uses a read-only connection.
  Backfill is refused for a log that was ever chained, including one whose
  key has rotated. (RT-31)
- Operator changes now write `admin` audit rows: `product add`, `publisher
  add`/`revoke`, `license update` (each changed field, old and new),
  `keys rotate`/`retire` and `metrics-token` (never the token). (RT-28)
- `audit rotate-key` rotates the audit-chain key: a new random key in
  `secrets/audit-chain-N.key` (wrapped under `[kms] secrets = "wrapped"`, and
  covered by `keys rewrap`) and a chained hand-over row MAC'd by the old key.
  Rows, head and anchor are MAC'd under the newest key, so an old copy of the
  key can no longer extend or replace the chain; a key for an epoch the chain
  never reached (cut-off rows, interrupted rotation) is reported. (RT-13,
  audit-chain key)
- The audit table gains an `epoch` column, and the head and anchor markers in
  `meta` change format. The shard server is unreleased, so the old markers
  are not read: a database written by an earlier development build reports
  them as modified.

## [0.1.0] - 2026-08-31

### Added

- Locked Python 3.12 development and optional GUI-build environments.
- Windows CI for Python tests, a clean native build, bootstrap compilation, and
  EXE/DLL regression round trips.
- Provenance manifests and explicit, acceptance-tested prebuilt promotion.
- Structural packed-output validation tied to live PE ranges.
- Apache-2.0 licensing, third-party notices, contribution guidance, and a
  private vulnerability-reporting policy.

### Changed

- The release-supported packing path is unmanaged x64 Windows EXEs.
- Anti-debug defaults to off; DLL, memory-guard, and remote-shard paths are
  explicitly experimental and are not release-approved.
- Output creation uses unique sibling staging and rejects source/output aliases.
- Shard uploads reject redirects and cap response sizes.
- Removed fake metadata, fake imports, fabricated strings, and fingerprint
  scrubbing intended to mislead inspection tools.

### Security

- Upgraded `cryptography` to 50.0.1.
- Hardened the experimental bootstrap against hash-to-execution replacement and
  centralized sensitive-buffer cleanup.

[Unreleased]: https://github.com/zaehuncho/Lethe/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/zaehuncho/Lethe/releases/tag/v1.0.0
[0.1.0]: https://github.com/zaehuncho/Lethe/releases/tag/v0.1.0
