# Changelog

All notable changes to Lethe are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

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

- Both GUIs have a "Keep appended data" toggle for `--keep-overlay`.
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

[0.1.0]: https://github.com/zaehuncho/Lethe/releases/tag/v0.1.0
