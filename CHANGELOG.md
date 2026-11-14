# Changelog

All notable changes to Lethe are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
