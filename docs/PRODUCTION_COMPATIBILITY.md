# Lethe production compatibility gate

Production readiness is declared in
[`production_compatibility.json`](production_compatibility.json). The file is
machine-validated. The `v1` scope covers unmanaged x64 EXE and DLL packing
with experimental features off. It requires the native evidence of both, and
clean-VM evidence for the exact packed EXE (`--release-artifact`,
`--vm-matrix`) and the exact packed DLL (`--release-dll-artifact`,
`--dll-vm-matrix`); it accepts unsigned v1 qualification artifacts. The `all`
scope covers the full development EXE and DLL contract, the VM and the runtime
hardening rows included.

The declaration is not a test counter. A feature marked `proven` must name
repository evidence. Native runtime features can additionally name
`native_checks`; those checks must appear as passed in evidence from the exact
stub under test. Evidence from a tracked-dirty source tree is rejected for a
release claim.

## Runtime-hardening rows

Each opt-in runtime-hardening feature has its own row, all `experimental`
until a clean-Windows capture proves them:

| Row | Options | Applies to |
|---|---|---|
| `hardening.anti_debug` | `--anti-debug on` | EXE, DLL |
| `hardening.memory_guard` | `--memory-guard`, `--memory-guard-evict` | EXE |
| `hardening.memory_guard_bind` | `--memory-guard-bind` (captured with `--anti-debug on --memory-guard`) | EXE |
| `hardening.tamper_monitor` | `--tamper-monitor` | EXE |
| `hardening.process_hardening` | `--process-hardening` | EXE |

The gate derives a row's status; the declaration never claims `proven`. A row
is proven only when its `native_checks` passed in the corpus evidence, its own
clean-VM matrix `release-evidence/vm_matrix_feature_<suffix>.json` (for
example `vm_matrix_feature_anti_debug.json`; directory
`--feature-vm-matrix-dir`) validates for that feature, the judged stub and the
source commit, and `--release-feature-artifact <row>=<packed EXE>` names the
file it was captured for, whose PackInfo flags must include the row's options.
`hardening.memory_guard_bind` is proven only with or after
`hardening.anti_debug` and `hardening.memory_guard`.

Promotion into v1 is **approved opt-in**: the flag becomes allowed in
`--v1-release` builds and stays off unless the publisher asks for it. It is
one reviewed change in two places, `packer/container.V1_PROMOTED_ROWS` and
`tools/production_gate.V1_EXCLUDED_FEATURES`, which
`tests/test_v1_promotion.py` keeps consistent; the gate refuses to run if
they disagree. No row is promoted yet, so v1 still excludes every hardening
option. See `docs/RELEASE_ENGINEERING_V2.md` §3.3.

## Current native corpus

`build_production_corpus.ps1` creates purpose-built unmanaged x64 EXE
fixtures, the round-trip EXE/CFG harnesses, and guarded DLL lifecycle fixtures:

- `compat_core_exe.exe` has real RCDATA, a DIR64 function pointer, a deliberately
  unusual preferred base, and DYNAMICBASE. It proves `FindResourceW`, relocation,
  and a non-preferred runtime base together.
- `compat_delay_exe.exe` has a real `/DELAYLOAD:compat_dependency.dll` directory
  and current MSVC GuardCF/XFG/CastGuard/volatile-metadata load config. Its flags
  must not be weakened to make the fixture pack.
- `sample_exe.exe` proves static TLS data/callbacks, worker-thread TLS
  initialization, x64 C++ exception unwinding, imports, and exact exit parity.
- `return_entry_exe.exe` proves a custom entry point can return process status
  37 through the packed loader.
- `cfg_suppression_host.exe` is a GuardCF EXE with export suppression enabled.
  Its packed form must still fail fast when a suppressed export target is
  called, proving that the negative mitigation behavior survives packing.
- `sample_dll.dll` preserves its unmodified GuardCF table, including
  export-suppressed GFIDs. Dynamic, static-import, pre-existing-thread, and
  eight-cycle unload/reload hosts compare packed behavior with the original.
- Auxiliary DLLs cover `/NOENTRY`, rejected `DLL_PROCESS_ATTACH`, C++ x64
  unwind, TLS-free `DisableThreadLibraryCalls`, and 64-byte TLS alignment.
- `resource_offset_dll.dll` places its resource root 0x40 bytes inside the
  owning section. The corpus requires exact source/packed DataDirectory
  geometry and matching `FindResourceW`/`LoadResource` bytes.
- `compat_delay_dll.dll` carries a real GuardCF `/DELAYLOAD` and unload IAT.
  Its host proves the dependency is absent before the first delayed call,
  loaded by that call, explicitly unloaded, and clean over eight reloads.
- The hardening lanes pack `sample_exe.exe` once per runtime-hardening option
  (and `sample_dll.dll` with `--anti-debug on`) and require the packed file's
  output and exit status to match the original. They emit the
  `<kind>.hardening.<feature>.pack` / `.runtime` ids the `hardening.*` rows
  name. With `-V1` only promoted rows run, packed with `--v1-release`.

The DLL lane is no longer blocked on ordinary exports, static consumers,
loader-preloaded dependencies, TLS, x64 unwind, offset-root resources, or
DLL delay-load. It remains non-release while the matrix records hardening,
provenance, and clean-VM rows as non-proven. Supported generated-thunk XFG
hashes are lifted and re-emitted; unsupported or unbound load-config families
remain fail-closed rather than being silently dropped.

The harness captures the packer's stdout and stderr independently. Runtime
stdout, stderr, and exit code are recorded in JSON even when the packed process
fails before `main`.

```powershell
.\tests\build_production_corpus.ps1 -OutDir .test-production-corpus
.\tests\production_corpus.ps1 `
  -StubPath .\stub\build\Release\lethe_stub_x64.dll `
  -BuildDir .test-production-corpus `
  -EvidencePath .test-production-corpus\evidence.json

python tools\production_gate.py `
  --scope exe `
  --evidence .test-production-corpus\evidence.json
```

Use `--scope dll` for the DLL contract and `--scope all` for the complete
product claim. Both remain red while any required DLL row is non-proven.
`--validate-only` checks schema and evidence references without
claiming readiness; CI runs that mode so the red development declaration stays
machine-readable while work continues.

## LLVM obfuscation pass toolchain

The compile-time obfuscation layer (`obfuscation/src/LetheObfuscation.cpp`,
see `obfuscation/README.md`) is a separate component from the packer/stub
contract above and is **not** part of the `production_compatibility.json`
EXE/DLL gate. It records its own toolchain pin here because it is native
code with the same "build with the exact version you load it into" hazard
as the stub.

- **Supported toolchain: LLVM / Clang 18.1.8**, from the
  `clang+llvm-18.1.8-x86_64-pc-windows-msvc` release archive (the installer
  lacks the development files). Other versions are unverified.
- Status: **built and validated on Windows.** The pass runs as the standalone
  `lethe-obf` driver between two clang-cl steps; the `-fpass-plugin` route does
  not work with prebuilt Windows LLVM, which exports no symbols to plugins.
  No compiled artifact is checked in. `obfuscation/build_windows.ps1` builds it
  and `obfuscation/BUILD.md` gives the flow. The differential oracle
  (`obfuscation/tests/test_oracle.py`) is a correctness gate for the pass's
  transforms, not a replacement for this document's packer/stub production
  gate.

## What a green result means

A green gate proves only the declared first-party corpus at the recorded source
and stub hashes. Release approval additionally requires the clean-VM,
scanner, and application-workflow evidence named in the matrix. The gate must
remain red until those records exist; changing a status without supplying its
named evidence is not a valid release action.
