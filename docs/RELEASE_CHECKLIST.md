# Lethe release checklist

Use this checklist for a candidate intended to leave the development machine.
Passing it establishes a recorded release gate, not universal security or
compatibility.

Lethe v1 targets supported unmanaged Windows x64 EXEs. Use `--v1-release`
when packing the release EXE. DLL packing, server shards, selected-function
virtualization, anti-debug, process hardening, memory guard, the tamper
monitor and LLVM obfuscation are outside the v1 release profile.

## 1. Establish provenance

- Start from the intended commit and record `git rev-parse HEAD`.
- Review `git status --short`; explain every tracked and untracked change.
- Use Python 3.12, VS2022 x64/MSVC, and the committed `uv.lock`.
- Do not release the inherited prebuilt while its manifest says
  `legacy-unverified`; replace it through the clean promotion flow below.
- Supply the full intended commit to the staging tool. Abbreviated commits,
  tracked changes, untracked files, a mismatched checkout, or an unlocked
  interpreter fail before any build starts.
- Keep builder tokens and PEM material in the shell's secret source. Do not put
  real values in `.env.example`, command history, manifests, or logs.

## 2. Run automated tests

```powershell
uv sync --frozen --group dev
uv run pytest -q -p no:cacheprovider `
  --ignore=tests/test_lifter.py `
  --ignore=tests/test_lifter_internal_calls.py `
  --ignore=tests/test_lifter_native_runtime.py `
  --ignore=tests/test_lifter_scalar_batch.py
uv run pytest tests/test_lifter.py tests/test_lifter_internal_calls.py `
  tests/test_lifter_native_runtime.py tests/test_lifter_scalar_batch.py `
  -q -p no:cacheprovider -p no:faulthandler
```

Record the command output and exact pass/skip counts. A skipped optional
dependency is not a validated subsystem.

Check source policy on the exact candidate commit with
`uv run python tools/release_check.py --source-only`. Run the full
`uv run python tools/release_check.py` after the approved stub and manifest
are committed.

## 3. Preflight the native candidate

Choose and record a hexadecimal opcode-shuffle seed so the candidate can be
reproduced during investigation. Use exactly 64 hex digits (32 bytes):
`promote_stub.py` accepts any even-length seed, but packing with
`--virtualize-function` refuses a stub whose seed is not 32 bytes. The
preflight is read-only.

```powershell
$commit = (git rev-parse HEAD).Trim()
$seed   = '<recorded 64-hex-digit seed>'
.\.venv\Scripts\python.exe .\tools\promote_stub.py `
  --source-commit $commit `
  --shuffle-seed $seed `
  --dry-run
```

The full staging run creates a new, previously nonexistent staging directory.
It performs a fresh VS2022 x64 Release build with `/W4 /WX /Brepro`, verifies
MSVC and the committed Python 3.12 lock, runs non-empty CTest, then runs the
EXE round trip and native EXE corpus against one immutable stub SHA-256. The
`v1-exe` gate requires evidence for that stub and the exact packed EXE.

```powershell
$evidenceCommit = (git rev-parse HEAD).Trim()
$packedExe = (Resolve-Path release\App.packed.exe).Path
.\.venv\Scripts\python.exe .\tools\promote_stub.py `
  --source-commit $evidenceCommit `
  --shuffle-seed $seed `
  --scope v1-exe `
  --release-artifact $packedExe `
  --stage-dir .test-release-candidate
```

The staging run reads `release-evidence/vm_matrix.json` from the clean tree,
so the clean-VM capture and its evidence commit come first. Follow
[`RELEASE_SCAN_RUNBOOK.md`](RELEASE_SCAN_RUNBOOK.md) top to bottom: it builds
the scan stub with the same flags and seed, captures the three VMs, commits
the evidence, and then runs this staging step from the evidence commit.

Each command result is stored under `evidence/` with the source commit and
artifact SHA-256. The candidate manifest is written atomically only after every
gate passes and hashes every evidence record. Failed gates leave diagnostics,
but no approved candidate manifest.

## 4. Validate the real application

- Pack the intended unmanaged x64 EXE with `--v1-release` and supply the
  freshly built stub via `--stub-path`.
- Exercise startup, shutdown, worker threads, exceptions, resources, updates,
  and application-specific workflows.
- Inspect the output's architecture, imports, section protections, signature
  state, and mitigation flags. Basic GuardCF tables, including exact
  suppressed/export-suppressed GFID metadata, must remain present and pass the
  native negative test. Unsupported load-config families, XFG metadata for
  generated thunks, and any unbound outer mitigation clone must fail the release
  matrix; a successful pack must never imply that CFG was silently removed.
- Retain an unpacked, symbolized canary for support and rollback.

## 5. Experimental feature containment

- Use `--v1-release` to reject experimental build options. The production
  gate also checks the packed EXE's container before accepting VM evidence.
- Treat DLL native evidence as proof only for the declared guarded fixture
  envelope. Do not call DLL release-supported until generated-thunk XFG
  coverage, clean provenance, and the clean-VM matrix are green. Offset-root
  resources and DLL delay imports are covered only by the declared native
  fixtures and still require real-application validation.
- Do not ship server-shard mode until its backend contract, TLS policy, signed
  launcher, denial paths, and signed application launch pass an external
  end-to-end acceptance gate.

## 6. Stage, review, sign, and scan

- The staging tool and CI workflow never modify
  `stub/prebuilt/lethe_stub_x64.dll` or its tracked manifest. The legacy
  `build_stub.ps1 -Promote` switch fails closed.
- The `v1-exe` matrix must be green. The `all` matrix is the broader
  development compatibility gate. `--validate-only` validates the schema.
- Review the staged DLL, manifest, and hashed evidence as one indivisible unit.
- Publication remains a separate reviewed operation after the v1 gate passes.
- For v1 qualification, use the exact packed EXE. The publisher can choose
  to sign after packing. If the qualification EXE carries a signature, verify
  its signature and timestamp chain on a clean machine.
- Run current Windows Defender scans and launch/runtime smoke tests on a clean VM
  (`RELEASE_SCAN_RUNBOOK.md`). The gate accepts that evidence only for the stub
  it judges, an unchanged source tree, at most 14 days old, and, with
  `--release-artifact`, only for the exact packed artifact.
- Canary the exact artifact hashes before wider distribution.

## 7. Release record

Record source commit, lockfile hash, toolchain versions, shuffle seed, native
manifest, packed artifact hash, signature status, automated test logs,
functional owner approval, Defender evidence, and rollback artifact. Include
signing identity and timestamp for a signed qualification artifact. A changed hash requires repeating artifact-specific gates.
