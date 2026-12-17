# Lethe release checklist

Use this checklist for a candidate intended to leave the development machine.
Passing it establishes a recorded release gate, not universal security or
compatibility.

Lethe v1 targets supported unmanaged Windows x64 EXEs. Use `--v1-release`
when packing the release EXE. DLL packing, server shards, selected-function
virtualization, anti-debug, process hardening, memory guard, the tamper
monitor and LLVM obfuscation are outside the v1 release profile.

## 0. Open items before the next release (as of 2026-12-14)

Status on `feat/shard-server`. Strike each item through with its commit as it
lands. Owner work lists: the internal key-binding work list,
the internal VM redesign work list.

**v1 (plain EXE and DLL packing, `--v1-release`)**

- [x] Review and merge `lane/rr-loader` (RR-9, 10, 13, 25, 29, 30, 31, 33, 35,
      46, 47). Its automated review was blocked by the safety filter, so it
      needs a human review. It moves the container to format 3: packer and stub
      must come from the same tree, and the metadata AAD vectors change.
      Conflicts with `feat/shard-server` are resolved on `merge/rr-loader`
      (full suite and native tests pass). Reviewed by the owner 2026-12-16 and
      fast-forwarded into `feat/shard-server`.
- [ ] Promote a stub built from the merged tree (sections 3 and 6). The tracked
      `stub/prebuilt` DLL still imports `bcrypt.dll`, so every pack made with it
      loads a `bcrypt.dll` planted next to the EXE (RR-3, high). Only the owner
      runs `promote_stub.py`.
- [ ] Clean-VM matrix and Defender scans for that stub, the release EXE and the
      release DLL (`vm_matrix_run.ps1` once plain, once with `-DllHost`)
      (`RELEASE_SCAN_RUNBOOK.md`).
- [ ] Identity checks on the release EXE (section 4).
- [ ] `CHANGELOG.md` [Unreleased] reviewed and dated.

Not v1 blockers: RR-1 and RR-2 (key binding) also apply to plain packs, but a
plain pack's key is in the file anyway (RR-45: plain packs unpack statically
without running), so v1 makes no claim they would break. The docs say so.

**Server shard (outside v1; a later release)**

- [ ] Key-binding fix: RR-1, RR-2, RR-8, RR-27
      (the internal key-binding work list). Until it lands, a third party can
      patch the stub of a distributed shard pack and still have licensed launches
      decrypt it.
- [ ] A focused red-team re-check of the loader and key-binding changes.
- [ ] Re-pin and run V3 qualification (`tools/qualify_v3_pipe_exe.py
      --write-profile`, then a full qualification run). It qualifies the
      deprecated static mode; replace it with launch-bound qualification.
- [ ] The external end-to-end acceptance gate in section 5.

**Owner decisions (experimental features, off by default)**

- [x] Memory guard fail-closed scope: narrowed. The process takes over its own
      restricted threads; threads it cannot take over still fail closed
      (`docs/MEMGUARD_CYCLING_DESIGN.md` §8 item 4a).
- [x] Tamper monitor (RR-40): narrowed. The stub IAT is no longer covered, so
      overlay or shim IAT hooks do not trip it; the stub's `.text` and the rest
      of `.rdata` stay fail-closed (`docs/ANTIDEBUG_DESIGN.md`, RR-40 section).
      Promoted for 1.0.0 as approved opt-in; still untested against a real
      overlay, a compatibility shim and a third-party security product (the
      README says so).
- [x] `--process-hardening` (RR-14): decided. The default keeps the
      application folder in the DLL search, as the publisher's install
      directory: Windows has no default search order that puts System32 before
      it, and dropping it breaks programs that load their own DLLs by bare
      name. Each pack prints a note. `--strict-dll-search` (approved
      opt-in for 1.0.0) makes later bare-name loads of system DLL names bind System32
      (`docs/PROCESS_HARDENING.md`).
- [x] Promotion means approved opt-in (owner, 2026-12-16): a promoted option
      is allowed in `--v1-release` and stays off unless the publisher asks.
- [x] All five `hardening.*` rows promoted for 1.0.0 (owner, 2026-12-16),
      each with a Windows Sandbox capture of a `--v1-release` pack.
- [ ] Run the features' native suites inside the clean guest too (so far they
      ran on the development machine only).
- How to promote a row: capture
      it with `scripts/vm_matrix_capture_all.ps1` (or `vm_matrix_run.ps1
      -Feature`), run the gate with `--release-feature-artifact ROW=PATH`, then
      add the row to `packer/container.V1_PROMOTED_ROWS` and remove it from
      `tools/production_gate.V1_EXCLUDED_FEATURES`. Run the feature's native
      suites on the clean guest as well:
      `tests/test_antidebug_false_positives_native.py` elevated (anti-debug),
      `tests/test_memguard_compat_native.py` with
      `LETHE_RUN_NATIVE_MEMGUARD_COMPAT=1` (memory guard),
      `tests/test_tamper_monitor_native.py` (tamper monitor).
- [x] Virtualization (route b, the lifter-accepted subset) promoted for
      1.0.0 (owner, 2026-12-16): `--v1-release` admits `--virtualize-function`
      and `--selection-args` in the block format with pack-time verification
      always on; Unicorn stays the verification engine, installed with the
      `virtualize` dependency group and never shipped in a packed program.
- [x] `--strict-dll-search`, `--virtualize-paged`, `--virtualize-all` and
      compile-time obfuscation promoted for 1.0.0 (owner, 2026-12-16), each
      with its own gate row, corpus lanes and Sandbox capture. The server
      shard, tracing and bind stay out.

**Later (v2)**

- [ ] Daedalus VM redesign (RT-8, RR-4): the internal VM redesign work list.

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

Then the opt-in native DLL proofs, against the candidate stub:

```powershell
$env:LETHE_NATIVE_STUB = '<candidate>\lethe_stub_x64.dll'
$env:LETHE_RUN_NATIVE_DLL_EXPORTS = '1'
$env:LETHE_RUN_NATIVE_DLL_LIFECYCLE = '1'
$env:LETHE_RUN_NATIVE_DLL_REALWORLD = '1'
uv run pytest tests/test_dll_exports_native.py tests/test_dll_lifecycle_native.py `
  tests/test_dll_realworld_native.py `
  -q -p no:cacheprovider -p no:faulthandler
```

Then the load soak for the runtime-protection fail-closed path, against the
same candidate stub. It saturates every logical core and repeats each detection
plus clean, unattacked runs, so it measures the exit-code race and the
false-positive rate directly (300+ seconds; do not run it on a machine that
must stay responsive):

```powershell
$env:LETHE_NATIVE_STUB_PATH = '<candidate>\lethe_stub_x64.dll'
$env:LETHE_RUN_LOAD_SOAK = '1'
uv run pytest tests/test_tamper_monitor_load.py -q -p no:cacheprovider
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
round trip and the native corpus with `-V1` (every EXE and DLL packed with
`--v1-release`) against one immutable stub SHA-256. The `v1` gate requires
evidence for that stub, the exact packed EXE and the exact packed DLL.

```powershell
$evidenceCommit = (git rev-parse HEAD).Trim()
$packedExe = (Resolve-Path release\App.packed.exe).Path
$packedDll = (Resolve-Path release\dll\sample_dll.dll).Path
.\.venv\Scripts\python.exe .\tools\promote_stub.py `
  --source-commit $evidenceCommit `
  --shuffle-seed $seed `
  --scope v1 `
  --release-artifact $packedExe `
  --release-dll-artifact $packedDll `
  --stage-dir .test-release-candidate
```

The staging run reads `release-evidence/vm_matrix.json` (EXE) and
`release-evidence/vm_matrix_dll.json` (DLL) from the clean tree,
so the clean-VM capture and its evidence commit come first. Follow
[`RELEASE_SCAN_RUNBOOK.md`](RELEASE_SCAN_RUNBOOK.md) top to bottom: it builds
the scan stub with the same flags and seed, captures the clean VM(s), commits
the evidence, and then runs this staging step from the evidence commit.

Each command result is stored under `evidence/` with the source commit and
artifact SHA-256. The candidate manifest is written atomically only after every
gate passes and hashes every evidence record. Failed gates leave diagnostics,
but no approved candidate manifest.

## 4. Validate the real application

- Pack the intended unmanaged x64 EXE or DLL with `--v1-release` and supply
  the freshly built stub via `--stub-path`. Load a DLL through its real hosts.
- Exercise startup, shutdown, worker threads, exceptions, resources, updates,
  and application-specific workflows.
- Inspect the output's architecture, imports, section protections, signature
  state, and mitigation flags. Basic GuardCF tables, including exact
  suppressed/export-suppressed GFID metadata, must remain present and pass the
  native negative test. Unsupported load-config families, XFG metadata for
  generated thunks, and any unbound outer mitigation clone must fail the release
  matrix; a successful pack must never imply that CFG was silently removed.
- Retain an unpacked, symbolized canary for support and rollback.
- Run `python tools/identify_lethe.py release\App.packed.exe`: the verdict must
  be `lethe` with the identity record, and its stub build id must match the
  promoted stub's (`identify_lethe.py stub\prebuilt\lethe_stub_x64.dll`).
- Run `python tools/payload_leak_audit.py --stub <stub.dll> <original.exe>
  <packed.exe>`: no content leak. Review what `--strict` reports about copied
  header fields (RR-23, RR-26) and record whether you accept it.

## 5. Experimental feature containment

- Use `--v1-release` to reject experimental build options. The production
  gate also checks the packed EXE's container before accepting VM evidence.
- DLL native evidence proves the declared fixture envelope (the corpus
  `dll.*` rows, the lifecycle and real-world suites). Offset-root resources
  and DLL delay imports still need validation in the real application.
- Do not ship server-shard mode until its backend contract, TLS policy, signed
  launcher, denial paths, and signed application launch pass an external
  end-to-end acceptance gate.

## 6. Stage, review, sign, and scan

- The staging tool and CI workflow never modify
  `stub/prebuilt/lethe_stub_x64.dll` or its tracked manifest. The legacy
  `build_stub.ps1 -Promote` switch fails closed.
- The `v1` gate must be green (EXE and DLL). The `all` matrix is the broader
  development compatibility gate. `--validate-only` validates the schema.
- Review the staged DLL, both manifest forms (release-stem and DLL-adjacent
  virtualization provenance), and hashed evidence as one indivisible unit.
- Publication remains a separate reviewed operation after the v1 gate passes;
  publish the DLL and both manifests together.
- For v1 qualification, use the exact packed EXE and DLL. The publisher can choose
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
