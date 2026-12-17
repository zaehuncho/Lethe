# Release Engineering v2 (2026-11-03)

**Status:** authoritative release-engineering spec. Closes the five
DLL-mode promotion rows + automates the clean-VM Defender gate.

Lethe's release discipline today is checklist-based (`docs/RELEASE_CHECKLIST.md`
+ `tools/production_gate.py` + `production_compatibility.json`). This
document specifies the automation layer that promotes manual steps to
CI gates, closes the "legacy-unverified" stub manifest, and defines the
multi-Windows Defender evidence trail. For the Lethe v1 unmanaged EXE
release profile, see [the v1 checklist](RELEASE_CHECKLIST.md), including the
unsigned qualification path.

---

## §1 Release gate structure

A release is **ready to ship** when every gate below is green and
evidence is recorded under `evidence/<version>/`.

| # | Gate | Owner | Pass criteria | Evidence path |
|---|---|---|---|---|
| 1 | Core pytest suite | engineering | 100% pass, 6 skipped expected | `evidence/<ver>/tests/pytest_core.log` + `.hash` |
| 2 | Lifter pytest suite | engineering | 100% pass | `evidence/<ver>/tests/pytest_lifter.log` + `.hash` |
| 3 | Stub CTest suite | engineering | 100% pass | `evidence/<ver>/tests/ctest_stub.log` + `.hash` |
| 4 | Stub rebuild + hash | release manager | Reproducible rebuild from clean source; hash matches tracked prebuilt | `evidence/<ver>/build/stub_dll.hash` |
| 5 | Clean-VM Defender scan (×3 Windows versions) | release manager | 0 detections, 0 quarantines on each VM | `evidence/<ver>/defender/<win_build>/scan.log` + `.hash` |
| 6 | Authenticode signing | release manager | Timestamp-valid, chain-verifies | `evidence/<ver>/signing/authenticode.log` |
| 7 | Production gate (`tools/production_gate.py --scope all`) | automation | Exit 0 | `evidence/<ver>/gate/production_gate.log` |
| 8 | LLVM obf oracle (if enabled) | engineering | 81 cases green | `evidence/<ver>/obf/oracle.log` |
| 9 | Server shard v3 qualification | automation | commit hash in `venice_server_shard_v3_qualification.json` matches `HEAD` | `evidence/<ver>/shard/qualification.log` |
| 10 | Evidence manifest signed | release manager | Signed `.json` listing every artifact + hash | `evidence/<ver>/manifest.json` + `.sig` |

Non-green on any gate → not shippable. Gate overrides require a
documented exception in `evidence/<version>/exceptions.md` signed by
the release manager.

---

## §2 Clean-VM Defender automation

### 2.1 VM topology

One clean current Windows 11 guest is required, and others are optional:

- **W11-24H2 or W11-25H2** (required, either one): Windows 11 24H2 (build
  26100) or 25H2 (build 26200). 25H2 is 24H2 plus an enablement package, on
  the same servicing branch, so the two share their loader and kernel. The
  validator's default requirement is `w11-24h2|w11-25h2`.
- **W10-22H2** (optional): Windows 10 22H2, build 19045.
- The other Windows 11 label, when both are captured, is optional too.

An optional guest is not needed for the gate, but every guest in the matrix
is validated, and one that fails blocks the release. Extra coverage can stop
a release; it can never excuse one.

**Decision (2026-12-16).** The release matrix was three guests: W10-22H2,
W11-23H2 and W11-24H2. It is now one required guest, for two reasons. The
owner has one VM and room for one Windows image. W11 23H2 Home and Pro
stopped receiving updates in November 2025, and 24H2 Home and Pro in October
2026, so the old list no longer named the release users run. The cost is
coverage: without a W10-22H2 guest, Windows 10 is not checked on a clean
machine before a release, and the release notes must say so. Windows 10 is
the oldest loader and kernel Lethe supports, so it is the first optional
guest worth adding when there is room for it.

**Decision (2026-12-16, later the same day).** The required guest may be
Windows Sandbox (`vm_matrix_run.ps1 -Hypervisor sandbox`). The owner's VM is
stuck in an update loop and the machine has no room for another, so a VM
capture is not possible before v1. A Sandbox is a fresh Windows on every
start, which is what a clean VM is for, but it differs from one in ways the
release notes must state:
- Its Windows build is whatever its image is, not a version chosen for the
  release; on the development host (build 26300) the Sandbox reports 26100,
  so the required guest is W11-24H2 and the requirement became 24H2 or 25H2.
- Defender is disabled in a new Sandbox. The capture turns it on, waits for
  real-time protection, and refreshes signatures directly from Microsoft
  (Windows Update is off in a Sandbox); the evidence records the running
  state and signature age as usual, and a stopped Defender still fails.
- The program runs as the Sandbox's own signed-in user (an administrator),
  not as a standard user on a configured machine.
A real 24H2 or 25H2 VM replaces it whenever there is one, with no code
change.

Each VM:
- Fresh install, no third-party AV
- Defender real-time + cloud protection enabled (default consumer posture)
- Admin PowerShell + Lethe test harness installed
- Snapshot taken at this state (`baseline` snapshot)

### 2.2 Scan workflow

```powershell
# Reset to baseline snapshot (ensures identical state each run)
Checkpoint-VM -Name $vm -SnapshotName baseline-restore
Restore-VMSnapshot -Name baseline -VMName $vm -Confirm:$false
Start-VM -Name $vm

# Copy packed artifacts to VM via SMB or VM-to-host file share
Copy-Item -Path "release\*" -Destination "\\$vmhost\scan-staging\$ver"

# Execute scan on VM
Invoke-Command -VMName $vm -ScriptBlock {
    param($StagingPath)

    # Full detections first-pass
    & "C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" `
        -Scan -ScanType 3 -File $StagingPath -DisableRemediation
    $exitCode = $LASTEXITCODE

    # Full detections + quarantine simulation
    Get-MpThreatDetection |
        Where-Object { $_.Resources -like "*$StagingPath*" } |
        Export-Csv -Path "C:\scan-results\threats.csv" -NoTypeInformation

    # Signature version at scan time
    Get-MpComputerStatus |
        Select-Object AMEngineVersion, AntivirusSignatureVersion, AntispywareSignatureVersion |
        ConvertTo-Json | Out-File "C:\scan-results\engine.json"

    return @{ ExitCode = $exitCode; Detections = (Get-MpThreatDetection).Count }
} -ArgumentList "C:\scan-staging\$ver"
```

### 2.3 Pass / fail criteria

- **Pass:** `ExitCode == 0` AND `Detections == 0` on every VM in the matrix,
  which always includes W11-24H2 or W11-25H2
- **Fail:** any detection on any VM → gate 5 red → not shippable

Evidence stored:

```
evidence/<ver>/defender/
├── W11-24H2/
│   ├── scan.log         # MpCmdRun stdout
│   ├── threats.csv       # Get-MpThreatDetection output (empty if clean)
│   ├── engine.json       # Signature + engine version
│   └── sha256.hash       # of this directory's contents
└── <optional guest>/ ... # W10-22H2, W11-24H2, when captured
```

### 2.4 CI integration

Topology options (pick one, pin in `tools/release_check.py` config):

**Option A — Self-hosted runner on an owner-controlled box (ruled out):**
- One physical machine with Hyper-V + the release VM (and any optional guests)
- GitHub Actions self-hosted runner installed on the host
- **Not for a public repository** (red-team R3-CI-2): a fork's pull request
  can name the runner's labels in `runs-on:` and run its own code on the
  release host. `tools/release_check.py` rejects `self-hosted` in any
  workflow. Only reconsider it for a private mirror that takes no outside
  pull requests.

**Option B — Azure VMs provisioned per release:**
- GitHub Actions workflow spins up the VMs via Azure CLI
- Scan runs, logs collected, VMs destroyed
- Cost scales with the number of guests

**Option C — Local release-manager-runs-it (interim):**
- Documented runbook in `docs/RELEASE_SCAN_RUNBOOK.md`
- Release manager executes manually; signs the evidence manifest
- Use only as bridge to A or B

Current: **Option C**, with the capture in Windows Sandbox (§2.1). Option B
is the automated path if one is ever wanted.

A candidate staged by `.github/workflows/release-candidate.yml` is fetched by
run id, never by artifact name alone (`gh run download <run-id> -n
lethe-native-candidate-<sha>`): a fork's run can upload an artifact with the
same name (R3-CI-7). The workflow refuses a commit that is not on `main`
and any input that is not a plain value, and runs in the `release`
environment, which should have the owner as a required reviewer.

### 2.5 False-positive handling

When a scan comes back dirty on a release that's otherwise green:

1. **Reproduce** — re-run the scan on a different baseline snapshot to rule out stale definitions
2. **Diff definitions** — note the Defender signature version in `engine.json`; compare against the last-clean release's definitions
3. **Isolate** — pack each component separately (daedalus-only, no-anti-debug, etc.) to narrow which transformation triggers
4. **Appeal to Microsoft** — submit through the [Microsoft Security Intelligence portal](https://www.microsoft.com/en-us/wdsi/filesubmission) with the signed binary + explanation. First-party publisher appeals are typically resolved in 1-5 business days
5. **Workaround** — if appeal is slow and a release is urgent, disable the specific transformation that triggers (document in `evidence/<ver>/exceptions.md`) and ship a reduced-protection release while the appeal is open
6. **Cross-check VirusTotal** — not a release gate (too many false positives from obscure engines), but useful signal for a trend check

### 2.6 Scan cadence

- **Every release candidate** — before Authenticode signing
- **Nightly against latest Defender definitions** on the current release — early warning for regressions due to new definitions
- **Weekly against the last three releases** — detect retroactive definition changes

---

## §3 DLL mode promotion checklist

Five blocker rows (§3.3 is now one row per runtime-hardening feature). Each
row has a specific closure recipe below.

**Decision (2026-12-15, see the internal DLL promotion work list §2).** Plain DLL
packing is promoted on rows 3.1, 3.4 and 3.5 only. Rows 3.2 and 3.3 stay
open, but as gates on the VM and the runtime layers (in both EXE and DLL
mode), not on DLL packing.

### 3.1 Row: `mitigation.load_config_cfg_xfg`

**State:** ✓ shipped this session (XFG + selected-fn virt now works).

**Closure recipe:**
1. ✓ Hash lift plumbing in `packer/cfg_preservation.py`
2. ✓ Thunk-layout emission in `packer/virtualize._build_generated_sections`
3. ✓ Gate flip in `cfg_preservation.build_cfg_preservation_plan`
4. ✓ Accept test in `tests/test_xfg_virtualization_preflight.py`
5. **TODO: flip row to `proven` in `production_compatibility.json`** when the
   clean-VM matrix shows `dll.guardcf.suppression` and the XFG preflight green
   on the matrix (W11-24H2 or W11-25H2 required, Windows Sandbox allowed; §2.1)
   (decided 2026-12-15; this replaces the
   earlier "two-week bake", which was never recorded and measured nothing).

### 3.2 Row: `virtualization.selected_functions`

**State:** scalar int subset only; see `lifter/EXTENSION_PLAN.md`.

**Closure recipe:**
1. Pick one or both tracks from `lifter/EXTENSION_PLAN.md`
2. Expand `tests/test_native_virtualization_corpus.py` with the new tracks' fixtures
3. Flip row when corpus covers the real-binary bail distribution (per `lifter/BAIL_HEATMAP.md`, exception-frame support alone covers 73%)

### 3.3 Rows: `hardening.*` (one per runtime-hardening feature)

**Decision (2026-12-16).** The shared `hardening.runtime_layers` row is split
into one row per feature, and promotion means **approved opt-in**: a promoted
flag is allowed in `--v1-release` builds but stays off unless the publisher
asks for it.

| Row | Options (PackInfo flags) | Applies to | Native checks (`tests/production_corpus.ps1`) |
|---|---|---|---|
| `hardening.anti_debug` | `--anti-debug on` (`FLAG_ANTIDEBUG`) | EXE, DLL | `exe.hardening.anti_debug.runtime`, `dll.hardening.anti_debug.runtime` |
| `hardening.memory_guard` | `--memory-guard`, `--memory-guard-evict` (`FLAG_MEMGUARD`, `FLAG_MEMGUARD_EVICT`) | EXE | `exe.hardening.memory_guard.runtime`, `exe.hardening.memory_guard_evict.runtime` |
| `hardening.memory_guard_bind` | `--memory-guard-bind` (`FLAG_MEMGUARD_BIND`) | EXE | `exe.hardening.memory_guard_bind.runtime` |
| `hardening.tamper_monitor` | `--tamper-monitor` (`FLAG_TAMPER_MONITOR`) | EXE | `exe.hardening.tamper_monitor.runtime` |
| `hardening.process_hardening` | `--process-hardening` (`FLAG_PROCESS_HARDENING`) | EXE | `exe.hardening.process_hardening.runtime` |

The packer refuses the memory guard (and so its refinements), the tamper
monitor and process hardening for DLLs, so those rows are EXE-only.
`hardening.memory_guard_bind` folds anti-debug's debugger-attach state into
the page keys and refines the memory guard, so it can be promoted, and is
proven, only with or after `hardening.anti_debug` and `hardening.memory_guard`;
its capture is packed with `--anti-debug on --memory-guard --memory-guard-bind`.

**State:** all five rows are `experimental`. Local evidence (fault injection,
dump resistance, concurrency and long soak for the memory guard; false
positives and CPU load for anti-debug; native attacks for the tamper monitor;
the hardening stress matrix and DLL planting for process hardening) is cited
per row in `docs/production_compatibility.json`. None has a clean-Windows
capture yet.

**How a row becomes `proven`** (derived by `tools/production_gate.py`, never
declared):

1. Its native checks pass in the production-corpus evidence (`--evidence`).
2. Its per-feature clean-VM matrix,
   `release-evidence/vm_matrix_feature_<suffix>.json` (`<suffix>` is the row id
   after `hardening.`, e.g. `vm_matrix_feature_anti_debug.json`), validates
   with `expected_feature: "<row id>"` and `expected_artifact_kind: "exe"`,
   bound to the judged stub and source commit like the release matrices. One
   W11-24H2 or W11-25H2 guest is required; Windows Sandbox is allowed (§2.1).
3. `--release-feature-artifact <row id>=<packed EXE>` names the exact file the
   matrix was captured for. The gate reads its PackInfo flags with the
   packer's own validator and refuses it unless they include the row's
   options. Feature captures are test packs of the sample EXE, so an unsigned
   file is accepted; every guest must report its hash.
4. Any prerequisite row (`HARDENING_ROW_PREREQUISITES`) is proven in the same
   run.

```powershell
python tools/production_gate.py --scope exe `
  --evidence .test-production-corpus\evidence.json `
  --release-feature-artifact hardening.anti_debug=<packed sample EXE> `
  --feature-vm-matrix-dir release-evidence
```

**How a row is promoted into v1** (one reviewed change in two places): add
the row to `packer/container.V1_PROMOTED_ROWS` (which admits its flags past
`--v1-release`) and remove it from `tools/production_gate.V1_EXCLUDED_FEATURES`
(which makes `--scope v1` demand its evidence). `tests/test_v1_promotion.py`
fails, and the gate refuses to run, if only one of the two moves or a row is
promoted before its prerequisites. `tests/production_corpus.ps1 -V1` then runs
that row's lanes with `--v1-release`. Promote a row only after it is `proven`.

**Still TODO (owner):** run each feature's clean-Windows capture
(`docs/RELEASE_SCAN_RUNBOOK.md`); the native soak, dump-probe and
fault-hardening suites on the same guest; CET-SS on Intel CET hardware.

### 3.4 Row: `provenance.fresh_native_stub`

**State:** `stub/prebuilt/lethe_stub_x64.manifest.json` records
`legacy-unverified`.

**Closure recipe** (matches the actual `tools/promote_stub.py` CLI; the
earlier `--source-sha/--dll-path/--output` form never existed):

```powershell
# 1. Fresh clean checkout of the exact release commit
git worktree add ..\lethe-stub-promote <release-commit>
cd ..\lethe-stub-promote
uv sync --frozen --group dev                     # uv 0.11.29, creates .venv
$commit = (git rev-parse HEAD).Trim()
$seed   = '<64 hex digits>'                      # virtualization needs a 32-byte seed

# 2. Read-only preflight (clean tree, locked Python, uv/CMake/CTest versions)
.\.venv\Scripts\python.exe tools\promote_stub.py --source-commit $commit --shuffle-seed $seed --dry-run

# 3. Full staging: fresh /W4 /WX /Brepro build, CTest, EXE/DLL round trip,
#    production corpus, all-scope production gate; writes only the stage dir
.\.venv\Scripts\python.exe tools\promote_stub.py --source-commit $commit --shuffle-seed $seed --stage-dir .test-release-candidate

# 4. Review .test-release-candidate\lethe_stub_x64.dll, both manifest forms,
#    and evidence\, then publish all three files into stub\prebuilt\ in a
#    reviewed commit.
```

Step 3 writes the candidate manifests only when the all-scope gate is green.
`lethe_stub_x64.manifest.json` is the release/provenance form consumed by the
production gates. `lethe_stub_x64.dll.manifest.json` is the exact DLL-adjacent
form consumed by experimental function virtualization. The separation is
intentional: virtualization must never infer fresh-candidate provenance merely
because a release stem manifest happens to sit nearby. A fully gated promotion
nevertheless writes both forms so publication does not reconstruct loader
provenance by hand; publish them together with the DLL as one indivisible set.
The gate derives this row instead of reading a declared status
(`tools/production_gate.py:apply_stub_provenance`). An ordinary run judges
the tracked prebuilt's manifest. The promotion run passes `--candidate-stub`
and the corpus evidence it produced, and the row is then judged on that
fresh stub alone. No other row is relaxed. The same run also requires the
clean-VM matrix (§3.5), so the clean-VM capture comes first:
`docs/RELEASE_SCAN_RUNBOOK.md` gives the full order.

PR template for the promotion:

```markdown
## Stub promotion: <short-sha>

- Clean source checkout from <ref>
- Reproducible build: SHA-256 <hash>
- Manifest provenance: tracked (replacing legacy-unverified)
- Build config: Release / x64 / MSVC <version>
- Shuffle seed: <seed>

### Validation
- [ ] CTest green on self
- [ ] Core pytest green
- [ ] Defender clean on the W11-24H2 or W11-25H2 guest (and any optional guests captured)
```

### 3.5 Row: `release.clean_vm_matrix`

**State:** no recorded matrix.

**Closure recipe:** §2 of this document is the design.
`docs/RELEASE_SCAN_RUNBOOK.md` is the procedure, written to run top to
bottom. It covers:
- building the scan stub with promotion's flags;
- signing the artifact;
- capturing W11-24H2 or W11-25H2 (a VM or Windows Sandbox), plus any optional guests;
- aggregating and validating the evidence;
- committing the evidence;
- promoting from that commit.

The gate accepts the matrix only when all of these hold:
- `stub_sha256` is the stub being judged (the promotion candidate, else the
  tracked prebuilt);
- `source_commit` is an ancestor of HEAD, with no changes since outside
  `release-evidence/`, `docs/` and `stub/prebuilt/`;
- the evidence is at most 14 days old;
- each guest's build matches its W10/W11 name;
- when `--release-artifact` is passed, `artifact_sha256` is that file.

---

## §4 Fresh native stub provenance details

`tools/promote_stub.py` writes the manifest beside the stub; the packer,
`lethe.py doctor`, `tools/release_check.py`, the production gate and
`tools/verify_stub_provenance.ps1` all judge it with the same rule,
`packer/stub_manifest.py` (`first_problem`). A stub the packer accepts has
`provenance_status: "clean"`, a full `source_commit`, the DVM build
digests and `native_sources_sha256`.

**Binding to the source.** `native_sources_sha256` is a SHA-256 over the Git
blob ids of every native stub input at the promoted commit
(`NATIVE_PROVENANCE_PATHS`: `stub/CMakeLists.txt`, `stub/src`, `cipher/kalypso.*`,
`daedalus`, `bootstrap`). Blob ids depend only on content, so a checkout
without the development history (the public repository is published as one
commit) checks the stub against HEAD's sources; where the commit is present,
it must also be an ancestor of HEAD with no native input changed since.

**Binding to the build.** Promotion refuses to build when anything Git and
the CMake cache would not record could change the compile (red-team
R3-PROV-1, -8): `_CL_`/`CL`/`_LINK_`/`LINK`, compiler and flag variables,
`CMAKE_*` other than `CMAKE_BUILD_PARALLEL_LEVEL`, MSBuild import properties
(`ForceImport*`, `CustomBefore*`/`CustomAfter*`, `DirectoryBuild*`, extension
paths), `Directory.Build.*` files in the build folder or any folder above it,
and per-user MSBuild imports under `%LOCALAPPDATA%\Microsoft\MSBuild`. The
fresh cache must hold exactly the flags promotion passed, no toolchain file
or project include, and every stub option at its release value
(`LETHE_ENABLE_DIAG` and `LETHE_BENCH_TIMING` off); the Release compile
definitions may not include `LETHE_DIAG`, `LETHE_BENCH_TIMING` or `_DEBUG`.
The manifest records the MSVC version and the Windows SDK version.

**Binding to the release artifact.** The gate refuses a `--release-artifact`
whose stub build id (`tools/identify_lethe.py`, a hash of the stub's code)
differs from the stub being judged, and a guest that reports an Authenticode
status the artifact cannot have (R3-PROV-4, -9). Every scope needs at least
the release guests (§2.1).

**What is not claimed (R3-PROV-3, -5).** The manifest and the evidence files
are not signed. The packer checks that a manifest is complete and matches the
DLL beside it; it cannot tell a manifest promotion wrote from one written by
hand. Their integrity is that of the Git commit that adds them: the owner
attests to the promotion by committing it, and a reader trusts the stub as
far as they trust that commit (on the public repository, the release
tag). Anyone can rebuild and compare with `tools/verify_stub_provenance.ps1`:
same sources, same seed and the same MSVC and SDK give the same bytes
(R3-PROV verified four identical builds from three source paths).

---

## §5 Evidence trail design

### 5.1 Directory layout

```
evidence/
└── <version>/                        # e.g. "1.0.0-rc3"
    ├── manifest.json                  # signed index of every artifact
    ├── manifest.sig                   # Ed25519 signature over manifest.json
    ├── exceptions.md                  # documented gate overrides (empty if clean)
    ├── tests/
    │   ├── pytest_core.log
    │   ├── pytest_core.sha256
    │   ├── pytest_lifter.log
    │   ├── pytest_lifter.sha256
    │   ├── ctest_stub.log
    │   └── ctest_stub.sha256
    ├── build/
    │   ├── stub_dll.hash
    │   ├── lethe_cli.hash
    │   └── build_env.json             # MSVC version, SDK, CMake, uv.lock snapshot
    ├── defender/
    │   ├── W11-24H2/
    │   └── <optional guest>/
    ├── signing/
    │   ├── authenticode.log
    │   └── timestamp.sig
    ├── obf/                           # optional, if LLVM obf enabled
    │   └── oracle.log
    ├── shard/
    │   └── qualification.log
    └── gate/
        └── production_gate.log
```

### 5.2 Retention

- **Hot (90 days):** on primary release storage, queryable from
  dashboards, included in support tickets
- **Cold (2 years):** archive to S3 Glacier (or equivalent); recoverable
  for support warranty
- **Permanent (7 years):** `manifest.json` + `manifest.sig` only (for
  legal / audit purposes); artifact bodies may be aged out

### 5.3 Signing

Not implemented. Evidence snapshots and the stub manifest are unsigned owner
attestations, trusted as far as the commit that adds them (§4, "What is not
claimed"). Readers that matter reject duplicate JSON keys, so two tools can
never read different values from one file (R3-PROV-10).

---

## §6 Release-check hook automation

Extend `tools/release_check.py`:

### 6.1 Scope flags

| Flag | Behavior |
|---|---|
| `--scope quick` | Core pytest only (dev feedback loop) |
| `--scope full` | Core + lifter + stub CTest + stub rebuild (no Defender) |
| `--scope all` | Full + Defender matrix + obf oracle + shard qualification + evidence manifest |
| `--emit-evidence <dir>` | Write evidence directory under `<dir>/<version>/` |
| `--sign-evidence <key>` | After emit, sign `manifest.json` with key file |
| `--fast-fail` | Stop at first gate failure (default) |
| `--full-report` | Run all gates even on failure; produce complete status report |

### 6.2 Exit code semantics

- `0` — all gates passed
- `1` — one or more gates failed (blocker)
- `2` — one or more gates "verification debt" (e.g. UNVERIFIED PE
  shape in `docs/PE_UNIVERSAL_READINESS.md` had no fixture run; not a
  release blocker, but should be reported)
- `3` — environment / infrastructure error (e.g. Defender VM unreachable)

### 6.3 CI entry point

A sketch of a future `release.yml`, not a workflow in this repository. It
would need a private runner with the Defender VM, which a public repository
must not use (§2.4), so it stays a sketch:

```yaml
on:
  push:
    branches: [release/*]
    tags: [v*]

jobs:
  release-gates:
    runs-on: <private release runner; never self-hosted on a public repo>
    steps:
      - uses: actions/checkout@v4
      - run: ./scripts/setup-ci.ps1
      - run: python tools/release_check.py --scope all --emit-evidence evidence/ --sign-evidence $SIGNING_KEY
      - uses: actions/upload-artifact@v4
        with:
          name: evidence-${{ github.sha }}
          path: evidence/
      - if: failure()
        run: python tools/release_check.py --full-report
```

### 6.4 Clean-VM matrix invocation

The `release.clean_vm_matrix` row in `docs/production_compatibility.json` is
promoted **dynamically** by `tools/production_gate.py` when a valid aggregated
matrix exists at `release-evidence/vm_matrix.json`. The row stays at the
declared `unverified` status when the file is absent; it moves to `proven`
when the matrix validates; it demotes to `partial` (criteria failed) or
`blocked` (malformed / unreadable) with a diagnostic when the matrix is
present but not acceptable.

Harness pieces (all idle until the maintainer runs them against real VMs):

| Piece | Path | Role |
|---|---|---|
| Schema | `scripts/vm_matrix_schema.json` | Per-VM evidence and aggregated matrix structure |
| Per-VM runner | `scripts/vm_matrix_run.ps1` | Rolls the VM back, uploads the artifact and runs it under `-LaunchTimeoutSec`. Captures Defender, Authenticode and launch evidence, plus the `-StubPath` hash and `-SourceCommit`. Hyper-V is the default (`-Credential` for PowerShell Direct); VMware via `-Hypervisor vmware`, taking a VM name or a `.vmx` path; Windows Sandbox via `-Hypervisor sandbox`. `-DllHost` qualifies a packed DLL through its host EXE; `-Feature <row id>` records the runtime-hardening row a packed feature EXE qualifies |
| All-in-one capture | `scripts/vm_matrix_capture_all.ps1` | Runs every capture in sequence (Windows Sandbox by default) and writes `release-evidence/vm_matrix.json`, `vm_matrix_dll.json` and `vm_matrix_feature_<suffix>.json`, aggregated and validated. `-Pack` builds the per-feature EXEs. Never asks for a password |
| Aggregator | `scripts/vm_matrix_aggregate.py` | Collates the per-VM JSONs into `release-evidence/vm_matrix.json`. All VMs must agree on artifact, stub and commit, and on artifact kind (and, for a DLL, on the DLL name and host; for a feature, on the feature) |
| Validator | `scripts/vm_matrix_validate.py` | Exit codes: 0 valid, 1 criteria failed, 2 file missing, 3 malformed. Checks freshness, Windows family, and the optional expected stub and artifact hashes, artifact kind and feature |
| Gate wire-up | `tools/production_gate.py:apply_vm_matrix_promotion` | Reads `--vm-matrix` (default `release-evidence/vm_matrix.json`), binds it to the judged stub, HEAD and `--release-artifact`, and sets the row |

The capture commands, with the mandatory `-StubPath` and `-SourceCommit`
arguments and the evidence-commit ordering, are in
`docs/RELEASE_SCAN_RUNBOOK.md`.

A v1 release captures two matrices on each release guest: one for the packed
EXE and one for the packed DLL (runbook §3b). The DLL capture is a separate
run, `vm_matrix_run.ps1 -Artifact <packed DLL> -DllHost <host EXE>`, which
stages the DLL under its own file name beside the host, verifies the host's
SHA-256 in the guest, launches the host and records its exit code, and scans
and checks the DLL. Its evidence and matrix carry `artifact_kind: "dll"`,
`dll_name` and `host_sha256` (each entry also `guest_host_sha256`); every
entry must agree on all three. EXE evidence carries `artifact_kind: "exe"`,
and a matrix without the field is an EXE matrix. The validator's
`--expected-artifact-kind` (`expected_artifact_kind=`) refuses a matrix of the
other kind.

Each runtime-hardening row (`hardening.anti_debug`, `hardening.memory_guard`,
`hardening.memory_guard_bind`, `hardening.tamper_monitor`,
`hardening.process_hardening`) has its own clean-Windows evidence:
`release-evidence/vm_matrix_feature_<suffix>.json`, a matrix for a packed EXE
built with that feature's flags. It is captured with
`vm_matrix_run.ps1 -Feature hardening.<suffix>`, which is the EXE capture
with `feature: "hardening.<suffix>"` added to the evidence. Every entry
carries `feature` and `artifact_kind: "exe"`, and the aggregated matrix
carries `feature` too. All entries must name the same feature. `feature` on
DLL evidence, or a value other than the five ids, is malformed. The
validator's `--expected-feature` (`expected_feature=`) makes an entry whose
`feature` is missing or different malformed (exit 3). Without it,
validation is unchanged. `vm_matrix_validate.feature_evidence_name()` maps a
row id to its file name. `vm_matrix_capture_all.ps1 -Pack` packs one EXE per
feature (`--anti-debug on`; `--memory-guard --memory-guard-evict`;
`--memory-guard --memory-guard-bind`; `--tamper-monitor`;
`--process-hardening`, with `--v1-release` by default) and records the flags
and hashes in `features.json`, which the capture checks. A feature row stays
unproven until this evidence exists for the stub being judged (runbook §3c).

Validator exit codes map to:

| Code | Gate effect |
|---|---|
| `0` | row -> `proven` |
| `1` | row -> `partial` with the first failures listed in `blocker` |
| `2` | row stays at declared `unverified` (treated as "no matrix recorded") |
| `3` | row -> `blocked` with the malformation named in `blocker` |

The validator is contract-pinned by `tests/test_vm_matrix_validate.py`, the
gate wire-up by `tests/test_production_gate_vm_matrix.py` (all four
transition arms, absence, and the stub, artifact and commit bindings), and
the runner's argument contract by `tests/test_vm_matrix_run_args.py`, and the
all-in-one capture by `tests/test_vm_matrix_capture_all.py`.

Each `hardening.*` row (§3.3) has its own matrix,
`release-evidence/vm_matrix_feature_<suffix>.json` (directory:
`--feature-vm-matrix-dir`), captured for one packed EXE built with that
feature and named by `--release-feature-artifact <row id>=<path>`. The gate
validates it with `expected_feature` and `expected_artifact_kind: "exe"`
through `apply_hardening_promotion`, with the same transitions as above, and
only after the row's native checks passed; without a matrix and an artifact
the row keeps its declared status. `tests/test_production_gate_hardening_rows.py`
pins that wire-up.

---

## §7 Rollback trigger definitions

Auto-rollback triggers (release manager alerted, release moved back
to previous stable):

- Any Defender detection on any supported Windows build (post-ship signature update)
- Any test regression vs prior release (pytest / CTest / oracle)
- Any manifest hash mismatch between evidence and shipped artifact
- Any customer-reported fault within 48h of ship (triage window; manual rollback decision)
- Any CRL cutoff anomaly (server-side triggered)

Rollback procedure:

1. Release manager flags the release as rolled-back in release tracking
2. Updater backend pushes the previous version as the "current" release
3. Already-installed customers continue running their version until next update cycle (unless the issue requires forced update, in which case the updater pushes a kill-switch via the shard v3 revocation flow)
4. Post-mortem authored within 7 days, reviewed in release-eng meeting
5. Fix released as `vN+1.patch` through the normal flow

---

## §8 Promotion from experimental → supported paths

For each experimental flag in `production_compatibility.json`:

### 8.1 Flag flip checklist

1. Row has all evidence rows green (`tests`, `fixtures`, `vm_matrix` as applicable)
2. 2 week dogfood on `hardening/native` with no faults
3. Release manager signs off in `evidence/<ver>/promotion.md`
4. Flip the flag in `production_compatibility.json` in a dedicated commit
5. Run `tools/production_gate.py --scope all` — must come back green with the new flag enabled
6. Update `README.md` to remove the "experimental" wording for that path
7. Update `docs/RELEASE_SECURITY.md` to document the new supported path

### 8.2 Current experimental flags

| Flag | What it gates | Target promotion |
|---|---|---|
| `--dll --enable-experimental-dll` | DLL packing | After §3 closes all 5 rows |
| `--anti-debug on` | Anti-debug battery (`hardening.anti_debug`) | Approved opt-in once the row is proven (§3.3) |
| `--memory-guard`, `--memory-guard-evict` | Native memguard and its eviction sweep (`hardening.memory_guard`) | Approved opt-in once the row is proven (§3.3) |
| `--memory-guard-bind` | Integrity-bound page keys (`hardening.memory_guard_bind`) | With or after anti-debug and the memory guard (§3.3) |
| `--tamper-monitor` | Runtime tamper monitor (`hardening.tamper_monitor`) | Approved opt-in once the row is proven (§3.3) |
| `--process-hardening` | EXE process mitigations (`hardening.process_hardening`) | Approved opt-in once the row is proven (§3.3) |
| `--server-shard --enable-experimental-server-shard` | Shard v3 handoff (`--shard-release-pubkey` for launch-bound; the static VSG3 pipe is deprecated and also needs `--allow-static-server-shard`) | After `docs/SHARD_V3_COMPLETE_DESIGN.md` P1 lands |
| `--enable-experimental-virtualization` | Selected-fn virt | After lifter extensions ship |

---

## §9 Rollout

Phased plan to move from current state to automated gate:

| Phase | Scope | Gate |
|---|---|---|
| **P0 (shipped)** | Checklist-based gate (`RELEASE_CHECKLIST.md`), manual Defender scan, `tools/production_gate.py` | — |
| **P1** | §4 fresh stub promotion (close row 4); §3.1 flip XFG row to proven | Owner runs §3.4 playbook once |
| **P2** | §5 evidence directory structure + §6 `release_check.py` scope flags; signing key provisioned | First release emits evidence trail |
| **P3** | §2 Azure runners (self-hosted is ruled out for a public repo); `release.yml` workflow | First automated Defender gate on a release candidate |
| **P4** | §7 rollback triggers wired to updater backend; incident playbook | First dry-run rollback |
| **P5** | §3 remaining rows (2 and the §3.3 `hardening.*` rows) close via lifter + per-feature clean-VM matrices | VM and hardening flags become approved opt-in |

---

## §10 Open questions

1. **CI topology** — local Windows Sandbox capture (current) vs Azure. Self-hosted runners are ruled out for the public repository (§2.4).
2. **Signing key custody** — currently manual on release manager machine. Should move to HSM-backed (YubiHSM / cloud KMS) once release cadence hits weekly.
3. **Nightly scan definition drift detection** — how to triage a release that was clean at ship time but goes dirty 3 months later due to a Defender definition update. Appeal path is clear; is auto-rollback appropriate?
4. **Evidence manifest schema versioning** — if the schema evolves, how do old evidence snapshots stay queryable?
5. **Customer-facing release notes** — who writes, how fast, where posted. Scope out of release gate but adjacent.

---

## §11 Cross-references

- `docs/RELEASE_CHECKLIST.md` — manual checklist (precursor to this)
- `docs/PRODUCTION_COMPATIBILITY.md` — compat matrix status
- `production_compatibility.json` — machine-readable gate
- `tools/production_gate.py` — current gate implementation
- `tools/release_check.py` — release-check tool (to be extended per §6)
- `tools/promote_stub.py` — stub promotion (used in §3.4)
- `stub/prebuilt/lethe_stub_x64.manifest.json` — current manifest (replaces `legacy-unverified` via §3.4)
- `docs/CODE_SIGNING.md` — Authenticode signing details
- `docs/RELEASE_SECURITY.md` — release security policy
- `docs/PE_UNIVERSAL_READINESS.md` — scope boundary this doc gates against
- `docs/MEMGUARD_CYCLING_DESIGN.md` — memguard rollout phases referenced in §3.3
- `docs/MITIGATION_PRESERVATION.md` — CET-IBT / DVRT / CodeIntegrity preservation
