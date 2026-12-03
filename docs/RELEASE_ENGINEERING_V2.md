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

Three dedicated Hyper-V VMs (or Azure VMs), each a fresh install of a
supported Windows version:

- **W10-22H2** — Windows 10 22H2, Defender definitions auto-updated
- **W11-23H2** — Windows 11 23H2
- **W11-24H2** — Windows 11 24H2 (current / next-shipping)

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

- **Pass:** `ExitCode == 0` AND `Detections == 0` on all three VMs
- **Fail:** any detection on any VM → gate 5 red → not shippable

Evidence stored:

```
evidence/<ver>/defender/
├── W10-22H2/
│   ├── scan.log         # MpCmdRun stdout
│   ├── threats.csv       # Get-MpThreatDetection output (empty if clean)
│   ├── engine.json       # Signature + engine version
│   └── sha256.hash       # of this directory's contents
├── W11-23H2/ ...
└── W11-24H2/ ...
```

### 2.4 CI integration

Topology options (pick one, pin in `tools/release_check.py` config):

**Option A — Self-hosted runner on an owner-controlled box:**
- One physical machine with Hyper-V + the three VMs provisioned
- GitHub Actions self-hosted runner installed on the host
- Workflow invoked on `release/*` branches

**Option B — Azure VMs provisioned per release:**
- GitHub Actions workflow spins up three VMs via Azure CLI
- Scan runs, logs collected, VMs destroyed
- Costs ~$0.50 per release across the three VMs

**Option C — Local release-manager-runs-it (interim):**
- Documented runbook in `docs/RELEASE_SCAN_RUNBOOK.md`
- Release manager executes manually; signs the evidence manifest
- Use only as bridge to A or B

Recommended: **Option A** (self-hosted) for cost + control; Option B
as a backup when the self-hosted box is unavailable.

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

Five blocker rows. Each row has a specific closure recipe below.

### 3.1 Row: `mitigation.load_config_cfg_xfg`

**State:** ✓ shipped this session (XFG + selected-fn virt now works).

**Closure recipe:**
1. ✓ Hash lift plumbing in `packer/cfg_preservation.py`
2. ✓ Thunk-layout emission in `packer/virtualize._build_generated_sections`
3. ✓ Gate flip in `cfg_preservation.build_cfg_preservation_plan`
4. ✓ Accept test in `tests/test_xfg_virtualization_preflight.py`
5. **TODO: flip row to `proven` in `production_compatibility.json`** after a two-week bake on `hardening/native`

### 3.2 Row: `virtualization.selected_functions`

**State:** scalar int subset only; see `lifter/EXTENSION_PLAN.md`.

**Closure recipe:**
1. Pick one or both tracks from `lifter/EXTENSION_PLAN.md`
2. Expand `tests/test_native_virtualization_corpus.py` with the new tracks' fixtures
3. Flip row when corpus covers the real-binary bail distribution (per `lifter/BAIL_HEATMAP.md`, exception-frame support alone covers 73%)

### 3.3 Row: `hardening.runtime_layers`

**State:** memguard sweep shipped this session; multi-Windows matrix pending.

**Closure recipe:**
1. ✓ Cooperative sweep in `stub/src/memguard.c`
2. ✓ Structural tests in `tests/test_memguard_cycling.py`
3. ✓ (one machine) native soak fixtures: `tests/test_memguard_soak_native.py`
   (gate `LETHE_RUN_NATIVE_MEMGUARD_SOAK=1`; long soak also needs
   `LETHE_RUN_NATIVE_MEMGUARD_LONG_SOAK=1`) and the dump probe
   `tests/test_dump_resistance.py` (`LETHE_RUN_NATIVE_DUMP_PROBE=1`)
4. **TODO: run the native soak + dump-probe suites + `tests/test_memguard_fault_hardening.py` + cycling tests on W10-22H2, W11-23H2, W11-24H2 clean VMs**
5. ✓ (one machine, Zen 3 / W11 26200) CET-SS: fixture forced to user shadow
   stacks `ALWAYS_ON` at creation runs the eviction stress exactly; still TODO on
   Intel CET hardware and the VM matrix
6. Flip row to `proven` once all three Windows versions show green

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

# 4. Review .test-release-candidate\lethe_stub_x64.dll + .manifest.json +
#    evidence\, then publish both into stub\prebuilt\ in a reviewed commit.
```

Step 3 writes the candidate manifest only when the all-scope gate is green.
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
- [ ] Defender clean on W10-22H2 / W11-23H2 / W11-24H2
```

### 3.5 Row: `release.clean_vm_matrix`

**State:** no recorded matrix.

**Closure recipe:** §2 of this document is the design.
`docs/RELEASE_SCAN_RUNBOOK.md` is the procedure, written to run top to
bottom. It covers:
- building the scan stub with promotion's flags;
- signing the artifact;
- capturing W10-22H2, W11-23H2 and W11-24H2;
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

Beyond the mechanical promotion in §3.4, the manifest schema should capture:

```json
{
  "artifact_name": "lethe_stub_x64.dll",
  "sha256": "<64 hex>",
  "source_commit": "<40 hex>",
  "build_timestamp": "2026-11-03T00:00:00Z",
  "build_host": "<hostname-hash>",
  "msvc_version": "19.38.33130",
  "windows_sdk": "10.0.26100.0",
  "cmake_version": "3.28.1",
  "shuffle_seed": "<16 hex>",
  "provenance": "tracked",
  "signer": "<signer-identity>",
  "notes": "Promoted from clean source build on 2026-11-03 per release engineering v2 §3.4"
}
```

`provenance == "tracked"` replaces the historical `legacy-unverified`.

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
    │   ├── W10-22H2/
    │   ├── W11-23H2/
    │   └── W11-24H2/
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

Release manager (or a dedicated signing key held by same) signs
`manifest.json` with Ed25519. Pubkey distributed with Lethe docs.
Any auditor can verify the integrity of an evidence snapshot.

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

GitHub Actions workflow `release.yml`:

```yaml
on:
  push:
    branches: [release/*]
    tags: [v*]

jobs:
  release-gates:
    runs-on: [self-hosted, lethe-release]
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

Harness pieces (all idle until Isaiah runs them against real VMs):

| Piece | Path | Role |
|---|---|---|
| Schema | `scripts/vm_matrix_schema.json` | Per-VM evidence and aggregated matrix structure |
| Per-VM runner | `scripts/vm_matrix_run.ps1` | Rolls the VM back, uploads the artifact and runs it under `-LaunchTimeoutSec`. Captures Defender, Authenticode and launch evidence, plus the `-StubPath` hash and `-SourceCommit`. Hyper-V is the default (`-Credential` for PowerShell Direct); VMware via `-Hypervisor vmware`, taking a VM name or a `.vmx` path |
| Aggregator | `scripts/vm_matrix_aggregate.py` | Collates the per-VM JSONs into `release-evidence/vm_matrix.json`. All VMs must agree on artifact, stub and commit |
| Validator | `scripts/vm_matrix_validate.py` | Exit codes: 0 valid, 1 criteria failed, 2 file missing, 3 malformed. Checks freshness, Windows family, and the optional expected stub and artifact hashes |
| Gate wire-up | `tools/production_gate.py:apply_vm_matrix_promotion` | Reads `--vm-matrix` (default `release-evidence/vm_matrix.json`), binds it to the judged stub, HEAD and `--release-artifact`, and sets the row |

The capture commands, with the mandatory `-StubPath` and `-SourceCommit`
arguments and the evidence-commit ordering, are in
`docs/RELEASE_SCAN_RUNBOOK.md`.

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
the runner's argument contract by `tests/test_vm_matrix_run_args.py`.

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
| `--anti-debug on` | Anti-debug battery | After multi-Windows matrix green |
| `--memory-guard` | Native memguard (sweep now live) | After native soak fixtures + 2-week dogfood |
| `--server-shard --enable-experimental-server-shard` | Shard v3 pipe handoff | After `docs/SHARD_V3_COMPLETE_DESIGN.md` P1 lands |
| `--enable-experimental-virtualization` | Selected-fn virt | After lifter extensions ship |

---

## §9 Rollout

Phased plan to move from current state to automated gate:

| Phase | Scope | Gate |
|---|---|---|
| **P0 (shipped)** | Checklist-based gate (`RELEASE_CHECKLIST.md`), manual Defender scan, `tools/production_gate.py` | — |
| **P1** | §4 fresh stub promotion (close row 4); §3.1 flip XFG row to proven | Owner runs §3.4 playbook once |
| **P2** | §5 evidence directory structure + §6 `release_check.py` scope flags; signing key provisioned | First release emits evidence trail |
| **P3** | §2 self-hosted VM infrastructure or Azure runners; `release.yml` workflow | First automated Defender gate on a release candidate |
| **P4** | §7 rollback triggers wired to updater backend; incident playbook | First dry-run rollback |
| **P5** | §3 remaining DLL rows (2, 3) close via lifter + memguard matrix | DLL mode flips to supported |

---

## §10 Open questions

1. **CI topology** — self-hosted vs Azure vs hybrid. Cost: self-hosted pays once (hardware), Azure pays per release (~$0.50-$2). Pick based on release cadence.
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
