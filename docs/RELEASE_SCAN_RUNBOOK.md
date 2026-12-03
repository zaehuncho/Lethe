# Clean-VM release scan runbook (owner)

This runbook is the one `RELEASE_ENGINEERING_V2.md` §2.4 option C refers to.
It produces the evidence that moves `release.clean_vm_matrix` from
`unverified` to `proven`, then stages the release stub. Run it top to bottom.
Use three clean Windows VMs with Defender running in each guest. An unsigned
packed EXE qualifies for v1 when it passes the same compatibility and Defender
checks.

The production gate accepts the matrix only if all of these hold:
- it covers the stub being judged (`stub_sha256`);
- the source has not changed since capture (`source_commit`; changes under
  `release-evidence/`, `docs/` and `stub/prebuilt/` are allowed);
- the evidence is at most 14 days old;
- every guest reports the exact Windows base build assigned to its release label;
- the SHA-256 computed inside each guest before launch and checked again after
  capture matches the host artifact;
- for v1, `--release-artifact` must name the exact packed EXE.

## 1. Prerequisites (once)

| Item | Requirement |
|---|---|
| VMs | `W10-22H2` (build 10.0.19045), `W11-23H2` (10.0.22631), `W11-24H2` (10.0.26100). Each is a fresh install with no third-party AV, Defender real-time and cloud protection on, and VMware Tools installed when using VMware. |
| Guest account | An administrator that logs on automatically. `vmrun runProgramInGuest -interactive` needs a logged-on desktop. |
| Snapshot | Refresh the Defender signatures, then take one snapshot per VM in that state, with the same name on all three (for example `clean-2026-11-16`). Evidence fails when the signatures are more than 48 h old at capture time. |
| VM location | Put `<name>.vmx` under `%USERPROFILE%\Documents\Virtual Machines` or `C:\Virtual Machines` and pass the bare name. Alternatively pass the full `.vmx` path; the evidence then records the file's base name, or the value of `-VmName`. |
| Hyper-V instead | Enable the "Guest Service Interface" integration service and pass `-Credential (Get-Credential)`. |
| Host tools | VS 2022 x64, CMake, `uv` 0.11.29. |

## 2. Release commit, stub and packed artifact

Use a clean checkout of the release commit. Build the stub with exactly the
flags `tools/promote_stub.py` uses, so the stub you scan is byte-identical to
the one promotion stages later. `build_stub.ps1` uses different flags and
produces a different hash, so do not use it for this step.

```powershell
git worktree add ..\lethe-release <release-commit>; cd ..\lethe-release
uv sync --frozen --group dev
$py     = '.venv\Scripts\python.exe'
$commit = (git rev-parse HEAD).Trim()
$seed   = '<64 hex digits; record it>'          # virtualization needs a 32-byte seed
cmake -S stub -B .test-vm-stub -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTING=ON `
  "-DPython3_EXECUTABLE=$((Resolve-Path $py).Path)" "-DDVM_SHUFFLE_SEED=$seed" `
  "-DCMAKE_C_FLAGS=/W4 /WX /Brepro" "-DCMAKE_C_FLAGS_RELEASE=/O2 /DNDEBUG /Brepro" `
  "-DCMAKE_SHARED_LINKER_FLAGS_RELEASE=/INCREMENTAL:NO /Brepro" `
  "-DCMAKE_EXE_LINKER_FLAGS_RELEASE=/INCREMENTAL:NO /Brepro"
cmake --build .test-vm-stub --config Release --parallel 2
$stub = (Resolve-Path .test-vm-stub\Release\lethe_stub_x64.dll).Path
& $py lethe.py --v1-release --stub-path $stub <App.exe> release\App.packed.exe
```

The publisher can choose to sign the output after packing. If you use a signed
EXE for qualification, sign and timestamp it before collecting evidence, then
verify both the signature and timestamp chain before capture:

```powershell
signtool verify /pa /tw /v $artifact
```

A change to the file after capture requires new evidence for the new hash.

The artifact must exit with code 0 on its own when launched with no
arguments. Both capture paths kill it after `-LaunchTimeoutSec` (default 300)
and record exit code -2.

## 3. Capture each VM

```powershell
$env:LETHE_VMWARE_VM_PASS    = '<VM encryption password>'  # only for encrypted VMs (W11 + vTPM)
$env:LETHE_VMWARE_GUEST_USER = '<guest admin user>'
$env:LETHE_VMWARE_GUEST_PASS = '<guest password>'
$artifact = (Resolve-Path release\App.packed.exe).Path
$perVm    = Join-Path $PWD 'release-evidence\per-vm'
foreach ($vm in 'W10-22H2','W11-23H2','W11-24H2') {
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_run.ps1 `
        -TargetVm $vm -VmSnapshot clean-2026-11-16 -Artifact $artifact `
        -StubPath $stub -SourceCommit $commit -EvidenceOut $perVm -Hypervisor vmware
}
Remove-Item Env:LETHE_VMWARE_VM_PASS, Env:LETHE_VMWARE_GUEST_USER, Env:LETHE_VMWARE_GUEST_PASS
```

For Hyper-V, use `-Hypervisor hyperv -Credential (Get-Credential)` instead of
the three environment variables.

## 4. Aggregate and validate

Run these from the repository root.

```powershell
& $py scripts\vm_matrix_aggregate.py --allow-unsigned --inputs release-evidence\per-vm --output release-evidence\vm_matrix.json
& $py scripts\vm_matrix_validate.py --allow-unsigned --require-guest-hash --matrix release-evidence\vm_matrix.json `
    --required w10-22h2,w11-23h2,w11-24h2 `
    --expected-stub-sha256 (Get-FileHash $stub -Algorithm SHA256).Hash.ToLower() `
    --expected-artifact-sha256 (Get-FileHash $artifact -Algorithm SHA256).Hash.ToLower()
```

Pass looks like this:
- The validator prints `vm_matrix_validate: PASS (artifact=<12 hex>..., vms=[W10-22H2, W11-23H2, W11-24H2])` and exits 0.
- Each `per-vm\<VM>.json` has `defender_scan_verdict: "clean"`,
  `launch_exit_code: 0`, `defender_signature_age_hours` from 0 to 48, and the
  same `artifact_sha256`, `guest_artifact_sha256`, `stub_sha256` and
  `source_commit`.
- For an unsigned EXE each guest records `authenticode_status: "NotSigned"`,
  an empty signer, and `authenticode_timestamp_valid: false`. A signed
  qualification EXE requires `Valid` and a valid timestamp.
- Exit 1 lists the failed criteria (the gate shows the row as `partial`), 2
  means no file (`unverified`), and 3 means malformed (`blocked`). If Defender
  is stopped in a guest, the verdict is `error`.

## 5. Commit the evidence (before promotion)

`tools/promote_stub.py` requires a tree with no tracked or untracked changes,
and it reads `release-evidence/vm_matrix.json` from that tree. Commit only the
evidence, on top of the release commit:

```powershell
git add release-evidence
git commit -m "release: clean-VM evidence for <version>"
```

The gate accepts this commit because only `release-evidence/` changed since
`$commit`. Any other change after the capture, apart from `docs/` and the
published `stub/prebuilt/`, requires a new capture.

## 6. Stage the stub and check the gate

From the same clean checkout, now at the evidence commit, use the same seed.
The fresh build reproduces `$stub` byte for byte, which the gate checks
against the matrix.

```powershell
$evidenceCommit = (git rev-parse HEAD).Trim()
& $py tools\promote_stub.py --source-commit $evidenceCommit --shuffle-seed $seed --dry-run
& $py tools\promote_stub.py --source-commit $evidenceCommit --shuffle-seed $seed --scope v1-exe --release-artifact $artifact --stage-dir .test-release-candidate
```

Staging succeeds only when every required `v1-exe` row is proven for the same
stub, source commit, and packed artifact. The broader virtualization and
runtime-hardening rows are outside the v1 compatibility scope but remain
visible in the full development matrix. Review
`.test-release-candidate\lethe_stub_x64.dll`, its `.manifest.json` and
`evidence\`. Then publish both files into `stub\prebuilt\` in a reviewed
commit. After publishing, this command should list neither
`provenance.fresh_native_stub` nor `release.clean_vm_matrix`:

```powershell
& $py tools\production_gate.py --scope v1-exe --release-artifact release\App.packed.exe --evidence .test-release-candidate\evidence\production-evidence.json
```

## 7. Limits of this evidence

- The 14-day freshness limit (`--vm-matrix-max-evidence-age-hours`) applies to
  the capture time. The 48 h limit applies only to the Defender signatures.
- Exit code 0 shows the artifact ran on each Windows build. It is not a
  functional test of the application.
