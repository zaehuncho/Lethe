# Clean-VM release scan runbook (owner)

This runbook is the one `RELEASE_ENGINEERING_V2.md` §2.4 option C refers to.
It produces the evidence that moves `release.clean_vm_matrix` from
`unverified` to `proven`, then stages the release stub. Run it top to bottom.
One clean Windows 11 24H2 or 25H2 guest with Defender running is required: a
VM, or Windows Sandbox (§3a). Other guests are optional and must pass when
captured (decisions in `RELEASE_ENGINEERING_V2.md` §2.1). An unsigned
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
| VMs | `W11-24H2` (build 10.0.26100) or `W11-25H2` (10.0.26200), required; Windows Sandbox can be this guest (§3a). Optional: `W10-22H2` (10.0.19045). Each is a fresh install with no third-party AV, Defender real-time and cloud protection on, and VMware Tools installed when using VMware. |
| Guest account | An administrator that logs on automatically. `vmrun runProgramInGuest -interactive` needs a logged-on desktop. |
| Snapshot | Refresh the Defender signatures, then take one snapshot per VM in that state, with the same name on each (for example `clean-2026-11-16`). Evidence fails when the signatures are more than 48 h old at capture time. |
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
foreach ($vm in 'W11-25H2') {   # or W11-24H2; add 'W10-22H2' when you have it
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_run.ps1 `
        -TargetVm $vm -VmSnapshot clean-2026-11-16 -Artifact $artifact `
        -StubPath $stub -SourceCommit $commit -EvidenceOut $perVm -Hypervisor vmware
}
Remove-Item Env:LETHE_VMWARE_VM_PASS, Env:LETHE_VMWARE_GUEST_USER, Env:LETHE_VMWARE_GUEST_PASS
```

For Hyper-V, use `-Hypervisor hyperv -Credential (Get-Credential)` instead of
the three environment variables.

## 3a. Or capture in Windows Sandbox

Needs the Windows Sandbox feature and the `wsb` command (Windows 11 24H2 or
later). No VM, snapshot, password or guest account is involved. Close any
open Sandbox first, since only one can run.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_run.ps1 `
    -Hypervisor sandbox -TargetVm sandbox -VmName W11-24H2 `
    -VmSnapshot windows-sandbox-fresh -Artifact $artifact `
    -StubPath $stub -SourceCommit $commit -EvidenceOut $perVm
```

It takes about two minutes. A Sandbox window opens and closes on its own:
the capture starts a fresh Sandbox, opens its window (which signs in its
user), turns Defender on and refreshes its signatures from Microsoft, runs
the same guest harness as VMware in the signed-in session, and stops the
Sandbox. If the validator says the build does not match `W11-24H2`, the
Sandbox image has moved on: capture again with `-VmName W11-25H2` when it
reports 10.0.26200. The release notes must say the guest was Windows Sandbox
(`RELEASE_ENGINEERING_V2.md` §2.1 lists the differences from a VM).

## 3b. Capture the packed DLL too

A v1 release qualifies both modes, so capture an EXE matrix and a DLL matrix
on each release guest. The DLL capture is a separate run with its own
evidence directory and its own aggregated matrix. Its artifact is the packed
DLL, packed with the same `$stub`. Pass the host EXE that loads it with
`-DllHost`. The host imports the DLL by name, so the packed file keeps the
original name: for the release sample, `sample_dll.dll` and its host
`static_host.exe` (built by `tests\build_samples.ps1 -StaticCrt`). Build them
with `-StaticCrt`: a fresh Windows Sandbox has no Visual C++ runtime, so a
`/MD` host stops on the loader's "VCRUNTIME140.dll was not found" dialog and
the capture records exit code -2 after the launch timeout. The same applies
to your own DLL and host: they must run on a clean Windows install.

```powershell
$dll      = (Resolve-Path release\dll\sample_dll.dll).Path   # packed, original name
$dllHost  = (Resolve-Path release\dll\static_host.exe).Path  # unpacked host
$perVmDll = Join-Path $PWD 'release-evidence\per-vm-dll'
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_run.ps1 `
    -Hypervisor sandbox -TargetVm sandbox -VmName W11-24H2 `
    -VmSnapshot windows-sandbox-fresh -Artifact $dll -DllHost $dllHost `
    -StubPath $stub -SourceCommit $commit -EvidenceOut $perVmDll
```

The same `-DllHost` works with `-Hypervisor vmware` and `hyperv`. The capture
stages the DLL and the host side by side, checks the host's SHA-256 in the
guest before launch and again after capture, and launches the host from the
staging directory. `launch_exit_code` is the host's exit code, so the host
must exit 0 on its own. The Defender scan and the Authenticode status are
for the DLL. The evidence records `artifact_kind: "dll"`, `dll_name`,
`host_sha256` and `guest_host_sha256`; EXE evidence records
`artifact_kind: "exe"`, and evidence from before this field is read as EXE.

## 3c. Or capture everything in one run

`scripts\vm_matrix_capture_all.ps1` runs every capture one after another in
Windows Sandbox: the packed EXE (§3a), the packed DLL (§3b), and one packed
EXE per promoted feature: the runtime-hardening options, strict DLL search,
the three virtualization variants and an obfuscated build. It then aggregates and validates each
capture (§4) into the file the gate reads. A fresh Sandbox is started for
each capture, about two minutes each, so the whole run takes about
twenty-five minutes. Close any open Sandbox first. No password or credential is
involved: the script never asks for one.

| Capture | Artifact | Gate evidence |
|---|---|---|
| `exe` | `-ReleaseExe` | `release-evidence\vm_matrix.json` |
| `dll` | `-ReleaseDll` launched through `-DllHost` | `release-evidence\vm_matrix_dll.json` |
| `<suffix>` | `<FeatureDir>\<suffix>.exe` | `release-evidence\vm_matrix_feature_<suffix>.json` |

`<suffix>` is `anti_debug`, `memory_guard`, `memory_guard_bind`,
`tamper_monitor`, `process_hardening`, `strict_dll_search`,
`virtualization`, `virtualization_paged`, `virtualization_all` or
`obfuscation`. Each feature's evidence records the gate row it qualifies
(`feature: "hardening.<suffix>"`, or `virtualization.selected_functions`,
`virtualization.paged_format`, `virtualization.whole_program`,
`obfuscation.compile_time`; `vm_matrix_run.ps1 -Feature`).

First pack the feature EXEs with the same `$stub`. Pack the same input as
the release EXE: it must exit 0 on its own. For the repository's own
qualification, `tests\build_production_corpus.ps1 -ExeOnly` builds
`compat_core_exe.exe`, which does; `tests\build\sample_exe.exe` exits 42 and
fails the launch check.

The virtualization EXE needs a selection. Run the selection tool on the same
input, check each coverage gap it prints (code that no unwind record covers:
confirm nothing in it enters a virtualized function), and pass the checked
gaps with `-VirtualizationGap`, separated by `;`:

The obfuscation EXE packs another input: an obfuscated build of a
first-party program. `tools\obfuscation_fixture.py` builds
`obfuscation\tests\release_fixture.cpp` plain and through `lethe-obf`
(level 3, string encryption; it needs the driver and LLVM 18.1.8,
`obfuscation\BUILD.md`) and refuses a build whose output differs, whose
code did not grow or that still holds its probe string:

```powershell
& $py tools\virtualization_select.py --acknowledge-padding-gaps --emit-args release\features\selection.args <App.exe>
& $py tools\obfuscation_fixture.py --out-dir release\obfuscation
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_capture_all.ps1 `
    -Pack -PackInput <App.exe> -StubPath $stub -FeatureDir release\features -SmokeRun `
    -VirtualizeArgs release\features\selection.args `
    -VirtualizationGap '0x1000:0x10:leaf function, not an entry;0x4000:0x8:data in .xreloc' `
    -ObfuscatedInput release\obfuscation\obfuscated.exe `
    -ObfuscationRecord release\obfuscation\obfuscation_fixture.json
```

For `compat_core_exe.exe` the two gaps are a six-byte leaf function at
`0x1000` and the 8-byte address the fixture keeps in its executable `.xreloc`
section at `0x4000`; neither enters a virtualized function.

| Feature | `lethe.py` flags |
|---|---|
| `hardening.anti_debug` | `--anti-debug on` |
| `hardening.memory_guard` | `--memory-guard --memory-guard-evict` |
| `hardening.memory_guard_bind` | `--anti-debug on --memory-guard --memory-guard-bind` (the gate requires anti-debug: bind folds its state into the page keys) |
| `hardening.tamper_monitor` | `--tamper-monitor` |
| `hardening.process_hardening` | `--process-hardening` |
| `hardening.strict_dll_search` | `--process-hardening --strict-dll-search` |
| `virtualization.selected_functions` | `--selection-args <-VirtualizeArgs> --acknowledge-unproven-indirect-targets`, one `--virtualization-gap` per checked gap |
| `virtualization.paged_format` | the same, plus `--virtualize-paged` |
| `virtualization.whole_program` | `--virtualize-all --acknowledge-padding-gaps --acknowledge-unproven-indirect-targets`, the same `--virtualization-gap` entries |
| `obfuscation.compile_time` | none; the input is `-ObfuscatedInput` |

Each feature EXE is packed with `--v1-release` plus that feature's flags,
which is how a publisher who opts in to an approved feature builds; with
`--v1-release` every virtualized function is verified at pack time. A feature
that is not approved for v1 builds needs `-PackProfile default` (no
`--v1-release`); say so when you report the evidence. `-SmokeRun` launches each packed EXE on this machine
and stops if one does not exit 0, so a broken build costs no Sandbox time.
`release\features\features.json` records the flags, the input, the stub and
each output's SHA-256. The capture refuses a feature EXE that no longer
matches it or was packed with another stub. Repacking some features with
`-Only` keeps the other features' entries only when the input, the stub and
`-PackProfile` are the same; otherwise their entries are dropped and the
capture refuses those EXEs until they are packed again.

Then capture everything:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_capture_all.ps1 `
    -StubPath $stub -SourceCommit $commit -Python $py `
    -ReleaseExe $artifact -ReleaseDll $dll -DllHost $dllHost `
    -FeatureDir release\features
```

Per-VM evidence goes to `release-evidence\per-vm`, `per-vm-dll` and
`per-vm-feature-<suffix>`, so evidence from another guest captured into
those directories is aggregated with it. Before each capture, an earlier
`<VmName>.json` for the same guest is renamed to `<VmName>.json.previous`,
so a failed capture cannot leave old evidence to be aggregated. A failed
capture does not stop the others. The run ends with a table of every
capture's result and exits 1 if any capture, aggregation or validation
failed. To repeat only some captures, use `-Only`, for example
`-Only tamper_monitor` or `-Only exe,dll`. `-DryRun` prints the plan as JSON
without running anything. The same defaults as §3a apply (`-VmName W11-24H2`;
pass `W11-25H2` when the Sandbox reports 10.0.26200). `-Signed` drops
`--allow-unsigned` for signed artifacts. `-Hypervisor vmware -TargetVm <vm>
-VmSnapshot <snapshot>` runs the same captures in a VMware guest, with the
§3 environment variables. Hyper-V is not offered here because PowerShell
Direct asks for a credential on every call; use `vm_matrix_run.ps1` directly
for it.

## 4. Aggregate and validate

`vm_matrix_capture_all.ps1` (§3c) already ran these steps for every
capture. Run them from the repository root.

```powershell
& $py scripts\vm_matrix_aggregate.py --allow-unsigned --inputs release-evidence\per-vm --output release-evidence\vm_matrix.json
& $py scripts\vm_matrix_validate.py --allow-unsigned --require-guest-hash --matrix release-evidence\vm_matrix.json `
    --required "w11-24h2|w11-25h2" `
    --expected-stub-sha256 (Get-FileHash $stub -Algorithm SHA256).Hash.ToLower() `
    --expected-artifact-sha256 (Get-FileHash $artifact -Algorithm SHA256).Hash.ToLower()
```

For the DLL matrix (§3b), aggregate its own directory into its own file and
pin the kind. The aggregator refuses entries that mix EXE and DLL evidence or
name different DLLs or hosts.

```powershell
& $py scripts\vm_matrix_aggregate.py --allow-unsigned --inputs release-evidence\per-vm-dll --output release-evidence\vm_matrix_dll.json
& $py scripts\vm_matrix_validate.py --allow-unsigned --require-guest-hash --matrix release-evidence\vm_matrix_dll.json `
    --required "w11-24h2|w11-25h2" --expected-artifact-kind dll `
    --expected-stub-sha256 (Get-FileHash $stub -Algorithm SHA256).Hash.ToLower() `
    --expected-artifact-sha256 (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower()
```

A feature matrix (§3c) is aggregated the same way from its own directory and
validated with `--expected-feature`, which refuses any entry that does not
name that feature:

```powershell
& $py scripts\vm_matrix_aggregate.py --allow-unsigned --inputs release-evidence\per-vm-feature-anti_debug --output release-evidence\vm_matrix_feature_anti_debug.json
& $py scripts\vm_matrix_validate.py --allow-unsigned --require-guest-hash --matrix release-evidence\vm_matrix_feature_anti_debug.json `
    --required "w11-24h2|w11-25h2" --expected-artifact-kind exe --expected-feature hardening.anti_debug `
    --expected-stub-sha256 (Get-FileHash $stub -Algorithm SHA256).Hash.ToLower() `
    --expected-artifact-sha256 (Get-FileHash release\features\anti_debug.exe -Algorithm SHA256).Hash.ToLower()
```

Pass looks like this:
- The validator prints `vm_matrix_validate: PASS (artifact=<12 hex>..., vms=[W11-24H2])` (plus any optional guests) and exits 0.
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
& $py tools\promote_stub.py --source-commit $evidenceCommit --shuffle-seed $seed --scope v1 --release-artifact $artifact --release-dll-artifact $dll --stage-dir .test-release-candidate
```

Staging succeeds only when every required `v1` row is proven for the same
stub, source commit, packed EXE and packed DLL. The broader virtualization and
runtime-hardening rows are outside the v1 compatibility scope but remain
visible in the full development matrix. Review
`.test-release-candidate\lethe_stub_x64.dll`, both manifest forms
(`lethe_stub_x64.manifest.json` for release provenance and the DLL-adjacent
`lethe_stub_x64.dll.manifest.json` for experimental virtualization), and
`evidence\`. Then publish all three files into `stub\prebuilt\` in a reviewed
commit. After publishing, this command should list neither
`provenance.fresh_native_stub` nor `release.clean_vm_matrix`:

```powershell
& $py tools\production_gate.py --scope v1 --release-artifact release\App.packed.exe --release-dll-artifact release\dll\sample_dll.dll --evidence .test-release-candidate\evidence\production-evidence.json
```

## 7. Limits of this evidence

- The 14-day freshness limit (`--vm-matrix-max-evidence-age-hours`) applies to
  the capture time. The 48 h limit applies only to the Defender signatures.
- Exit code 0 shows the artifact ran on each Windows build. It is not a
  functional test of the application.
