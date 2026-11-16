# Clean-VM release scan runbook (owner)

This runbook is the one `RELEASE_ENGINEERING_V2.md` §2.4 option C refers to.
It produces the evidence that moves `release.clean_vm_matrix` from
`unverified` to `proven`. It cannot be automated from the development
machine: it needs three clean VMs, your signing certificate, and Defender
running inside each guest.

## 1. Prerequisites (once)

| Item | Requirement |
|---|---|
| VMs | `W10-22H2` (build 10.0.19045), `W11-23H2` (10.0.22631), `W11-24H2` (10.0.26100). Each is a fresh install with no third-party AV, Defender real-time and cloud protection on, and VMware Tools installed. |
| Guest account | An administrator account that logs on automatically. `vmrun runProgramInGuest -interactive` needs a logged-on desktop. |
| Snapshot | Take one snapshot per VM in that state, using the same name on all three (for example `clean-2026-11-16`). Refresh the Defender signatures before taking it, because evidence fails when the signatures are more than 48 h old at capture time. |
| VM location | Keep `<name>.vmx` under `%USERPROFILE%\Documents\Virtual Machines` or `C:\Virtual Machines`. Pass the bare name (`W10-22H2`), never the .vmx path: the name is recorded as `vm_name`, and a path fails the schema, which marks the row `blocked`. |
| Hyper-V instead | Enable the "Guest Service Interface" integration service. Expect one credential prompt per `Invoke-Command`, because the script has no `-Credential` parameter. |

## 2. Artifact

The matrix covers exactly one artifact, identified by SHA-256: the signed
binary you will ship. It must exit with code 0 on its own when launched with
no arguments. The VMware path waits without a timeout; the Hyper-V path kills
the process after 300 s and records exit code -2.

```powershell
$py = '.venv\Scripts\python.exe'                      # clean checkout, repo root
$seed = '<64 hex digits; record it>'                  # virtualization needs 32 bytes
.\stub\build_stub.ps1 -Clean -ShuffleSeed $seed
& $py lethe.py --stub-path stub\build\Release\lethe_stub_x64.dll <App.exe> release\App.packed.exe
signtool sign /fd SHA256 /tr <RFC3161 timestamp URL> /td SHA256 /a release\App.packed.exe
signtool verify /pa /v release\App.packed.exe
```

## 3. Capture, aggregate, validate

```powershell
$env:LETHE_VMWARE_VM_PASS    = '<VM encryption password>'  # only for encrypted VMs (W11 + vTPM)
$env:LETHE_VMWARE_GUEST_USER = '<guest admin user>'
$env:LETHE_VMWARE_GUEST_PASS = '<guest password>'
$artifact = (Resolve-Path release\App.packed.exe).Path
$perVm    = Join-Path $PWD 'release-evidence\per-vm'
foreach ($vm in 'W10-22H2','W11-23H2','W11-24H2') {
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_run.ps1 `
        -TargetVm $vm -VmSnapshot clean-2026-11-16 -Artifact $artifact `
        -EvidenceOut $perVm -Hypervisor vmware
}
& $py scripts\vm_matrix_aggregate.py --inputs release-evidence\per-vm --output release-evidence\vm_matrix.json
& $py scripts\vm_matrix_validate.py --matrix release-evidence\vm_matrix.json --required w10-22h2,w11-23h2,w11-24h2
& $py tools\production_gate.py --scope all --format json
Remove-Item Env:LETHE_VMWARE_VM_PASS, Env:LETHE_VMWARE_GUEST_USER, Env:LETHE_VMWARE_GUEST_PASS
```

Run the aggregator from the repository root, or pass `--output`; its default
output path is relative to the current directory.

## 4. What "pass" looks like

- Every `release-evidence\per-vm\<VM>.json` has `defender_scan_verdict: "clean"`,
  `authenticode_status: "Valid"`, `authenticode_timestamp_valid: true`,
  `launch_exit_code: 0`, `defender_signature_age_hours` from 0 to 48, and one
  shared `artifact_sha256` equal to `Get-FileHash release\App.packed.exe`.
- The validator prints `vm_matrix_validate: PASS (artifact=<12 hex>..., vms=[W10-22H2, W11-23H2, W11-24H2])`
  and exits 0. Exit 1 lists failed criteria (the gate shows the row as `partial`),
  2 means no file (`unverified`), and 3 means malformed (`blocked`).
- `production_gate.py --scope all` no longer lists `release.clean_vm_matrix`.
- If Defender is stopped in a guest, the verdict is `error` rather than
  `clean`. Both capture paths now enforce this.

## 5. Before stub promotion

`tools/promote_stub.py` requires a tree with no tracked or untracked changes,
and it reads `release-evidence/vm_matrix.json` from that tree. Commit
`release-evidence/` first, or the promotion run fails as "source tree is not
clean" and never sees the matrix.

## 6. Known limits of this evidence (not yet enforced by the gate)

- The matrix is bound to one artifact hash only. It records no stub hash and
  no source commit, and the gate does not compare it with the release being
  promoted. Any valid matrix, including a stale one, makes the row proven.
- There is no freshness limit on `aggregated_at` or `evidence_captured_at`.
  The 48 h limit applies to the Defender signatures at capture time.
- `vm_name` is not checked against `windows_version` (for example, that `W11-24H2`
  really reports build 26100).
- The VMware path ignores `-LaunchTimeoutSec`, and it picks the newest crash dump
  without filtering by time.
