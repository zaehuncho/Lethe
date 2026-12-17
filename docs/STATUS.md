# Lethe status

Snapshot of `feat/shard-server` (2026-12-16). It records what is built and
verified, what is built but still experimental, and what is not finished.
Update it when any of those change. Latest full run of `tests/` and
`obfuscation/tests/`: 5,740 passed, 216 skipped, 0 failed (2026-12-16, at
`05d28d7` plus the one-test fix in it; native lanes off). The full run with
every native lane on (2026-12-16, at `a56c1de`): 5,352 passed, 2 failed,
both since resolved. One was a source-contract test the tamper-monitor fix
changed. The other was CPython's own `test_asyncio.test_sock_lowlevel`
hanging, which hangs with the unpacked Python on that machine too. The detailed
verification table below is from `hardening/native` at `8c7cd37`
(2026-11-17).

The v1 release profile (`--v1-release`, gate `--scope v1`) is **green: 27 of
27 rows proven** (2026-12-16). The tracked prebuilt stub
(`f8c78c01…`, built from `0121eaf`) was promoted by `tools/promote_stub.py
--scope v1`: CTest 12/12, the native round trip, the production corpus with
`-V1` (67/67) and Windows Sandbox (W11-24H2) captures of the release EXE, the
release DLL and one pack per promoted feature. Only the server shard is
outside v1.

## Release gate

From `docs/production_compatibility.json`:

| Row | Status | What closes it |
|---|---|---|
| 15 loader, mitigation, DLL and output rows | proven | — |
| `virtualization.selected_functions` | proven (approved opt-in, lifter-accepted functions) | Per-feature capture `vm_matrix_feature_virtualization.json` of an EXE packed with `--v1-release --selection-args`; native corpus lanes `exe.virtualization.runtime` and `dll.virtualization.runtime`. Coverage limits: see [Virtualization](#virtualization) |
| `hardening.anti_debug` | proven (approved opt-in) | Per-feature clean-VM capture `release-evidence/vm_matrix_feature_anti_debug.json` of an EXE packed with `--anti-debug on` (one W11-24H2 or W11-25H2 guest; Windows Sandbox allowed) |
| `hardening.memory_guard` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_memory_guard.json` of an EXE packed with `--memory-guard --memory-guard-evict` |
| `hardening.memory_guard_bind` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_memory_guard_bind.json` of an EXE packed with `--anti-debug on --memory-guard --memory-guard-bind`; promoted only with or after the anti-debug and memory-guard rows |
| `hardening.tamper_monitor` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_tamper_monitor.json` of an EXE packed with `--tamper-monitor`; real overlays, a compatibility shim and a security product still untested |
| `hardening.process_hardening` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_process_hardening.json` of an EXE packed with `--process-hardening` |
| `hardening.strict_dll_search` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_strict_dll_search.json` of an EXE packed with `--process-hardening --strict-dll-search`; promoted with or after process hardening |
| `virtualization.paged_format` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_virtualization_paged.json` of an EXE packed with `--virtualize-paged` and a selection (PackInfo bit `FLAG_DVM_PAGED_FORMAT`); native lanes `exe/dll.virtualization_paged.runtime` |
| `virtualization.whole_program` | proven (approved opt-in) | Per-feature capture `vm_matrix_feature_virtualization_all.json` of an EXE packed with `--virtualize-all` (PackInfo bit `FLAG_DVM_WHOLE_PROGRAM`); native lanes `exe/dll.virtualization_all.runtime`. Measured on small first-party programs only |
| `obfuscation.compile_time` | proven (approved for release builds) | Per-feature capture `vm_matrix_feature_obfuscation.json` of a `--v1-release` pack of `tools/obfuscation_fixture.py`'s obfuscated build; native lanes `exe.obfuscation.build` and `exe.obfuscation.runtime`. The packed file carries no mark of obfuscation, so the capture is tied to the fixture through `features.json` |
| `provenance.fresh_native_stub` | proven | The promoted prebuilt's manifest: clean source `0121eaf`, scope v1 |
| `release.clean_vm_matrix` | proven | `release-evidence/vm_matrix.json` and `vm_matrix_dll.json` (Windows Sandbox, W11-24H2) |

`provenance.fresh_native_stub` is derived from the stub, not declared: it
turns green on its own once a clean-source stub is promoted. During a
promotion run it is judged against the candidate stub and the evidence that
candidate produced, which is what makes promotion possible at all.

The five `hardening.*` rows replace the old shared `hardening.runtime_layers`
row, so each feature graduates on its own evidence. Promotion means approved
opt-in: a promoted option is allowed in `--v1-release` builds and stays off
unless the publisher asks for it. Promoting a row adds it to
`packer/container.V1_PROMOTED_ROWS` and removes it from
`tools/production_gate.V1_EXCLUDED_FEATURES` in one reviewed change;
`tests/test_v1_promotion.py` keeps the two in step. Every feature row is
promoted for 1.0.0: the five runtime-hardening rows, `--strict-dll-search`,
the three virtualization rows and compile-time obfuscation. The gate proves
each from its per-feature capture (`--release-feature-artifact`) and its
native corpus checks. `scripts/vm_matrix_capture_all.ps1` captures the
release EXE, the release DLL and all ten features in one Windows Sandbox
session. Only the server shard stays outside v1.

## Verification on this commit

Run on the development machine (Windows 11 build 26200, Ryzen 7 5800X) with
every `LETHE_RUN_NATIVE_*` opt-in flag on except the long soak:

| Check | Result |
|---|---|
| Stub build (`stub\build_stub.ps1 -Clean`) | clean |
| `tests/` excluding `test_lifter*.py` | 1,016 passed, 6 skipped |
| `tests/test_lifter*.py` | 860 passed |
| `obfuscation/tests` (LLVM 18.1.8) | 447 passed, 2 skipped |
| `tests/roundtrip.ps1` | 19 of 19 |
| `tests/production_corpus.ps1` | 26 of 26 |
| CTest (`stub/tests`) | 9 of 9 (reported by the release lane) |

The six skips need an MSVC shell (2), a shard stub path (2), the long soak
(1), or a promoted stub (1).

Not verified anywhere yet: other Windows versions, a clean Defender scan,
Intel CET hardware, and CET strict mode. Authenticode signing is the
customer's decision: recommended, not required, and not part of the gate (an
unsigned packed EXE qualifies).

## Built and verified

### Packer and stub

- Per-section deflate plus AES-256-GCM, code-hash-bound key, relocations,
  TLS, exception data, resources, delay imports, CFG/XFG preservation, DLL
  lifecycles. Covered by the 15 proven gate rows.
- Stub crypto: AES-NI with PCLMULQDQ and SHA-NI chosen by CPUID, with a
  portable fallback. Both engines are pinned to the `cryptography` library
  by a native known-answer test, including a two-pass streaming decrypt.
- Section inflate uses vendored libdeflate 1.26 (MIT, decompressor only).
- Startup overhead versus the unpacked program fell from +4.1 s to +0.20 s
  on node.exe and from +1.5 s to +85 ms on gh.exe.
- Default `--level` is 6.

### Virtualization

On the production target in `lifter/BAIL_HEATMAP.md` (round 7, 4,328
candidates with chained fragments grouped), **4,269 functions (98.6%) are
liftable**. That is up from 3,523 on the same build before the XMM, atomic,
frame-headroom, chained-fragment, `movsd`, `cvtdq2pd`, byte-shift,
scalar-double, return-site epilogue and 128-bit logical work. All pass the direct-control
proof.
Supported:

- Scalar integer register and memory code, with a Unicorn differential
  oracle for every construct.
- Direct and RIP-relative indirect calls out of the VM, with exceptions from
  the callee unwinding through the original frame.
- Exception-bearing functions whose handlers can never resume inside the
  function: destructors, `__finally`, stack-cookie checks (3,109 of the
  4,269). A fault inside the VM unwinds through the function's own frame, and
  VM state is wiped on unwind.
- SSE2 scalar double arithmetic, compares and conversions (`addsd`, `subsd`,
  `mulsd`, `divsd`, `maxsd`, `minsd`, `sqrtsd`, `comisd`, `ucomisd`,
  `cvtsi2sd`, `cvttsd2si`). The stub runs the host instruction under the
  thread's own MXCSR, so rounding mode, results and status flags are the
  CPU's. `tools/stub_mxcsr_audit.py` checks on a built stub that nothing else
  in it touches floating-point state.
- Native calls that return into a function's epilogue. The few epilogue bytes
  (`add rsp, N; pop ...; ret`) stay native so the unwinder sees what it would
  see in the original; on the production target that is 1,546 bytes in 140
  functions.
- Tail jumps out of a function.
- MSVC switch tables embedded in a function's range.
- Bytecode seals in authenticated `DVSB` basic-block envelopes by default,
  one decrypted block resident per running call. The paged envelope remains
  available through `PackOptions(use_block_vm=False)` / `--virtualize-paged`.
  On the current Ryzen 7 5800X benchmark host a lifted 5-instruction loop
  costs about 12.0 us per iteration under blocks versus 663 ns under pages
  (about 0.62 ns natively); a one-instruction call costs about 23.1 us
  versus 11.9 us. The block path is a hardening trade, not a speedup.
- `tools/virtualization_select.py` ranks candidates, skips tiny wrappers by
  default, takes a hot-function list, and reports the bytecode cost. With
  `--acknowledge-padding-gaps` its argument file also acknowledges the
  coverage gaps verified as INT3/NOP filler; other gaps stay the owner's.
- Pack-time lift verification (`lifter/lift_verify.py`): every function a pack
  virtualizes runs as original x64 and as lifted bytecode from deterministic
  generated states (14 per function by default), and a divergence, or a
  function no state could be compared for, refuses the pack. The coverage
  report names instruction forms the states did not exercise. Over all 4,723
  liftable functions of `python312.dll` it found no divergence. The x64 side is
  Unicorn (GPL-2.0), installed with the `virtualize` dependency group and run
  only inside the packer: verification runs when it is installed,
  `--require-lift-verification` makes it mandatory, and a v1 release build
  always requires it.
- Application-shaped corpus (`tests/test_native_virtualization_app_corpus.py`,
  50 first-party functions): the selection tool picks 26; 17 frameless leaf
  functions lift and run correctly but only as explicit specs, because
  discovery cannot yet prove a leaf's extent. Both bytecode formats print
  exactly what the original prints; no mis-lift was found. Every refused
  function's blocker is in `lifter/BAIL_INVENTORY.md`. A dense switch whose
  jump table sits in another chained fragment turns virtualization off for the
  whole image (fail closed).

### Memory guard (experimental, off by default)

- Page keys derived on demand from the scattered master key; no resident
  page-key table.
- Sections split by streaming, so a whole section is never plaintext at once.
- `--memory-guard-evict` re-encrypts idle code pages; `--memory-guard-bind`
  folds stub integrity into page keys.
- Native soak suites passed 20 of 20 repeated runs and one long soak. Node,
  the Rust fixture and gh.exe produce output identical to the original under
  every memory-guard configuration.
- Compatibility with how applications behave (`docs/MEMGUARD_COMPATIBILITY.md`,
  this machine only): program vectored handlers first and last, handler churn,
  unhandled-exception filters, an in-process crash reporter, SEH, C++
  exceptions, a JIT with dynamic unwind data, early and late threads, the
  thread pool, fibers and a concurrent stress match the unprotected program.
  Not covered yet: .NET, JVM, Go and V8 under eviction, out-of-process crash
  reporters, and handlers a DLL registers through its own imports (these stay
  ahead of the guard).

### Compiler obfuscation

- The LLVM pass (control-flow flattening, opaque predicates, MBA, bogus
  control flow, per-build seed) builds against LLVM 18.1.8 and runs on
  Windows as the standalone `lethe-obf` driver between two clang-cl steps.
  The `-fpass-plugin` route does not work with prebuilt Windows LLVM.
- The differential oracle covers 21 programs across levels, seeds and
  transform toggles. A 1,650-build seed sweep had no failures.
- Cost: code size 2.4x to 4.2x by level; flattened hot loops run 2 to 5 times
  slower. Strength is moderate: it has the well-known flattening shape.

### Release tooling

- Clean-VM evidence is bound to a stub hash, a source commit and a 14-day
  freshness limit; `docs/RELEASE_SCAN_RUNBOOK.md` runs top to bottom.
- `tools/bench/` gives repeatable startup, VM, memory-guard and pack
  benchmarks.

## Not finished

### Engineering work

| Area | Gap |
|---|---|
| Memory guard | Startup cost on large runtimes (2026-12-14, one AMD Zen 3 host, current stub): `node --version` takes 23 ms unpacked, 230 ms plain-packed and 544 ms with `--memory-guard` (548 ms with eviction); a 4.8 s Node workload takes 5.0 s plain-packed and 6.2-6.4 s with the guard (6.4-6.7 s with eviction). A static-CRT probe's guard overhead is +4 ms (it was +54 ms, and that Node workload ratio was 8.6 s to 34.6 s, when each freeze took a system-wide thread snapshot). Most of the remaining cost is first-touch decryption of the pages a large program uses. |
| Memory guard | A thread the process cannot suspend even after granting itself the rights (injected by an elevated or SYSTEM process; an OWNER RIGHTS entry that takes away the owner's right to change its DACL) that is outside the guard, even an idle one, blocks every freeze; the next decrypt of a cold page then fails closed (exit 13) after 5 s, so a program that ran unpacked can stop. The program's own restricted threads are taken over and their DACLs restored. System calls that read a non-resident guarded page fail; a program's own `VirtualProtect` of a cold code page to executable runs ciphertext; the handler needs a few KiB of the faulting thread's stack; an outside process can still make the guard decrypt every page (`docs/MEMGUARD_CYCLING_DESIGN.md` §8). |
| Memory guard | Refuses inputs that enforce Control Flow Guard. Covers executable sections only; read-only data is not protected. |
| Anti-debug | No conservative default-on mode exists. The checks and the tamper monitor do not stop a tracer written with this source: one that clears `BeingDebugged` at creation and answers the debug-port queries from an ntdll breakpoint passes them (red-team RR-4, `docs/ANTIDEBUG_DESIGN.md`). The VM redesign (RT-8) that protection depended on is implemented in this tree: virtualized bytecode executes one small basic block at a time under per-block chained keys, so even a tracer that passes every check captures only the block resident at each step, and captures do not reassemble across seeds. Tracing is bounded, not impossible. |
| Anti-debug | False-positive review done (`docs/ANTIDEBUG_FALSE_POSITIVES.md`): every check is safe or fixed for VMs and Sandbox, WER and dumps, ETW, shims, overlays and injected DLLs, accessibility tools, RDP, loaded machines and non-debugger launchers. Residuals: running under a binary-instrumentation tool (Dr. Memory, Pin), a launcher renamed to a debugger's name, a program that arms hardware breakpoints on its own main thread (with `--tamper-monitor`), and any debugger attach, including a just-in-time debugger after a crash. |
| Tamper monitor | Covers the stub's own `.text` and read-only data, except its import address table (overlays and compatibility shims hook it legitimately; RR-40), with a per-run keyed check, the memory guard's pages when `--memory-guard` is on, debugger attach, and the OEP thread's DR0-DR3. It does not cover the program's own sections, the Daedalus bytecode or page cache, or other threads' debug registers. The heartbeat that virtualized functions check is a plain counter in the stub's data, so a process that can write memory can keep it fresh. |
| Tamper monitor | Its schedule check is deliberately load-tolerant: a starved window only counts when the system was idle for it, three windows must starve in a row, and the heartbeat deadline is extended fourfold on a loaded machine. A debugger that also saturates every core can therefore starve the monitor without a detection. The RDTSC gates likewise do not fire on a device whose TSC reads already exceed `RDTSC_UNMEASURABLE` (a guest that traps `rdtsc`). Both are the intended false-positive trade (`docs/ANTIDEBUG_DESIGN.md`), so the timing checks are not evidence on a busy machine. |
| Virtualization | Not liftable yet on `OrionNative.exe` (45 of 4,353, lifter/BAIL_HEATMAP.md round 10): self-recursion (11), a stack-layout decision in the VM bridge (`__chkstk` frames now use a 96 KB bridge entry); catch or `__except` resuming in the function (7); computed jumps, indirect calls and other control flow (9); invalid decodes (6); CRT fail-fast stubs (3); AVX and SSE4.2 string compares (5); and four others. |
| Virtualization | Scalar-double code needs a stub built from this tree: older stubs have no such opcodes, and packing against one is refused by the opcode-mapping check. Scalar single (`addss` and kin) and `cvtsd2si` are not lifted. Hardware results were recorded on one AMD Zen 3 CPU; Intel is unmeasured. |
| Virtualization | A function with a fault-capable instruction in its second to fifth byte is refused at pack time if the entry jump's displacement bytes for that layout would read as an epilogue. Selection cannot predict this, because it depends on where the thunk lands. |
| Virtualization | `tools/virtualization_report.py --format json` writes about 1.7 GB for a production-size target. It streams the file (peak memory about 140 MB on a 3.7 MB build of the production target), but the output is too large to load whole; use the selection tool for a usable list. |
| Virtualization | For a fault inside the VM, vectored exception handlers and first-chance debugger events still see the interpreter's address and registers; frame handlers, filters, WER and second-chance debugging see the guest's (`lifter/EXCEPTION_FRAME_DESIGN.md` §11). Arithmetic flags no guest instruction reads are not materialized in the presented context. Resuming a guest #DE, or resuming any guest fault with changed registers, fails fast. |
| Virtualization | The default selection on the production target adds about 13.7 MB. Real selections should be much smaller; use the selection tool's filters. |
| Obfuscation | No supported build of the stub itself through the pass, and no constant encryption transform. String encryption (`-lethe-strenc`, `lethe.py --llvm-obf-strings`) is new and off by default: it keeps strings out of the file, not out of memory, and skips strings referenced from global initializers. |
| Startup | Parallel per-section inflate for EXEs is not implemented (estimated −48 ms on node.exe). The Clang branch of the libdeflate build is untested. |
| Gate tooling | `apply_stub_provenance` in `tools/production_gate.py` does not check that stub sources are unchanged since the manifest's commit, duplicates manifest checks that also exist in `tools/release_check.py` and `packer/assemble.py`, and leaves the candidate's commit check to `promote_stub.py`. It fails closed; these are tightening items. |

### Not implemented in this release (planned)

| Area | State |
|---|---|
| Tracing (`tracing/`) | Not implemented. A seed-derivation and registry prototype that nothing in the packer, stub or CLI calls: no packed output carries a per-customer mark, so a leaked build cannot be traced. A real design needs a keyed, collusion-resistant mark inside the decrypted payload, authenticated under a key the customer never holds; stub-level variance is not evidence. |
| Bind (`bind/`) | Not enforced: a reference manifest tool only. Nothing embeds the manifest and no stub verifier exists, so a swapped first-party DLL runs. The planned verifier's requirements are in the `bind/lethe_bind.py` docstring. |

### Needs the owner

1. **Clean-VM matrix and Defender scan**: done 2026-12-16 in Windows Sandbox
   (W11-24H2) for the release EXE, the release DLL and every promoted
   feature. W10-22H2 is optional (decided 2026-12-16,
   `RELEASE_ENGINEERING_V2.md` §2.1); without it, Windows 10 is not checked
   on a clean machine before release. Signing is left to the customer.
2. **Stub promotion**: done 2026-12-16 (`f8c78c01…`).
3. **Defaults** for anti-debug and memory guard: decided 2026-12-15, both
   stay off by default (opt-in) for v1. Revisit only once the clean-VM matrix
   has their rows green on every guest.
4. **Intel CET hardware** validation and CET strict mode.
5. **Merge to `main`.** `main` is an ancestor of `feat/shard-server` (draft
   PR #4), so the merge is a fast-forward. It follows stub promotion, so
   `main` receives the promoted stub. `lane/rr-loader` (via
   `merge/rr-loader`) and the v1 DLL parity work joined this branch on
   2026-12-16 after the owner's review.
6. **Server shard backend.** `shard_server/` implements the v3 contract
   (store, issue, grant, rechallenge, migrate, verify, CRL, health) with
   signed layered envelopes, HWID scoring, revocation, rate limits, an audit
   log, TLS 1.3 with device mutual TLS, signed opt-in telemetry, and a Docker
   deployment (`shard_server/README.md`). Launch-bound builds
   (`--shard-release-pubkey`) run the KR2 key-release protocol inside the
   stub: the shard is sealed to a per-launch stub key, signed by the server's
   release key, and never held by the broker (native end-to-end test passes).
   Still owed: an HSM/KMS-backed signer, a native broker, an offline window,
   and anomaly detection.

## Accepted limits

- Code that is executing is plaintext in memory, and repeated snapshots
  collect every page a program executes. Virtualized functions are the
  exception: they never exist as native code, apart from the kept
  `add rsp / pop / ret` epilogues described above.
- The import table can be rebuilt from a memory dump. Anti-dump is
  cosmetic: an automatic dumper rebuilds a runnable EXE from a running pack.
- Non-shard packs unpack statically: the code-hash key binding is an
  integrity mechanism only, and every key-derivation input is in the file.
- Stub string encryption is light obfuscation: its keys are fixed in the
  source and the strings are recoverable from the file without them.
- Marker variance removes fixed literals, not recognisability: a pack's
  structure still identifies it.
- No client-side packer is unbreakable; see "Scope & limits" in the README.

## Rebuilding locally

Build output is not tracked. From a fresh checkout:

```powershell
uv sync --frozen --group dev
.\stub\build_stub.ps1 -Clean
# optional, needs the LLVM 18.1.8 dev package (clang+llvm-18.1.8-x86_64-pc-windows-msvc)
powershell -ExecutionPolicy Bypass -File obfuscation\build_windows.ps1 -LlvmRoot D:\llvm-18.1.8
```
