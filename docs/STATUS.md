# Lethe status

Snapshot of `hardening/native` at `8c7cd37` (2026-11-17). It records what is
built and verified, what is built but still experimental, and what is not
finished. Update it when any of those change.

Lethe is **not release-ready**. The production gate
(`tools/production_gate.py`) is red with 15 of 19 required rows proven, and
the tracked prebuilt stub is not yet promoted, so default packing without
`--stub-path` fails closed.

## Release gate

From `docs/production_compatibility.json`:

| Row | Status | What closes it |
|---|---|---|
| 15 loader, mitigation, DLL and output rows | proven | — |
| `virtualization.selected_functions` | partial | Lifter coverage (see [Virtualization](#virtualization)) |
| `hardening.runtime_layers` | experimental | Clean-VM matrix on W10-22H2, W11-23H2 and W11-24H2, plus a decision on defaults |
| `provenance.fresh_native_stub` | blocked | Promote a stub built from a clean checkout (`tools/promote_stub.py`) |
| `release.clean_vm_matrix` | unverified | Run `docs/RELEASE_SCAN_RUNBOOK.md` |

`provenance.fresh_native_stub` is derived from the stub, not declared: it
turns green on its own once a clean-source stub is promoted. During a
promotion run it is judged against the candidate stub and the evidence that
candidate produced, which is what makes promotion possible at all.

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
Authenticode signing, Intel CET hardware, and CET strict mode.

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

On the production target in `lifter/BAIL_HEATMAP.md` (4,950 candidate
functions), **3,307 functions are liftable**, up from 4. All pass the
direct-control proof. Supported:

- Scalar integer register and memory code, with a Unicorn differential
  oracle for every construct.
- Direct and RIP-relative indirect calls out of the VM, with exceptions from
  the callee unwinding through the original frame.
- Exception-bearing functions whose handlers can never resume inside the
  function: destructors, `__finally`, stack-cookie checks (2,191 of the
  3,307). A fault inside the VM unwinds through the function's own frame, and
  VM state is wiped on unwind.
- Tail jumps out of a function.
- MSVC switch tables embedded in a function's range.
- Bytecode in independently authenticated 1 KiB pages, one decrypted page
  resident per running call. A lifted 5-instruction loop costs 472 ns per
  iteration, against about 1 ns natively.
- `tools/virtualization_select.py` ranks candidates, skips tiny wrappers by
  default, takes a hot-function list, and reports the bytecode cost.

### Memory guard (experimental, off by default)

- Page keys derived on demand from the scattered master key; no resident
  page-key table.
- Sections split by streaming, so a whole section is never plaintext at once.
- `--memory-guard-evict` re-encrypts idle code pages; `--memory-guard-bind`
  folds stub integrity into page keys.
- Native soak suites passed 20 of 20 repeated runs and one long soak. Node,
  the Rust fixture and gh.exe produce output identical to the original under
  every memory-guard configuration.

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
| Memory guard | Startup is very slow on large runtimes: a Node script that takes 8.6 s unpacked took 34.6 s with `--memory-guard`, and a small probe's overhead rose from +3.5 ms to +54 ms. Each page activation that freezes the process takes a system-wide thread snapshot (`memguard.c`), so the cost grows with the number of threads on the machine. |
| Memory guard | One documented race remains: a page activated for execution while another thread reads it as data (`docs/MEMGUARD_CYCLING_DESIGN.md` §7). |
| Memory guard | Refuses inputs that enforce Control Flow Guard. Covers executable sections only; read-only data is not protected. |
| Anti-debug | Two `GetThreadContext(GetCurrentThread())` calls in `antidebug.c` rely on behaviour Microsoft documents as invalid. No conservative default-on mode exists. |
| Virtualization | Not liftable yet: CHAININFO fragment records (597), SSE moves (435), atomic `lock` forms (231), jumps or fall-through into chained fragments (177), frames over the 2 KB bridge reservation (107), functions whose catch or `__except` resumes inside them (6), and smaller buckets. |
| Virtualization | For a fault inside the VM, the reported address and register context describe the interpreter, not the original instruction. Divide-by-zero inside the VM terminates the process. |
| Virtualization | The default selection on the production target adds about 13.7 MB. Real selections should be much smaller; use the selection tool's filters. |
| Obfuscation | No supported build of the stub itself through the pass, and no string or constant encryption transform. |
| Startup | Parallel per-section inflate for EXEs is not implemented (estimated −48 ms on node.exe). The Clang branch of the libdeflate build is untested. |
| Gate tooling | `apply_stub_provenance` in `tools/production_gate.py` does not check that stub sources are unchanged since the manifest's commit, duplicates manifest checks that also exist in `tools/release_check.py` and `packer/assemble.py`, and leaves the candidate's commit check to `promote_stub.py`. It fails closed; these are tightening items. |
| Docs | `docs/venice_server_shard_v3_qualification.json` pins stub source hashes that have changed and needs a re-pin. `docs/PE_UNIVERSAL_READINESS.md` §4 can move forwarded exports, mixed named and ordinal exports, and 500+ exports to native evidence (`tests/test_dll_exports_native.py`). |

### Needs the owner

1. **Clean-VM matrix, signing and Defender scan** on W10-22H2, W11-23H2 and
   W11-24H2, following `docs/RELEASE_SCAN_RUNBOOK.md`.
2. **Stub promotion** from a clean checkout with a 64-hex-digit shuffle seed
   (`tools/promote_stub.py`). Until then, pack with
   `--stub-path stub\build\Release\lethe_stub_x64.dll`.
3. **Defaults** for anti-debug and memory guard, once the matrix exists.
4. **Intel CET hardware** validation and CET strict mode.
5. **Merge to `main`.** `main` has diverged (46 commits not in
   `hardening/native`), so this is a reviewed merge, not a push.
6. **Server shard backend.** The protocol, threat model and loopback dev
   gate exist (`docs/SHARD_V3_*`); no production backend does.

## Accepted limits

- Code that is executing is plaintext in memory, and repeated snapshots
  collect every page a program executes. Virtualized functions are the
  exception: they never exist as native code.
- The import table can be rebuilt from a memory dump.
- No client-side packer is unbreakable; see "Scope & limits" in the README.

## Rebuilding locally

Build output is not tracked. From a fresh checkout:

```powershell
uv sync --frozen --group dev
.\stub\build_stub.ps1 -Clean
# optional, needs the LLVM 18.1.8 dev package (clang+llvm-18.1.8-x86_64-pc-windows-msvc)
powershell -ExecutionPolicy Bypass -File obfuscation\build_windows.ps1 -LlvmRoot D:\llvm-18.1.8
```
