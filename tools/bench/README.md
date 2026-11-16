# Lethe performance harness

Repeatable measurements of what protection costs. Every script refuses to run
while a live timing-sensitive session is on the machine (processes named
`Orion*`, `Venice*`, `chiaki*`, `Pulse*`) unless `--force` is passed. Results
are medians over many runs. Each line also shows p10, p90 and IQR/median, so
you can see how noisy the host was. Work files go to `.test-bench/` (ignored by
git). Nothing here modifies tracked files.

Run everything with the locked interpreter from the repository root:
`.venv\Scripts\python.exe tools\bench\<script>.py ...`

| Script | Measures |
|---|---|
| `build_bench_stub.py --name N [--timing]` | Builds `stub/` into `.test-bench/stubs/N.dll` with a fixed 32-byte shuffle seed, so builds being compared use the same handler variants. It also writes the bench-only manifest that virtualization needs. `--timing` adds `-DLETHE_BENCH_TIMING=ON`. |
| `bench_startup.py --stub L=PATH ...` | Original vs packed startup: CreateProcess→exit (`wall`) and CreateProcess→`main` (`main`, probe inputs). With a `--timing` stub, it also reports each stub phase (key derivation, metadata, per-section key/scratch/GCM/inflate/wipe, imports, relocs, TLS, protections). |
| `bench_vm.py --variant L=REF ... [--page-sizes 256,512,1024,2048]` | Crypto throughput (GCM, SHA-256, HKDF) and paged-VM cost (entry/exit, per instruction, page-crossing penalties), plus a page-size sweep: entry with one full page, 3 KB of straight-line code, and a ~590-byte loop body. It compiles `stub_bench/stub_bench.c` against `git archive REF` or a saved `stub/src` copy, so before and after are measured in one run. |
| `bench_vm_exe.py --stub L=PATH [--tree L=DIR] [--page L=N] ...` | Real lifted x64 routines (leaf, 5-instruction loop, MUL/IMUL mix) virtualized in a packed EXE, compared with native. Results must match native bit for bit. `--tree` packs a label with another repository tree (for example `git archive` of an earlier commit), and `--page` overrides the packer's bytecode page size for that label. The page size actually sealed is recorded and checked. |
| `bench_memguard.py --stub PATH` | Memory-guard first-touch fault cost per code page (measurement only). |
| `bench_pack.py --stub PATH [--tree DIR]` | Pack time plus the peak working set and peak commit of the `lethe.py` process. `--profile INPUT` runs a cProfile of one pack. |

Inputs: `probe-small` (static-CRT probe), `probe-8m` and `probe-64m` (the probe
plus 8 or 64 MiB of read-only data, half random and half text, generated as a
COFF object), `gh` (GitHub CLI, Go, about 40 MiB) and `node` (Node.js, MSVC
C++, about 88 MiB). The real binaries run `--version`. They are packed from
their install location into `.test-bench/packed/` and never modified.

Typical before/after session:

```powershell
$py = '.venv\Scripts\python.exe'
& $py tools\bench\build_bench_stub.py --name opt
& $py tools\bench\build_bench_stub.py --name opt-timing --timing
& $py tools\bench\bench_startup.py --stub base=.test-bench\stubs\base.dll --stub opt=.test-bench\stubs\opt.dll --stub opt-timing=.test-bench\stubs\opt-timing.dll
& $py tools\bench\bench_vm.py --variant base=HEAD --variant opt=WORKTREE
& $py tools\bench\bench_vm_exe.py --stub base=.test-bench\stubs\base.dll --stub opt=.test-bench\stubs\opt.dll
& $py tools\bench\bench_memguard.py --stub .test-bench\stubs\opt.dll
& $py tools\bench\bench_pack.py --stub .test-bench\stubs\opt.dll
```

Notes:

- A `--timing` stub writes one `LETHE_STUB_TIMING v1 ...` line to stderr on
  every successful start. It is a measurement instrument only. Never promote
  or ship it (`tools/promote_stub.py` builds fresh with the option off).
- The interleaved round order (original, A, B, original, A, B, ...) spreads
  slow drift on the host evenly across variants. Other compilers or agents
  running at the same time still add noise, so repeat any surprising number.
- The VM microbenchmark uses the canonical opcode map. The per-build shuffle
  adds one table lookup per dispatch plus the volatile handler variants;
  `bench_vm_exe.py` includes both because it runs the real shuffled stub.
