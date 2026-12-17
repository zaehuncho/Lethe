# Lethe obfuscation pass: custom compile-time code tangling

This is the compile-time layer of Lethe. The packer (`../lethe.py`) hides the
code until it is unpacked in RAM. This LLVM pass works on the code itself, so
that **after an analyst unpacks the binary the machine code is still
tangled**. It runs at compile time, in LLVM IR, so there is no runtime unpack
step and nothing for a dumper to strip.

Everything is driven by a **per-build seed**, so two builds of the same source
produce different dispatcher constants, different predicate choices,
different bogus blocks and a different subset of MBA rewrites.

**How to build and run it on Windows:** `BUILD.md`. Short version: build
`lethe-obf.exe` against the LLVM 18.1.8 package, then compile each file in
three steps (`clang-cl /O2 ... -Xclang -emit-llvm-bc` -> `lethe-obf` ->
`clang-cl /O2 ... -Xclang -disable-llvm-passes`), or put
`tools/lethe_cl.py` in front of clang-cl as a compiler launcher. The
`-fpass-plugin` route **does not work** with the prebuilt Windows clang-cl
(BUILD.md section 6).

## What it does (all semantics-preserving)

| Transform | Knob | What it emits |
|---|---|---|
| **Control-flow flattening** | `-lethe-flatten` / `LETHE_OBF_FLATTEN` | Each eligible function becomes one dispatcher loop: `switch` over a stack state variable with **per-build-random** 32-bit case constants. `switch` terminators are kept, with every case routed through the dispatcher. Cross-block SSA values and PHIs are demoted to stack slots. |
| **Opaque predicates** | `-lethe-opaque` / `LETHE_OBF_OPAQUE` | Rewrites some `br Dest` into `br OPAQUE_TRUE, Dest, Bogus`. |
| **MBA substitution** | `-lethe-mba` / `LETHE_OBF_MBA` | Rewrites integer `add/sub/and/or/xor` into mixed boolean-arithmetic identities: the primary ones are the identities `../daedalus/daedalus_mba.py` proves, plus one seed-selected alternate per opcode. Operands are `freeze`d, so the rewrite stays exact even for undef inputs. |
| **Bogus control flow** | `-lethe-bcf` / `LETHE_OBF_BCF` | Splits blocks (including the entry block, after its static allocas) and guards the second half behind an opaque predicate with a dead alternate path. This feeds the flattener, and it means single-block functions get flattened too. |
| **String encryption** (off by default) | `-lethe-strenc` / `LETHE_OBF_STRENC` | A module pass (`src/LetheStringEncryption.cpp`) that runs before the others. Each NUL-terminated narrow or wide string constant whose every use is an instruction is replaced by a private writable copy XORed with a per-string splitmix64 keystream from the build seed. Every function that uses it calls a private decrypt helper at entry; the helper decrypts in place once (compare-exchange on a per-string state word, release/acquire publish), so racing threads never see ciphertext. The plaintext global is deleted. Left alone: strings used by a global initializer, a `naked` or `lethe_skip` function, externally visible or thread-local strings, and strings in an explicit section. **Strength:** keeps strings out of the file (static scans, `strings`, signatures); a string is plaintext in memory from its first use, and its key is an immediate at the call site. |

Intensity: `-lethe-obf-level` / `LETHE_OBF_LEVEL` = 0 (off), 1 (default), 2, 3.
The level scales the MBA / predicate / split probabilities. Every eligible
function is flattened at every level >= 1.

The MBA identities (exact in Z/2^n). For each rewritten site the seed picks
one of the two; `tests/test_identities.py` checks all ten exhaustively over
Z/2^8 and Z/2^16 and on samples in Z/2^32 and Z/2^64:

```
a + b = (a ^ b) + 2*(a & b)     = (a | b) + (a & b)
a - b = (a ^ b) - 2*(~a & b)    = (a & ~b) - (~a & b)
a ^ b = (a | b) - (a & b)       = (a + b) - 2*(a & b)
a & b = (a | b) - (a ^ b)       = (a + b) - (a | b)
a | b = (a & b) + (a ^ b)       = b + (a & ~b)
```

**Note on opaque predicates:** a predicate that is true over the integers is
not automatically true under two's-complement wraparound, and a false
"always true" predicate corrupts control flow. The pass only uses low-bit
invariants whose proof is a mod-2^k argument: `x*(x+1)`, `x*x+x`, `x*(x^1)`
and `x*x-x` are even, and `(x|1)^2 = 1 (mod 8)`. `tests/test_identities.py`
checks them exhaustively over Z/2^8 and Z/2^16, and on 2^20 samples in Z/2^32.
(The previous version of this note said `7*y*y - 1 != x*x` breaks under
wraparound. It doesn't: squares are 0/1/4 mod 8 and `7y^2-1` is 3/6/7 mod 8.
The same test pins that down.) `x` is a volatile load of one private
per-module global, so nothing can assume its value. The five forms were picked
because they survive both LLVM's IR optimizer (`opt -O3`) and the backend
(`llc -O3`). An earlier `x|(x+1)` odd form was dropped because InstCombine
proves it.

## What is left alone (correctness over coverage)

A transform that cannot provably handle a construct skips it. **Skipping is
always allowed; miscompiling never is.** `lethe-obf -lethe-stats` prints the
reason for each function.

| Skipped by | Construct | Why |
|---|---|---|
| everything | `optnone` (all of `/Od`), `naked`, `annotate("lethe_skip")`, declarations | no optimizer contract / no frame / opted out |
| flattening | any EH pad: `landingpad`, `catchswitch`, `catchpad`, `cleanuppad` (C++ `try`, RAII cleanups, SEH `__try`), `invoke` | funclet structure and unwind edges cannot be routed through a dispatcher |
| flattening | `blockaddress` / `indirectbr` (computed goto) | block addresses escape |
| flattening | `callbr` (`asm goto`) | indirect asm targets |
| flattening | `musttail` (incl. MSVC-ABI variadic this-adjusting thunks) | call must stay immediately before its `ret` |
| flattening | `returns_twice` callers (`setjmp`), unsplit coroutines, token-typed or `x86_amx` values, `convergent` calls | values cannot be demoted / placement matters |
| flattening | `annotate("lethe_noflatten")` | opt-out for hot paths |
| block splitting | EH pad blocks; blocks ending in `invoke`, `callbr`, `indirectbr`, `resume`, `catchret`, `cleanupret`, `catchswitch`; any function with `musttail` | keep EH/asm structure intact |
| block splitting | the entry block before its last static `alloca` / `llvm.localescape` | both must stay in the entry block |

Functions skipped by flattening still get MBA, opaque predicates and (where
allowed) block splitting. That includes code inside C++ catch handlers and
SEH funclets, and it is covered by the oracle.

## Validation status (run on Windows, LLVM 18.1.8)

- Differential oracle (`tests/test_oracle.py`): 21 corpus programs (C and
  C++). They cover exceptions and RAII, virtual and multiple/virtual
  inheritance with a variadic `musttail` thunk, switch-heavy interpreters,
  loops with PHIs, recursion, 64-bit and mixed-width arithmetic edges,
  every MBA site over all uint8 operand pairs, threads with atomics,
  mutexes and condition variables, computed goto, `asm goto`, `musttail`,
  SEH, dynamic `alloca`/VLA, varargs and function pointers, floating point,
  and a mid-sized interpreter/compressor application. Every program is
  checked at level 0..3 x every transform alone and all on, across several
  seeds. All outputs match the plain `/O2` build. See BUILD.md section 4 for
  the full list of checks.
- Compiler launcher: a CMake + Ninja project built through
  `tools/lethe_cl.py` produces programs identical in behaviour to plain
  `/O2` builds.
- First-party code: the stub's own native harnesses (metadata AAD vectors,
  key-scatter concurrency stress, authenticated bytecode pages, paged VM with
  tamper vectors), built with every stub source obfuscated at levels 1-3 and 3
  seeds, all pass.
- End to end: `tests/sample/sample_exe.c` (C++ EH, TLS callbacks, threads,
  `/guard:cf`) obfuscated at L2/L3, packed by `lethe.py`, runs with the exact
  expected output and exit code.
- Release gate (row `obfuscation.compile_time`, approved for 1.0.0 release
  builds): `tools/obfuscation_fixture.py` builds `tests/release_fixture.cpp`
  (which wraps `corpus/mini_app.cpp`) plain and at level 3 with string
  encryption, and checks that the two print the same output and exit the
  same way, that the code grew, and that a probe string is gone from the
  file. The obfuscated build, packed with `--v1-release`, is run by the
  native corpus and captured on clean Windows. The packed file does not
  record that its input was obfuscated: the capture is tied to the fixture
  through `features.json` (`scripts/vm_matrix_capture_all.ps1`).

## Cost and survival

Measured with `tools/measure_obf.py` (seed `measure-0xA11CE`, `clang-cl /O2`,
x64) on the 21 corpus programs plus `tests/bench/bench_kernels.c`. All
configurations produced output identical to the baseline.

| Config | .text vs L0 (geomean / total) | IR blocks | IR insts | fns flattened | bench slowdown crc32 / sieve / vm / sort / mix64 |
|---|---|---|---|---|---|
| L1 | 2.44x / 2.93x | 4018 -> 7259 | 22600 -> 58111 | 227/399 | 1.51 / 2.74 / 4.69 / 1.01 / 2.87 |
| L2 | 3.47x / 3.93x | 4018 -> 9642 | 22600 -> 80063 | 266/399 | 1.31 / 4.78 / 3.70 / 1.06 / 2.19 |
| L3 | 4.20x / 4.79x | 4018 -> 11680 | 22600 -> 98001 | 302/399 | 1.49 / 4.32 / 5.47 / 1.42 / 3.19 |
| L2 flatten only | 1.64x / 1.89x | 4018 -> 4861 | 22600 -> 36088 | 198/399 | 1.02 / 2.99 / 2.33 / 0.96 / 1.36 |
| L2 opaque only | 1.10x / 1.21x | 4018 -> 4592 | 22600 -> 28340 | 0 | 1.02 / 0.96 / 1.55 / 1.03 / 0.98 |
| L2 MBA only | 1.21x / 1.16x | unchanged | 22600 -> 28940 | 0 | 1.27 / 1.16 / 1.01 / 1.07 / 2.01 |
| L2 BCF only | 1.54x / 1.72x | 4018 -> 7908 | 22600 -> 43995 | 0 | 1.01 / 1.39 / 1.16 / 1.05 / 1.04 |

The bench kernels take 16-55 ms each at L0 (best of 7 runs), so treat the
slowdowns as roughly +/-15%. That is also why L1 can look slower than L2 on
one kernel: which sites get transformed is random per level. The cost is
dominated by flattening of hot loops (`sieve`, `vm`): every iteration goes
through the dispatcher and reloads demoted values from the stack. Code that
is mostly calls (`sort` -> `qsort`) barely moves. Mark hot functions
`lethe_noflatten`.

What survives into the final machine code (same runs):

| Config | dispatcher states in asm | predicates | predicate refs in asm | MBA rewrites | asm insts L0 -> config |
|---|---|---|---|---|---|
| L1 | 3713/3713 | 1293 | 3851 | 817 | 29298 -> 69392 |
| L2 | 5218/5218 | 2555 | 7584 | 1593 | 29298 -> 91255 |
| L3 | 6519/6519 | 3633 | 10733 | 2003 | 29298 -> 109439 |

- **Flattening:** every dispatcher case constant is present in the final
  code (the state stores and the compare tree).
- **Opaque predicates:** each predicate is one volatile load plus a bogus
  path with a volatile load and store. All loads are present. The count is
  slightly under 3 per predicate only because the backend tail-merges
  identical `mov [g], eax; jmp` suffixes of bogus blocks; each path still
  executes its store.
- **MBA:** in the codegen-only flow the backend keeps every identity (checked
  per identity with `llc -O3`; for add it only forms an `lea`). The
  instruction count grows by more than one per rewrite
  (`test_mba_survives_codegen`).
- **If the output is re-optimized** (step 3 without `-disable-llvm-passes`,
  or a future LTO), L3 still keeps 6519/6519 dispatcher states and
  10678/10733 predicate references, because all five predicate forms were
  chosen to survive `opt -O3`. The MBA xor/and/or identities, however, fold
  back: MBA-only builds went from 34687 to 32370 asm instructions against a
  29298 baseline.

## The `LETHE_OBF_SEED` per-build seed

Everything random comes from one seed. Set it **per release build** so each
shipped binary differs:

```powershell
$env:LETHE_OBF_SEED = git rev-parse HEAD    # any string: hashed with FNV-1a
$env:LETHE_OBF_LEVEL = "2"
```

- It accepts a decimal, a `0x` hex value, or **any string** (a git SHA, a
  build id), which is folded to 64 bits with FNV-1a.
- The seed is spread per function (seed XOR FNV-1a(function name)). Each
  function is tangled differently, while the whole build stays **reproducible
  from the seed alone**. The oracle checks that the same seed gives
  byte-identical bitcode and `.obj` (with `/Brepro`), and that different seeds
  give different code.
- Precedence per knob: `-lethe-*` option, then environment variable, then the
  built-in default. With **no** seed set, lethe-obf warns and uses a fixed
  fallback seed. That build is reproducible, but every release would be
  identical, so don't ship that way.

## Honest notes: read before you ship

1. **Strength is moderate, not "no matching tool".** The per-build seed changes
   constants and choices, not shapes. The flattener has the classic OLLVM
   shape: one dispatcher, the state in a stack slot, constant stores per
   block. Known unflattening techniques (symbolic execution of the
   dispatcher, D-810-style pattern rules) apply. The opaque predicates are
   five fixed low-bit identities over **one** global that is never written at
   runtime, which is trivial for a solver or a single dynamic trace. The MBA
   forms are ten textbook linear identities (two per opcode) that MBA
   simplifiers (SiMBA, MBA-Blast, ...) reduce directly. Treat this layer as
   cost-raising on top of packing and the Daedalus VM, not as a
   secret-keeping primitive.
2. **Heavy control-flow flattening can raise AV heuristic scores.** Flattened,
   dispatcher-heavy code looks like malware to some heuristic engines, and
   "persistent AV false positives" is a release blocker in Lethe's IP plan.
   **Measure it** on a clean Defender VM at each level before shipping. That
   scan has not been done.
3. **Always verify the obfuscated binary still runs.** Run each obfuscated
   release's own test suite, not just this oracle. Start at level 1.
4. **The flow runs the pass after the full -O2 pipeline, and codegen only
   after it.** That is what keeps the transforms intact. Flattening demotes
   cross-block values to the stack, which costs speed and stack depth (deep
   recursion uses more stack per frame). Mark hot functions
   `annotate("lethe_noflatten")`.
5. **Debuggability:** obfuscated + packed builds are effectively undebuggable.
   Variable locations in flattened functions are mostly lost even with `/Zi`.
   Keep an unobfuscated build of each release for crash triage. Use the same
   seed to rebuild the exact obfuscated binary.
6. **Not covered yet:** LTO (`/GL`, `-flto`; the pass would have to run at link
   time), C++20 coroutines (should be skipped or handled since they are
   already split by `/O2`, but untested), ARM64, and the Unix plugin flow
   (implemented, not run).
