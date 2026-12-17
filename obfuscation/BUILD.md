# Building and using the Lethe LLVM obfuscator (Windows)

What it does is described in `obfuscation/README.md`. This file covers how to
build it, how to use it in a real build, and how to prove it still behaves.
Everything here was run on Windows 11 x64 with Visual Studio 2022 Community
(MSVC 14.44) and the LLVM 18.1.8 release package.

**Short version:** on Windows, use the standalone **`lethe-obf.exe`** driver
between two `clang-cl` steps (or let `tools/lethe_cl.py` do it for you).
**Do not use `-fpass-plugin` with the prebuilt Windows clang-cl**; it either
silently does nothing or crashes (section 6).

## 0. Toolchain pin

| Piece | Version used | Notes |
|---|---|---|
| LLVM/Clang | **18.1.8**, asset `clang+llvm-18.1.8-x86_64-pc-windows-msvc.tar.xz` | The `LLVM-18.1.8-win64.exe` installer is the compiler only. It has no `LLVMConfig.cmake` or `LLVM*.lib`, so you can't build against it. |
| Visual Studio | 2022 (any edition) with the x64 C++ tools + Windows SDK | Provides headers/libs, `link.exe`, `rc.exe`, `mt.exe`, DIA SDK. |
| CMake / Ninja | CMake >= 3.20, Ninja | |

Facts about that package that shaped the build (all checked):

- Static libraries (194 `LLVM*.lib`), built with **clang-cl**, `/MD` (objects
  carry `/FAILIFMISMATCH:RuntimeLibrary=MD_DynamicRelease`), RTTI off, EH off,
  assertions off.
- `LLVM_ENABLE_PLUGINS=OFF` and `LLVM_EXPORT_SYMBOLS_FOR_PLUGINS=OFF`:
  `clang.exe`, `clang-cl.exe` and `opt.exe` have **no export table**.
- Its `LLVMExports.cmake` hard-codes the release builder's DIA SDK path
  (`C:/Program Files (x86)/Microsoft Visual Studio/2019/Professional/DIA SDK/...`)
  on `LLVMDebugInfoPDB`. `CMakeLists.txt` remaps that to your local VS DIA SDK.
- MSVC STL 14.44 (VS 17.14) `static_assert`s **Clang >= 19** (`STL1000`).
  Any C++ compiled with clang-cl 18 against it needs
  `-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH` (the STL's documented opt-out).
  C is unaffected. The build adds it for lethe-obf itself, the oracle adds it
  for the C++ corpus, and **your C++ code needs it too** (or an MSVC toolset
  whose STL accepts Clang 18, or a newer LLVM -- see section 7).

## 1. Install LLVM 18.1.8 (no admin, no PATH changes)

```powershell
New-Item -ItemType Directory -Force D:\llvm-dl | Out-Null
curl.exe -L --fail -o D:\llvm-dl\llvm.tar.xz `
  "https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/clang%2Bllvm-18.1.8-x86_64-pc-windows-msvc.tar.xz"
# 981,666,720 bytes; SHA-256 seen here:
# 22C5907DB053026CC2A8FF96D21C0F642A90D24D66C23C6D28EE7B1D572B82E8
New-Item -ItemType Directory -Force D:\llvm-18.1.8 | Out-Null
tar -xf D:\llvm-dl\llvm.tar.xz -C D:\llvm-18.1.8 --strip-components=1
Remove-Item D:\llvm-dl\llvm.tar.xz
```

The extracted tree is 4.44 GB. Any location works: pass it as
`-LlvmRoot` / `LETHE_LLVM_ROOT`.

## 2. Build `lethe-obf.exe`

```powershell
powershell -ExecutionPolicy Bypass -File obfuscation\build_windows.ps1 -LlvmRoot D:\llvm-18.1.8
# -> obfuscation\build\lethe-obf.exe          (4.4 MB, statically linked, needs only the VC++ /MD runtime)
# -> obfuscation\build\lethe-obf-toolchain.json (records which LLVM it was built with)
```

The script imports the VS x64 developer environment (`vcvars64.bat`) into its
own process only, then runs:

```powershell
cmake -S obfuscation -B obfuscation\build -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DCMAKE_CXX_COMPILER=D:/llvm-18.1.8/bin/clang-cl.exe `
      -DCMAKE_LINKER=D:/llvm-18.1.8/bin/lld-link.exe `
      -DLLVM_DIR=D:/llvm-18.1.8/lib/cmake/llvm -DLETHE_BUILD_PLUGIN=OFF
cmake --build obfuscation\build
```

Add `-Plugin` to also build the experimental `LetheObfuscation.dll` (only
useful to reproduce section 6).

## 3. Use it

Three steps per translation unit. Use the `clang-cl.exe` **from the same LLVM
18.1.8 package** for steps 1 and 3.

```powershell
$LLVM = "D:\llvm-18.1.8\bin"
$env:LETHE_OBF_SEED  = git rev-parse HEAD   # one seed per release build
$env:LETHE_OBF_LEVEL = "2"                  # 0 off, 1 default, 2, 3 max

# 1) compile + fully optimize to bitcode (your normal flags, plus -emit-llvm-bc)
& $LLVM\clang-cl.exe /O2 /MD /EHsc /guard:cf /c foo.cpp -Xclang -emit-llvm-bc /Fofoo.bc
# 2) obfuscate (the IR verifier runs on the result; broken IR is never written)
obfuscation\build\lethe-obf.exe foo.bc -o foo.obf.bc
# 3) codegen only, at -O2, WITHOUT re-running the IR optimizer
& $LLVM\clang-cl.exe /O2 /MD /guard:cf /c foo.obf.bc /Fofoo.obj -Xclang -disable-llvm-passes
# then link foo.obj exactly as before (link.exe or lld-link), then pack with lethe.py
```

Rules that matter:

- **Step 3 must keep `-Xclang -disable-llvm-passes`.** Without it clang
  re-runs the -O2 pipeline on the obfuscated IR, and InstCombine folds the
  xor/and/or MBA identities back to single instructions. On the corpus that
  undid about 42% of the instructions MBA added. Dispatchers and predicates
  survive it (`test_reoptimizing_the_output_undoes_part_of_the_mba`; numbers
  in README). Codegen still runs at the `/O` level you pass.
- **Step 3 must not get `/TP` or `/TC`** (or `/Tp` / `/Tc`). They make
  clang-cl parse the `.bc` file as C/C++ source.
- Step 1 must be an optimized build (`/O1` or `/O2`). With `/Od` every
  function is `optnone` and the pass leaves them all alone.
- `/Fo` is ignored by plain `/clang:-emit-llvm`. Use `-Xclang -emit-llvm-bc /Fo<file>`
  as shown, or `/clang:-emit-llvm /clang:-o<file>`.
- Keep codegen-relevant flags (`/O2 /MD /GS /guard:cf /Z7 /Zi /arch:...`) on
  step 3. Preprocessor flags (`/D /I`) are harmless there.
- The knobs: `-lethe-seed=<s>`, `-lethe-obf-level=<0..3>`,
  `-lethe-flatten|opaque|mba|bcf=<bool>`, `-lethe-stats` on the lethe-obf command
  line. Or use the matching `LETHE_OBF_SEED`, `LETHE_OBF_LEVEL`,
  `LETHE_OBF_FLATTEN`, `LETHE_OBF_OPAQUE`, `LETHE_OBF_MBA`, `LETHE_OBF_BCF` and
  `LETHE_OBF_STATS` environment variables. Options win over env vars, and env
  vars win over the defaults.
- `lethe-obf -lethe-stats` prints one line per function: blocks and
  instructions before and after, how many MBA / opaque / BCF rewrites, and
  `flatten=yes` or `flatten=no:<reason>`.
- Per-function opt-out in source: `__attribute__((annotate("lethe_skip")))`
  (untouched) or `annotate("lethe_noflatten")` (keep MBA/predicates, skip
  flattening -- for hot paths).

### Existing MSVC / CMake builds: the compiler launcher

`obfuscation/tools/lethe_cl.py` performs steps 1-3 for any `clang-cl /c`
command line and passes everything else (links, preprocessing) through:

```powershell
cmake -S yourproject -B out -G Ninja `
  -DCMAKE_C_COMPILER=D:/llvm-18.1.8/bin/clang-cl.exe `
  -DCMAKE_CXX_COMPILER=D:/llvm-18.1.8/bin/clang-cl.exe `
  -DCMAKE_C_COMPILER_LAUNCHER="python;C:/path/to/Lethe/obfuscation/tools/lethe_cl.py" `
  -DCMAKE_CXX_COMPILER_LAUNCHER="python;C:/path/to/Lethe/obfuscation/tools/lethe_cl.py" `
  -DCMAKE_CXX_FLAGS="-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"
$env:LETHE_OBF_SEED = "<build id>"; $env:LETHE_OBF_LEVEL = "2"
cmake --build out
```

It drops `/TP /TC`, dependency output (`/showIncludes`, `/clang:-M*`) and PCH
flags from step 3, produces `/FA` listings from step 3, expands `@response`
files, understands CMake's `-c -- <src>` form, and **fails** (rather than
compiling unobfuscated) on a compile it cannot classify. Validated with direct
invocations (`test_lethe_cl.py`) and with a real CMake 4.4 + Ninja project
(3 executables + 1 static library from the corpus, C and C++/EH). Every
program matched its plain `/O2` build. It has not been tried with the Visual
Studio/MSBuild generator, which does not use compiler launchers.

## 4. Validate

```powershell
C:\path\to\Lethe\.venv\Scripts\python.exe -m pytest obfuscation/tests -v
```

The tests find `obfuscation/build/lethe-obf.exe` and the clang-cl it was built
with (from `lethe-obf-toolchain.json`). Overrides: `LETHE_OBF_DRIVER`,
`LETHE_LLVM_BIN`. Set `LETHE_OBF_REQUIRE=1` in CI so a missing toolchain
**fails** instead of skipping. A real run says `N passed`; on Windows two tests
are expected to be skipped, the plugin flow and one "nothing to prove" case
for `hello_world.c`. `-m "not slow"` deselects the 8-seed sweep.

What the suite checks (`test_oracle.py`):

- every corpus program x level 1..3 x {all on, each transform alone}, plus
  level 0, is byte-identical in `(exit code, stdout)` to a plain `/O2` build;
- level 0 leaves the IR textually unchanged;
- the pass really ran (IR changed; every multi-block function is either
  flattened or names the construct that blocked it);
- `invoke`/EH funclets, SEH, `blockaddress`/`indirectbr`, `callbr` and
  `musttail` functions are skipped by flattening, with the reason reported;
- one seed reproduces byte-identical bitcode and `.obj`; different seeds give
  different code; every seed is correct;
- dispatcher states, opaque-predicate loads and MBA survive into the final
  machine code; re-optimizing the output undoes part of the MBA (why step 3
  is codegen-only);
- `test_identities.py`: every MBA identity and predicate form is exact,
  checked exhaustively over Z/2^8 and Z/2^16 and on samples in Z/2^32 and Z/2^64;
- no `lethe` string reaches the `.obj` / `.exe`;
- `/Zi` builds verify and run correctly.

`obfuscation/tools/measure_obf.py` reports code size, IR growth, runtime and
survival per level (see README.md for the numbers).

## 5. Other platforms

On a Unix host whose clang/opt is built with plugin support (shared libLLVM),
`-DLETHE_BUILD_PLUGIN=ON` (the default there) builds `LetheObfuscation.so`
without linking LLVM into it, and `clang -O2 -fpass-plugin=...` runs the pass
at the OptimizerLast extension point. Pass the knobs through the
`LETHE_OBF_*` environment variables. The oracle runs that flow when a plugin
is found (`test_plugin_flow_matches_baseline`). **This path is implemented but
was not built or run here** (no Unix toolchain on the validation machine).

## 6. Why not `-fpass-plugin` on Windows (what was observed)

With LLVM 18.1.8's prebuilt binaries:

1. `clang-cl /O2 -fpass-plugin=LetheObfuscation.dll ...` (the spelling the
   old docs used) is **not a clang-cl option**: clang-cl prints `unknown
   argument ignored` and compiles **without obfuscation**, exit code 0.
2. With a spelling clang-cl does accept (`/clang:-fpass-plugin=...` or
   `-Xclang -fpass-plugin=...`) the DLL loads and clang **crashes** with
   `0xC0000005` inside `LetheObfuscation.dll` during the optimizer.
   The host exports no LLVM symbols, so the DLL carries its own static copy
   of LLVM. The pass manager adaptor the DLL creates then asks the host's
   analysis manager for analyses keyed by the DLL's private copies of the
   analysis IDs.
3. `-mllvm -lethe-*` options are rejected ("Unknown command line argument")
   by both clang and `opt`: the DLL's options register in its own copy of the
   option registry.
4. `opt -load-pass-plugin=LetheObfuscation.dll -passes='function(lethe-obf)'`
   does run, with environment variables only. Its output matched lethe-obf's
   except for one `; preds =` comment. Two copies of LLVM's global state in
   one process is still not a supported configuration, so it is not
   documented as a flow.

`LETHE_OBF_TEST_PLUGIN=1` makes the oracle try the plugin flow on Windows
anyway, which reproduces (2).

## 7. Moving to another LLVM version

The pass uses only stable new-PM APIs, but re-run the full oracle after any
version change. Known deltas: LLVM 19 changed `DemoteRegToStack` /
`DemotePHIToStack`'s optional `AllocaPoint` parameter (we use the default);
LLVM 20 added a `ThinOrFullLTOPhase` parameter to the OptimizerLast callback
(plugin only). LLVM >= 19 also removes the STL1000 issue in section 0.
