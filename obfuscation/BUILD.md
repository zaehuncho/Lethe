# Building the Lethe LLVM obfuscation plugin

This is the exact command sequence to build `obfuscation/src/LetheObfuscation.cpp`
into a loadable pass plugin and validate it with the differential oracle in
`obfuscation/tests/test_oracle.py`. See `obfuscation/README.md` for what the
pass does; this file only covers getting it to compile and proving it still
behaves.

**You install LLVM yourself.** Nothing here does that automatically.

## 0. Toolchain pin

- **Target: LLVM / Clang 18.** The pass is authored and tested against the
  new PassManager APIs in LLVM 17/18. LLVM 15/16 "mostly works" (untested).
- **LLVM >= 19 needs a one-line source change.** `PassBuilder::
  registerOptimizerLastEPCallback` gained a third parameter
  (`ThinOrFullLTOPhase`) starting in LLVM 19/20. The exact call site is marked
  in the source with `// API NOTE` comments in
  `obfuscation/src/LetheObfuscation.cpp` (search for `API NOTE`), right above
  the `PB.registerOptimizerLastEPCallback([...])` registration. If you build
  against LLVM >= 19, add the third parameter to that lambda's signature
  before compiling; `obfuscation/CMakeLists.txt` prints a `WARNING` at
  configure time if your `LLVM_PACKAGE_VERSION` is outside the 17-18 window,
  as a reminder to go check that comment.
- Build the plugin with the **same** LLVM/Clang version and build
  configuration (Release vs Debug, RTTI on/off) you intend to load it into.
  A pass plugin resolves LLVM symbols against the loading `clang`/`opt`
  process; any mismatch fails to load, not just to run.

## 1. Install LLVM 18

Pick one:

- **winget (Windows):**
  ```powershell
  winget install LLVM.LLVM
  ```
  This installs the latest LLVM release winget tracks. If you need an exact
  pin to 18.x instead of whatever is current, use the official installer
  below.
- **Official release installer / archive (any OS, exact version pin):**
  https://github.com/llvm/llvm-project/releases — pick an `LLVM-18.x.x-*`
  asset for your platform (e.g. `LLVM-18.1.8-win64.exe` for Windows x64).
  The Windows installer has a "add to PATH" / "include CMake files" option —
  make sure the CMake package (`lib/cmake/llvm/LLVMConfig.cmake`) is
  installed; some minimal installer modes skip it.
- **Package manager (Linux/macOS):** `apt install llvm-18 clang-18`,
  `brew install llvm@18`, etc. Confirm the CMake package files ship with the
  package (some distros split them into a `-dev`/`-devel` subpackage).

Verify:

```powershell
clang --version     # should report 18.x
```

## 2. Point CMake at your LLVM install

Set `LLVM_DIR` to the directory containing `LLVMConfig.cmake` (that is
`<llvm-install-prefix>/lib/cmake/llvm`, **not** the install root).

```powershell
$env:LLVM_DIR = "C:/Program Files/LLVM/lib/cmake/llvm"   # adjust to your install
```

## 3. Configure and build

From the repo root:

```powershell
cmake -S obfuscation -B obfuscation/build -G Ninja `
      -DCMAKE_BUILD_TYPE=Release `
      -DLLVM_DIR="$env:LLVM_DIR"
cmake --build obfuscation/build
```

This produces:

- `obfuscation/build/LetheObfuscation.dll` on Windows
- `obfuscation/build/LetheObfuscation.so` on Linux
- `obfuscation/build/LetheObfuscation.dylib` on macOS

(A Visual Studio generator instead of Ninja puts the artifact under
`obfuscation/build/Release/` — see `obfuscation/README.md`'s "Build" section
for the exact `-G "Visual Studio 17 2022" -A x64` invocation. Both
`lethe.py --llvm-obf-level` and `obfuscation/tests/test_oracle.py` check that
subdirectory too.)

If `cmake -S ...` fails to find LLVM, double check `LLVM_DIR` points at the
`lib/cmake/llvm` subdirectory, not the install root, and that step 1's
install included the CMake package files.

## 4. Run the differential oracle

The oracle in `obfuscation/tests/test_oracle.py` compiles a small C corpus
with and without the plugin, at every `LETHE_OBF_LEVEL` and a set of
transform-toggle combinations, and asserts the obfuscated binaries produce
byte-identical `(exit_code, stdout)` to the unobfuscated baseline. Point it
at the plugin you just built:

```powershell
$env:LETHE_OBF_PLUGIN = "C:/path/to/Lethe/obfuscation/build/LetheObfuscation.dll"
python -m pytest obfuscation/tests/test_oracle.py -v
```

If `LETHE_OBF_PLUGIN` is unset, the test also looks in `stub/prebuilt/` and
`obfuscation/build/` (the same two locations `lethe.py --llvm-obf-level`
checks), so a fresh build from step 3 is picked up automatically without
setting anything.

With no `clang`/`clang-cl` on `PATH` and no plugin found anywhere, every test
in that module is **skipped** (not failed) — this is deliberate so the suite
stays clean on a box without an LLVM toolchain. Confirm you actually ran the
real checks (not just a clean skip) by looking for `N passed` rather than
`N skipped` in the summary line.

## 5. Use it

Once the oracle is green, see `obfuscation/README.md` for compiling real code
with `-fpass-plugin=obfuscation/build/LetheObfuscation.dll`, the
`LETHE_OBF_SEED` / `LETHE_OBF_LEVEL` per-build knobs, and the honest-notes
section on AV heuristic posture and debuggability before shipping anything
obfuscated.
