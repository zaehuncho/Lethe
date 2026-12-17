# Process hardening (`--process-hardening`, `--strict-dll-search`)

`--process-hardening` is an opt-in, EXE-only set of irreversible process
settings the stub applies at startup. `--strict-dll-search` is an opt-in
refinement of it. A packed DLL refuses both: they change the whole host
process.

Code: `stub/src/antidump.c` (the settings), `stub/src/pe_loader.c` (where and
when they run, and the System32-first import loader), `stub/src/stub_hooks.h`.
Tests: `tests/test_dll_planting_native.py`, `tests/test_strict_dll_search.py`,
`tests/test_native_runtime_hardening_stress.py`.

## What `--process-hardening` does

In order, during startup:

1. **Before any of the program's imports load**, the default DLL search
   directories are pinned to System32 and the application folder
   (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 |
   LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`). PATH, the current directory and
   `SetDllDirectory` no longer feed DLL searches.
2. **The program's imports** are loaded System32 first: an import that exists
   in System32 comes from System32 even when the application folder has a DLL
   of the same name. Imports that are not in System32 (the publisher's own
   DLLs) load from the application folder as before. This covers the EXE's own
   import table only: the imports of the publisher's DLLs are resolved by the
   Windows loader, application folder first (see "What neither mode covers").
3. **After the imports**, the stub sets, and reads back, the process
   mitigations: extension-point disable (AppInit_DLLs, global
   `SetWindowsHookEx` hooks, Winsock LSPs, IME injection) and image-load policy
   (NoRemoteImages and PreferSystem32Images). It then pins the step 1
   directories again, in case an import's `DllMain` changed them. Any missing
   API or policy that does not read back fails startup.

PreferSystem32Images is set, but set at run time it has no effect on later
loads (measured on build 26300; see below). It only works when a launcher sets
it at process creation.

Not enabled, because they would break ordinary programs: Microsoft-signed-only
images (blocks the publisher's own DLLs) and dynamic-code prohibition (breaks
the memory guard and JIT engines).

## RR-14: later bare-name loads

Red-team finding RR-14 says that with `--process-hardening` a `LoadLibrary` the
program makes later by bare name still searches the application folder first.
That is true, and it is the default on purpose.

**Why Windows allows no middle setting.** With default directories set, Windows
searches the application folder, then directories added with `AddDllDirectory`,
then System32. No combination of `SetDefaultDllDirectories` flags keeps the
application folder but puts System32 ahead of it. The only stricter setting is
to drop the application folder from the default search. PreferSystem32Images
would do it, but only when set at process creation.

**Measured** (Windows build 26300, a host that does `LoadLibraryA("version.dll")`
after startup, with a harmless `version.dll` probe next to the EXE):

| Setting | `version.dll` by bare name | publisher's `own.dll` by bare name |
|---|---|---|
| none (the unprotected program) | application folder (the plant) | application folder |
| `--process-hardening` | application folder (the plant) | application folder |
| PreferSystem32Images set at run time | application folder (the plant) | application folder |
| `--process-hardening --strict-dll-search` | System32 | fails (`ERROR_MOD_NOT_FOUND`) unless already loaded |

### Default: keep the application folder

The application folder is the publisher's own install directory. Programs load
their own DLLs and plugins from it by bare name, often indirectly (delay-loaded
imports, plugin loaders, runtimes). Dropping it by default would break them.

The position: someone who can write to the folder that holds the EXE can
usually replace the EXE itself, so `--process-hardening` does not try to defend
that folder. Install the program into a folder only administrators can write,
such as Program Files. What the default does protect is listed above: the EXE's
own imports that exist in System32, and every search path other than the
application folder.

The exception is a program that runs from a folder other people's files land
in, such as a setup program run from Downloads. There a DLL can be waiting next
to the EXE before it ever runs. Use `--strict-dll-search` for such programs. It
closes later bare-name loads, not the imports of DLLs the program ships: if the
program ships its own DLLs, read "What neither mode covers" too. The safest
shape for such a program is a single EXE with no DLLs of its own.

Each pack with `--process-hardening` and without `--strict-dll-search` prints a
`note:` that says this (in `--json` mode it goes in `notes`).

### Opt-in: `--strict-dll-search`

`--strict-dll-search` (requires `--process-hardening`, EXE-only, PackInfo flag
`0x2000`) adds one step after step 3: the default search becomes System32 only
(`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`). From then on a
bare-name load of a system DLL resolves from System32, even with a same-named
DLL next to the EXE. Loads that happen before the pin, during step 2, are not
covered (see "What neither mode covers").

It is for programs that load none of their own DLLs by bare name after
startup. What still works and what does not (measured on build 26300; the
first three are pinned by `tests/test_dll_planting_native.py`):

- **Works:** the program's static imports, including its own DLLs in the
  application folder. They load in step 2, before the strict pin, with the
  application folder still searched. That also means their own imports search
  the application folder first (the gap below).
- **Works:** a bare-name `LoadLibrary` of a DLL that is already loaded (such as
  one of those static imports). Windows matches loaded modules by name first.
- **Works:** an explicit search for the program's own DLL:
  `LoadLibraryExW(L"own.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
  LOAD_LIBRARY_SEARCH_SYSTEM32)`. Pass both flags.
  `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` alone also searches only the
  application folder for that DLL's own imports, so a DLL that imports the
  VC++ runtime fails to load unless the runtime is already loaded.
- **Works:** a full path with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
  LOAD_LIBRARY_SEARCH_SYSTEM32` (or `LOAD_WITH_ALTERED_SEARCH_PATH`), when the
  DLL has dependencies next to it.
- **Fails:** a bare-name `LoadLibrary` of the program's own DLL that is not
  loaded yet (`ERROR_MOD_NOT_FOUND`).
- **Fails:** a plain `LoadLibrary` of a full path whose DLL imports another DLL
  from the same folder, unless that DLL is already loaded.
- **Fails:** delay-loaded imports of the program's own DLLs (the delay-load
  helper loads them by bare name).

Explicit search flags the program passes put its chosen folder ahead of
System32 for that one call. That is the program's choice.

It is approved opt-in for v1 release builds (1.0.0): the release gate row
`hardening.strict_dll_search` is proven by its own clean-Windows capture and
native corpus lane. Like every opt-in it is off unless you ask for it; check
how your program loads its own DLLs first.

### What neither mode covers: the imports of the publisher's DLLs

The System32-first rule of step 2 applies to the EXE's own import table, which
the stub resolves. A DLL the EXE imports from the application folder (the
publisher's `own.dll`) is loaded with `LoadLibraryEx`, and the Windows loader
resolves that DLL's imports with the default search: application folder first,
then System32. The strict pin comes after step 2, so it does not change that.

**Measured** (Windows build 26300, pinned by `tests/test_dll_planting_native.py`):
the EXE statically imports the publisher's `dep.dll` from the application
folder, `dep.dll` statically imports `version.dll`, and a harmless
`version.dll` probe sits next to the EXE.

| Setting | `version.dll` that `dep.dll` binds |
|---|---|
| none (the unprotected program) | application folder (the plant) |
| `--process-hardening` | application folder (the plant) |
| `--process-hardening --strict-dll-search` | application folder (the plant) |
| any of the three, `dep.dll` linked with `/DEPENDENTLOADFLAG:0x800` | System32 |

This is not a regression: the unprotected program binds the same copy. The
same applies, by the same order, to a DLL that the `DllMain` of one of these
imports loads by bare name: it runs during step 2, before the strict pin.

What the publisher can do:

- **Install into a folder only administrators can write** (the default
  position above). Nothing can then be planted next to the EXE.
- **Link each of its own DLLs with `/DEPENDENTLOADFLAG:0x800`**
  (`LOAD_LIBRARY_SEARCH_SYSTEM32`). The Windows loader honours a DLL's
  DependentLoadFlags for that DLL's own imports, with or without Lethe, so its
  system imports come from System32. Use it for a DLL whose imports all live in
  System32: an import from the application folder then fails to load unless it
  is already loaded.
- **In a `DllMain` or any code that runs at startup**, load system DLLs with
  `LoadLibraryExW(name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)`.
- **For a program run from Downloads**, ship a single EXE with no DLLs of its
  own.

### Alternatives considered and rejected

- **Intercept the program's `LoadLibrary*` imports** (the stub fills the
  program's import table, so it could put a wrapper there that tries System32
  first for bare names). Rejected:
  - It only covers calls through the program's own import table, not
    `GetProcAddress` results or loads made by other DLLs (plugin loaders,
    runtimes).
  - The wrapper lives in stub code, which is not a valid Control Flow Guard
    target in a CFG program. A program that calls `LoadLibrary` through a
    function pointer would fail fast.
  - It would silently change which copy of an app-local redistributable loads.
- **Relaunch the program with PreferSystem32Images set at creation.** Rejected:
  it changes the process identity, parent, handles and startup timing of every
  protected program.
- **Make strict search the default.** Rejected: it breaks programs that load
  their own DLLs by bare name, and many do.
- **Have the stub load System32 copies of the publisher's DLLs' imports first**
  (read each app-folder DLL's import table before loading it and preload the
  names that exist in System32, so the loader matches the loaded copy).
  Rejected for now: it needs the whole import tree of every app-folder DLL,
  still misses loads made in `DllMain`, and silently changes which copy of an
  app-local redistributable those DLLs bind. `/DEPENDENTLOADFLAG:0x800` on the
  publisher's DLL does the same job in the Windows loader, and it also protects
  the unprotected program.
