# Lethe PE Loader — Functional Coverage Audit

*Goal: functionality is paramount — a protector that bricks the app is worthless.
This audits which PE features the stub loader (`stub/src/pe_loader.c`) + the
builder (`packer/`) handle, so real packed EXEs still run.*

## Coverage

| Feature | Status | Notes |
|---|---|---|
| Base relocations (`.reloc`) | **OK** | `apply_relocs` handles `DIR64`/`ABSOLUTE`; eager + memguard-deferred passes, filtered by exec/non-exec (`pe_loader.c:446`, applied `:884`). |
| Imports (normal IAT) | **OK** | Import blob resolved at load; import elision hides the table. Each by-name import carries the 32-bit name hash plus an independent 32-bit name check, and both must match the export (an import-hash collision is no longer taken for the import). DLLs are matched by full base name, and the main EXE is never taken for a DLL. In a packed DLL, every slot the Windows loader filled from the outer import table is checked against the authenticated import before it is copied into the protected IAT. |
| **Forwarded exports** | **OK (native)** | Forwarder strings sit in the plaintext export snapshot, so static and `GetProcAddress` consumers resolve them before `DllMain` (`tests/test_dll_exports_native.py`). Updated 2026-12-16. |
| TLS callbacks + data | **OK WITH SCOPE LIMITS** | The protected template (up to 4096 bytes) and callback RVA recipe persist for the module lifetime. The recipe is read-only once set up, the TLS base/recipe/slot pointers and the masked entry point sit in a read-only page of the stub, and each callback must start in an executable protected section and, for a CFG image, be a listed call target. The stub refuses an outer TLS directory whose raw template is smaller than the block it writes. The main thread receives `PROCESS_ATTACH`/`PROCESS_DETACH`; threads created after unpack receive a fresh template followed by `THREAD_ATTACH`, then `THREAD_DETACH` before their reserved block is wiped. A packed DLL loaded with `LoadLibrary` does **not** retrofit protected TLS into threads that already existed before the load. Abrupt `TerminateThread`/`TerminateProcess` does not deliver detach callbacks. |
| Exceptions (x64 `.pdata`) | **OK** | `RtlAddFunctionTable(pdata_rva, pdata_count)` so C++/SEH unwinding works after unpack (`:912`). |
| Resources (`.rsrc`) | **OK** | Preserved **plaintext** at `rsrc_rva` so `FindResource`/dialogs/version-info/manifest work (`payload.py:348`). |
| Section page protections | **OK** | Per-section `VirtualProtect`, **never RWX** ("drop W when X", `:41, :984`) — good for AV posture too. |
| Entry point (EXE / DLL / none) | **EXE AND DLL SUPPORTED** | Both are v1 release paths (updated 2026-12-16). Loader-lock initialization, dependencies with their own `DllMain` and import cycles are proven by `tests/test_dll_lifecycle_native.py`. |
| **Managed / .NET PE** | **FIXED** | Was: silently packed → broken. Now: `analyze_pe` **refuses** a CLR runtime header (`pe_analyze.py`). |
| **Delay-load imports** | **UNVERIFIED** | No explicit handling. Section bytes are preserved, so the app's own `__delayLoadHelper2` *probably* resolves them at runtime — but this is untested. **Needs a live `/DELAYLOAD` round-trip test.** |
| Load Config / CFG | **PRESERVED** | The analyzer inventories PE32+ Guard CF, address-taken IAT, long-jump, and EH-continuation targets, and `packer/cfg_preservation.build_live_load_config` emits a live, read-only clone of the load-config directory with retained + generated-thunk GFIDs. OS-populated pointer slots live in the clone, and authenticated inner metadata directs the manual loader to populate the original slots after decryption. XFG inputs without selected-function virtualization pass. XFG + selected-fn virt is now preserved: each function's source 8-byte XFG hash (at `function_rva - 8`) is lifted and re-emitted at `thunk_rva - 8` in the generated `.lvtx` section (thunks keep an 8-byte pre-prologue slot and stay 16-byte aligned); it fails closed only when a declared indirect-call target has no readable source hash slot. A selected function the source never declared as a target (MSVC writes no hash before it) gets a zero hash, which no XFG call site expects. |
| Bound imports | **LIKELY OK** | Re-resolved via the normal INT/IAT; low risk. |
| Digital signature (cert dir) | **N/A** | Packing invalidates any Authenticode signature by design; re-sign the packed output (release pipeline does). |

## Top compatibility risks (ranked)

1. **DLL initialization and static exports.** Resolved (2026-12-16): the export snapshot serves static consumers before `DllMain`, loader-lock initialization is covered by the lifecycle tests, and DLL packing is a v1 release path.
2. **Pre-existing threads and dynamically loaded packed DLLs.** The loading thread and workers created after `LoadLibrary` are covered. Threads that predate the load retain the anchor's zero template and must not call protected TLS-using exports; their later detach does not synthesize a callback that never attached.
3. **Delay-load imports (UNVERIFIED).** Build a sample that delay-loads a DLL, pack it, and confirm the delayed call resolves at runtime.
4. **TLS > 4096 bytes** is refused rather than emitted as a broken artifact. Forced thread/process termination also bypasses detach callbacks, matching Windows notification semantics.
5. **Load-config preservation is live for GuardCF and for XFG + selected-fn virt.** Load-config directory, guard-pointer initialization, and runtime target registration are preserved for GuardCF inputs via `cfg_preservation.build_live_load_config`. For XFG inputs, generated VM thunks now carry source-compatible 8-byte XFG function hashes lifted from `function_rva - 8` and re-emitted at `thunk_rva - 8`; the path fails closed only when a declared indirect-call target has no readable source hash slot; a function that is not a target gets a zero hash, which no call site expects.

## Verification still owed

- Force a nonzero relocation delta and exercise anti-debug/memory-guard variants on supported Windows versions.
- Round-trip `/DELAYLOAD`, large-TLS, and resource-heavy EXE fixtures. Native EXE and DLL callback fixtures now cover the loading/main thread plus a worker created after unpack/`LoadLibrary`; they deliberately do not claim pre-existing-thread coverage.
- Redesign DLL initialization outside loader lock and add both static-import and dynamic-load hosts before promoting DLL support.

## TLS and anti-dump visibility

NTDLL revisits the main image's PE header when it creates a worker for a
static-TLS EXE. Fully erasing the EXE header caused `CreateThread` to fail with
`ERROR_BAD_EXE_FORMAT` before the anchor dispatcher ran. TLS-bearing EXEs now
keep the same minimal `MZ -> PE -> optional-header` path retained for packed
DLL export compatibility. Consumed import/debug/TLS/bound-import/IAT directory
entries, the entry point, sizes, and section table are still cleared, and the
encrypted metadata envelope is still wiped. The tradeoff is explicit: a TLS
EXE exposes recognizable DOS/NT header structure in memory instead of receiving
the strongest full-header anti-dump erasure.
