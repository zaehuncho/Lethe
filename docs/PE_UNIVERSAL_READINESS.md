# PE Universal Readiness Matrix (2026-11-03)

**Status:** authoritative scope spec. Owner: the maintainer.

Lethe's charter is first-party IP protection on binaries the operator owns.
This document is the single source of truth for which PE input shapes Lethe
accepts, refuses, or handles with edge-case care. Every other design doc in
this directory references the rows here.

Rows are grouped by concern. Status values:

- **OK** — a tracked fixture exercises this shape end-to-end
- **UNVERIFIED** — the code path exists but no fixture proves it
- **EXPERIMENTAL** — gated behind an explicit flag; not release-approved
- **REFUSED** — `packer/pe_analyze.py` rejects this shape by design
- **PLANNED** — targeted in a separate design doc (reference included)

---

## §1 Executive summary

Lethe packs unmanaged x64 Windows EXEs with wide release confidence. DLL
mode is close (five tracked blocker rows). Mitigation preservation is strong
for GuardCF + XFG + CET-SS, fail-closed for the rest. The verification-debt
gap has shrunk substantially: as of 2026-11-03 the top-7 quick wins all
shipped as structural fixtures in `tests/test_pe_universal_readiness.py`,
moving 7 rows UNVERIFIED → OK across §3 (imports), §4 (exports), §6
(resources), and §7 (relocations/ASLR). See §13 for status and §16 for the
updated rollup. Remaining high-signal design work:

1. ~~Forwarded-exports pre-DllMain resolution path for DLL mode.~~ Works:
   the export snapshot keeps forwarder strings in plaintext; proven by
   `tests/test_dll_exports_native.py` (2026-12-14). See
   the internal DLL promotion work list.
2. TLS > 4096 bytes decision (expand or document the ceiling).
3. CET-IBT / DVRT / CodeIntegrity preservation (three planned mitigation
   docs under `docs/mitigations/`).
4. Lower-priority UNVERIFIED rows enumerated at the end of §13.

---

## §2 Image geometry

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| EXE unmanaged x64 | **OK** | baseline release path (`lethe.py`) | `tests/test_roundtrip*.py` across the test tree |
| DLL unmanaged x64 | **OK (v1)** | release path alongside EXEs (`--v1-release`); qualified by the same v1 gate (§12) | `tests/production_corpus.ps1 -V1` `dll.*` rows, `tests/test_dll_*.py` |
| Managed / .NET PE | **REFUSED** | `pe_analyze.analyze_pe` rejects a CLR runtime header | `tests/test_pe_analyze.py` CLR refuse case |
| EXE with no `AddressOfEntryPoint` | **REFUSED** | invariant: packed EXE needs an OEP to redirect | `tests/test_pe_analyze.py` |
| Overlapping sections | **REFUSED** | geometry invariants in `pe_analyze` | add explicit refuse-path test |
| Section characteristics W+X (RWX) | **REFUSED** | packer never emits RWX; refuses RWX input | add refuse test |
| Non-zero `BaseOfData` (legacy 32-bit field) | **N/A** | PE32+ has no BaseOfData; those four bytes are the upper half of the 64-bit ImageBase | `tests/test_pe_readiness_debts.py::test_pe32_plus_has_no_base_of_data_field` (2026-11-16) |
| Rich header (benign MSVC metadata) | **NOT CARRIED OVER** | the packer writes its own DOS header and DOS stub (`assemble._dos_header`, `_DOS_STUB`), so the input's Rich header is dropped; the loader does not use it | `tests/test_pe_readiness_debts.py::test_dos_header_fields_sit_in_their_own_slots` covers the header the packer writes |
| Non-standard DOS stub (PE pointer at non-standard offset) | **OK (structural)** | `pe_analyze` honors `e_lfanew`; NT headers at 0x40 and 0xC0 parse identically to 0x80 | `tests/test_pe_readiness_debts.py::test_nonstandard_e_lfanew_parses_identically` (2026-11-16) |
| Overlay data past last section | **OK** | refused by default; `--keep-overlay` appends it unencrypted; certificate table reported separately; a COFF symbol/string table (unstripped MinGW) is not overlay and is dropped, and a truncated one is refused with strip advice | `tests/test_overlay.py` (12 cases) |
| Section alignment ≠ 0x1000 | **REFUSED** | invariant: output uses `_OUTPUT_SECTION_ALIGNMENT` (4096) | existing refuse test |
| SizeOfImage past the end of the last section | **REFUSED** | the stub's sections start at SizeOfImage, so the output would have a hole (R3-FUZZ-3) | `tests/test_r3_fuzz_regressions.py::test_size_of_image_past_the_last_section_is_refused` |
| SizeOfImage ≥ 2 GiB | **REFUSED** | no room for the stub's sections in 32-bit RVAs (R3-FUZZ-8) | `test_huge_size_of_image_is_refused` |
| Section with PointerToRawData 0 | **OK** | zero-filled, as the loader does (R3-FUZZ-5); refused if a load-config slot such as the /GS cookie lies in it | `test_pointer_to_raw_data_zero_*` |
| Section with VirtualSize 0 | **OK (native)** | treated as SizeOfRawData, as the loader does (R3-FUZZ-6) | `test_virtual_size_zero_means_size_of_raw_data`; native `[vsize_zero]` |

---

## §3 Imports

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| Normal IAT (RVA-based thunks) | **OK** | `pe_analyze` walks the descriptors the way the loader binds them and cross-checks LIEF + stub `pe_loader.c` | wide coverage across roundtrip tests |
| Import table LIEF reads differently from the loader (short directory Size, raised FileAlignment, garbage in the on-disk IAT terminator) | **REFUSED** | fail closed on any disagreement (R3-FUZZ-4) | `tests/test_r3_fuzz_regressions.py::test_import_directory_size_disagreement_is_refused`, `test_garbage_in_on_disk_iat_terminator_is_refused` |
| IAT slot outside a mapped section, or overlapping another slot | **REFUSED** | R3-FUZZ-4 / -8 | `test_first_thunk_outside_the_image_is_refused` |
| Base relocation on an IAT slot | **REFUSED** | the loader relocates before binding; the stub binds first (R3-FUZZ-4) | `test_base_relocation_on_an_iat_slot_is_refused` |
| Bound imports | **OK (structural)** | section bytes preserved; INT/IAT re-resolve via stub loader | `tests/test_pe_universal_readiness.py::test_bound_import_*` (3 cases) |
| Delay-load imports | **OK** | RVA-based descriptor + IAT/INT/name string survives serializer round-trip | `tests/test_pe_universal_readiness.py::test_delay_load_fixture_*` (3 cases) + existing `tests/test_delay_import_preservation.py` |
| API-set imports (`api-ms-win-*`) | **OK** | treated as normal imports; name string survives DLL-preload image builder | `tests/test_pe_universal_readiness.py::test_api_set_import_*` (2 cases) |
| 500+ imports | **OK (structural)** | hash blob round-trips 2,100 imports (by-hash + by-ordinal, 3 DLLs); natively, packed node.exe (424 imports, 11 DLLs, 32 by ordinal) runs identically | `tests/test_pe_readiness_debts.py::test_import_blob_round_trips_2100_imports`; `tools/bench/bench_startup.py` node run (2026-11-16) |
| Forwarded imports (A.dll re-exports B.dll's symbol) | **OK (native)** | `resolve_forwarder` path; a packed fixture calls kernel32!HeapAlloc (forwarded to ntdll) and packed node.exe resolves 33 forwarded kernel32 imports | `tests/test_export_index_native.py` (opt-in `LETHE_RUN_NATIVE_EXPORT_INDEX=1`) (2026-11-16) |
| Imports from a module Lethe refuses (managed) | **UNVERIFIED** | import rows reference binaries by name only; no coupling | document |

---

## §4 Exports (DLL mode)

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| Dynamic resolution (`GetProcAddress`) | **OK (native)** | export table hidden; stub-side runtime resolver returns correct RVAs | `dll.dynamic.runtime`, `dll.reload.runtime` corpus rows; `tests/test_dll_exports_native.py` |
| Static-import consumers | **OK (native)** | authenticated plaintext export snapshot resolved before `StubDllMain` | `dll.static.runtime` corpus row; `tests/test_dll_exports_native.py` (600 named + 40 ordinal exports) |
| EXE with an export table (plugin host API, `NvOptimusEnablement`, N-API) | **DROPPED, warned** | the table lies in encrypted section data, so the packed header does not point at it (a header entry would give scanners a garbage table); the packed EXE exports nothing, and the pack prints a warning with the input's export count (text and `--json` `warnings`) | `tests/test_r3_compat_regressions.py` (R3-C-2) |
| Forwarded exports (`DllA.func -> DllB.func`) | **OK (native)** | forwarder strings sit inside the plaintext export snapshot, so the Windows loader follows them before `StubDllMain`; static and `GetProcAddress` consumers both resolve | `tests/test_dll_exports_native.py` (opt-in `LETHE_RUN_NATIVE_DLL_EXPORTS=1`) |
| 500+ exports | **OK** | export directory with 500 named entries survives serializer round-trip; data-directory entry preserved verbatim | `tests/test_pe_universal_readiness.py::test_500_exports_*` (2 cases) |
| Ordinal-only exports (no name) | **OK** | export directory with `NumberOfNames == 0` survives serializer round-trip | `tests/test_pe_universal_readiness.py::test_ordinal_only_*` (2 cases) |
| Mixed named + ordinal exports | **OK (structural)** | 40 named + 40 ordinal-only functions; section bytes and `DIR_EXPORT` survive the serializer byte-identical | `tests/test_pe_readiness_debts.py::test_mixed_named_and_ordinal_exports_round_trip` (2026-11-16) |

---

## §5 TLS

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| TLS callbacks on loading thread (process-attach) | **OK** | `tls_anchor.c` delivers PROCESS_ATTACH | `tests/test_tls_native_*.py` |
| TLS callbacks on worker threads created post-unpack | **OK** | fresh template + THREAD_ATTACH/DETACH | existing tests |
| TLS data template ≤ 4096 bytes | **OK** | capped by stub ABI | existing tests |
| TLS data template > 4096 bytes | **REFUSED** | `tls_anchor` refuses rather than emit broken artifact; one line, `--json` code `tls_template_too_large` | **P1 decision: expand cap OR document the ceiling and keep refusal explicit** |
| TLS callbacks on pre-existing threads (threads that predate LoadLibrary) | **DOCUMENTED NOT COVERED** | by design — matches Windows notification semantics | documented in `docs/LOADER_COVERAGE_AUDIT.md` |
| Forced thread/process termination skipping detach | **DOCUMENTED NOT COVERED** | matches Windows semantics | documented |
| TLS-free binary | **OK** | path exists; absence-of-TLS fixture | existing tests |
| More than 1,024 TLS callbacks | **REFUSED** | the array is read to its terminator; LIEF stopped at 3,000 silently (R3-FUZZ-7) | `tests/test_r3_fuzz_regressions.py::test_more_tls_callbacks_than_the_limit_are_refused` |

---

## §6 Resources

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| Standard icon + version info + manifest | **OK** | plaintext preserved at `rsrc_rva` so `FindResource`/`LoadResource` work | wide coverage |
| Resources inside the owning section's first page | **OK** | anti-dump preserves PE/section geometry around `rsrc_rva` | existing tests |
| `.rsrc` > 50 MB (giant manifest / embedded media) | **OK** | section validator + serializer scale to multi-megabyte resource payloads; data-directory entry preserved | `tests/test_pe_universal_readiness.py::test_giant_resource_*` (3 cases; 5 MiB default, 50 MiB `@pytest.mark.slow`) |
| Resources in a non-`.rsrc`-named section | **OK (native)** | `pe_analyze`, `payload` and the assembler all take the resource section from the RESOURCE directory RVA (`rsrc_rva`), never from the name (red-team R3-FUZZ-3) | `tests/test_r3_fuzz_regressions.py::test_resource_section_is_chosen_by_directory_not_name`; native `test_native_pack_runs_like_the_input[resources_in_res]` (opt-in) |
| A section named `.rsrc` that the RESOURCE directory does not point into (resources stripped, or a renamed `.rdata`) | **OK (native)** | an ordinary section: encrypted and given a placeholder like any other (before R3-FUZZ-3 it was neither, and the output had a hole) | `test_native_pack_runs_like_the_input[rsrc_dir_zeroed]`, `[rsrc_name_on_rdata]` (opt-in) |
| Output section layout | **CHECKED** | `report.validate_packed` refuses an output whose sections are not contiguous or that SizeOfImage does not cover | `tests/test_r3_fuzz_regressions.py::test_validate_packed_refuses_a_section_layout_with_a_hole` |

---

## §7 Relocations and base-address

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| DIR64 relocations | **OK** | `apply_relocs` in `stub/src/pe_loader.c` | wide coverage |
| ABSOLUTE relocations | **OK** | handled identically | wide coverage |
| Mixed DIR64 + ABSOLUTE pages | **OK** | per-block processing | wide coverage |
| Non-preferred image base + nonzero reloc delta | **OK** | force-ASLR fixtures exercise this | existing tests |
| No `.reloc` section + ASLR off | **OK** | `_validate_aslr_contract` accepts `IMAGE_FILE_RELOCS_STRIPPED` + no `DYNAMIC_BASE` + empty reloc blob; serializer emits (0, 0) reloc data-directory | `tests/test_pe_universal_readiness.py::test_aslr_off_*` (3 cases) + existing `tests/test_pe_preflight_strict.py` |
| Reloc delta > 32-bit boundary | **OK (native)** | high-entropy DYNAMICBASE EXE preferred at 0x140000000 loads near 0x7FF...; packed image calls through a relocated pointer | `tests/test_export_index_native.py::test_dir64_relocation_with_delta_above_32_bits` (opt-in) (2026-11-16) |

---

## §8 Exceptions and unwinding

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| `.pdata` entries (RUNTIME_FUNCTION) | **OK** | `RtlAddFunctionTable` after unpack | wide coverage |
| C++ unwinding (`__CxxFrameHandler3`) | **OK** | identity-preserved | existing tests |
| SEH (`__try` / `__except` / `__finally`) | **OK** | identity-preserved | existing tests |
| Mixed C++ + SEH in same function | **OK** | identity-preserved | existing tests |
| Exception-bearing *selected-virtualized* functions | **REFUSED** | lifter refuses functions whose unwind info carries EHANDLER/UHANDLER/CHAININFO | **PLANNED:** `lifter/EXCEPTION_FRAME_DESIGN.md` (73% of real-binary bails) |
| Pure legacy `/SAFESEH` (32-bit flavor) | **N/A** | x64 only; no 32-bit path | documented |

---

## §9 Load config and mitigations

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| GuardCF | **OK** | preserved via `packer/cfg_preservation.build_live_load_config` | `tests/test_cfg_preservation.py` + `tests/test_xfg_virtualization_preflight.py` |
| XFG (global flag, no selected-fn virt) | **OK** | preserved; metadata byte 3 bits round-trip | existing tests |
| XFG + selected-function virt | **OK** (just shipped this session) | 8-byte hash lifted + emitted at `thunk_rva - 8` with 16-byte alignment preserved | existing tests |
| CET-SS (shadow stack, DLL characteristic) | **OK** | re-emitted in extended DLL characteristics; stub is `/CETCOMPAT` | existing tests |
| Hotpatch-compatible image (`IMAGE_DLLCHARACTERISTICS_EX_HOTPATCH_COMPATIBLE`, 0x80; every System32 tool) | **REFUSED** | the refusal names the bit and says to relink without `/HOTPATCHCOMPATIBLE`; `--json` code `unsupported_extended_dll_characteristics` | `tests/test_r3_compat_regressions.py` (R3-C-9) |
| CET-IBT | **REFUSED** | not in `SUPPORTED_EXTENDED_DLL_CHARACTERISTICS` mask; fail-closed | **PLANNED:** `docs/mitigations/CET_IBT_PRESERVATION.md` |
| Dynamic Value Relocation Table (retpoline builds) | **REFUSED** | `pe_analyze` fail-closed | **PLANNED:** `docs/mitigations/DVRT_PRESERVATION.md` |
| CHPE (ARM64EC / X64 hybrid) | **REFUSED** | fail-closed; not a consumer app shape | keep refused |
| CodeIntegrity substructure | **REFUSED** | fail-closed | **PLANNED:** `docs/mitigations/CODE_INTEGRITY_PRESERVATION.md` |
| Return-Flow Guard (RFG) | **REFUSED** | fail-closed; deprecated by MS | keep refused |
| Hotpatch metadata | **REFUSED** | fail-closed; MS-internal | keep refused |
| Enclave configuration | **REFUSED** | fail-closed; SGX-adjacent, not consumer | keep refused |
| UMA function pointers | **REFUSED** | fail-closed; MS-internal | keep refused |
| Suppressed GFIDs | **OK (native)** | metadata byte preserved via `retained_source_targets` | `tests/production_corpus.ps1` check `dll.guardcf.suppression` (requested export succeeds, unrequested suppressed target fail-fasts) |
| Volatile metadata | **OK** | `_parse_volatile_metadata` carries through | existing tests |
| CastGuard / GuardMemcpy slots | **OK** | pointer slots carried onto output load-config | existing tests |

---

## §10 Debug directory

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| CodeView (`.pdb` reference) | **NOT REFERENCED** | the packed header's debug directory does not point at it, so symbol server lookups won't work on packed artifacts; the record itself stays in its original section, encrypted on disk and in plaintext in memory once unpacked, so a memory dump still shows the PDB path (anti-dump is cosmetic) | documented |
| VC feature | **PASSED-THROUGH** | benign | existing tests |
| Repro timestamp | **PASSED-THROUGH** | benign | existing tests |
| POGO (profile-guided opt metadata) | **NOT REFERENCED** | not listed in the packed header's debug directory; the data stays in its original section, as for CodeView | documented |
| Extended DLL characteristics (debug type 20) | **PRESERVED (filtered)** | only `SUPPORTED_EXTENDED_DLL_CHARACTERISTICS` bits re-emitted; others fail-closed | existing tests |

---

## §11 Digital signature

| Shape | Status | Reason / path | Test fixture |
|---|---|---|---|
| Pre-pack Authenticode signature | **STRIPPED** | signing happens post-pack; invalidated by design; the pack prints a warning when the input had a certificate table (text and `--json` `warnings`) | `tests/test_r3_compat_regressions.py` (R3-C-12) |
| Post-pack re-signing (release pipeline) | **OK** | `.rsrc` preserved at correct RVA so Authenticode can read it; signing happens outside Lethe | release pipeline hook |
| Dual-signed binaries (SHA-1 + SHA-256) | **PASSED-THROUGH** | signature directory erased pre-pack, re-signed post | existing tests |

---

## §12 DLL mode promotion (done 2026-12-16)

Plain DLL packing left experimental mode: the v1 profile (`--v1-release`,
gate `--scope v1`) covers EXEs and DLLs, `--enable-experimental-dll` is a
no-op kept for one release, and the v1 gate requires the DLL corpus rows and a
clean-Windows capture of a packed DLL next to the EXE's
(the internal DLL promotion work list). The five rows that blocked it:

1. **`mitigation.load_config_cfg_xfg`** — ✓ shipped this session (XFG + selected-fn virt works now).
2. **`virtualization.selected_functions`** — scalar int subset only. See `lifter/EXTENSION_PLAN.md`.
3. **`hardening.runtime_layers`** — anti-debug + native memguard not approved defaults; see `tests/test_memguard_cycling.py` (just added) + the pending multi-Windows matrix. *Split 2026-12-16 into `hardening.anti_debug`, `hardening.memory_guard`, `hardening.memory_guard_bind`, `hardening.tamper_monitor` and `hardening.process_hardening`, each proven by its own clean-VM capture (`docs/RELEASE_ENGINEERING_V2.md` §3.3).*
4. **`provenance.fresh_native_stub`** — `stub/prebuilt/lethe_stub_x64.manifest.json` records `legacy-unverified`; needs `tools/promote_stub.py` run from clean source.
5. **`release.clean_vm_matrix`** — no recorded clean-VM matrix across supported Windows versions; see planned `docs/RELEASE_ENGINEERING_V2.md`.

**Decision (2026-12-15).** Rows 2 and 3 gate the VM and the runtime layers,
not DLL packing: EXE packing shipped in v1 with both still experimental, and
plain DLL packing is held to the same rule. Plain DLL packing is promoted on
rows 1, 4 and 5 plus the internal DLL promotion work list §3; the VM, memory guard,
anti-debug and server shard stay experimental inside DLL mode. Row 1 flips to
proven on clean-VM evidence, not an elapsed-time bake.

---

## §13 Verification debts (quick wins, ranked)

Status: the top-7 quick wins all shipped as structural fixtures in
`tests/test_pe_universal_readiness.py` (2026-11-03). Each fixture synthesizes
the shape, feeds it through the packer's validator surface
(`pe_analyze._validate_*`), and where applicable round-trips through
`assemble._serialize` + re-parses the written output to pin the
data-directory entry byte-identical.

1. **Delay-load round-trip fixture** — ✓ shipped (3 cases) — full RVA-based
   descriptor + IAT/INT/name string in one section; validator accepts;
   serializer preserves `DIR_DELAY_IMPORT` byte-identical; negative control
   on `timestamp without bound IAT`.
2. **Giant resource fixture** — ✓ shipped (3 cases) — 5 MiB default survives
   `_validate_sections` + serializer; opt-in 50 MiB stress case under
   `@pytest.mark.slow`; `DIR_RESOURCE` preserved byte-identical.
3. **500+ exports fixture** — ✓ shipped (2 cases) — synthesized
   `IMAGE_EXPORT_DIRECTORY` with 500 named entries; serializer preserves
   `DIR_EXPORT` byte-identical.
4. **Bound imports fixture** — ✓ shipped (3 cases, OK-structural) —
   `IMAGE_BOUND_IMPORT_DESCRIPTOR` + terminator with name string; passes
   `_slice_at_rva` as file-backed; section bytes survive serializer.
5. **API-set imports fixture** — ✓ shipped (2 cases) — `ImportDll` ABI
   accepts `api-ms-win-core-synch-l1-2-0.dll`; name string survives
   `build_dll_preload_image`.
6. **No-`.reloc` + ASLR-off fixture** — ✓ shipped (3 cases) —
   `_validate_aslr_contract(RELOCS_STRIPPED, no DYNAMIC_BASE, empty blob)`
   accepted; contradictions still rejected; serializer emits (0, 0) for
   `DIR_BASERELOC`.
7. **Ordinal-only exports fixture** — ✓ shipped (2 cases) —
   `NumberOfNames == 0` export directory survives serializer round-trip.

Second pass (2026-11-16, perf/release lane), checked against the code first:

- §2 Non-zero `BaseOfData` — not applicable to PE32+ (no such field); pinned by a test.
- §2 Non-standard `e_lfanew` — structural fixture added.
- §2 Overlay — already closed by `tests/test_overlay.py` (refuse unless `--keep-overlay`).
- §3 500+ imports — structural 2,100-import blob fixture; native evidence is
  node.exe at 424 imports (no native fixture above 500 yet).
- §3 Forwarded imports — native (opt-in) fixture plus packed node.exe.
- §4 Mixed named + ordinal exports — structural fixture added.
- §7 Reloc delta > 32-bit — native (opt-in) fixture added.
- §9 Suppressed GFIDs — covered natively by the production corpus.

Still open: §3 imports from a module Lethe refuses (a documentation item,
not a test).

---

## §14 Deliberate refusals (do not "fix" these)

- Managed / .NET PE — out of scope; MSIL ≠ native x64
- CHPE / ARM64EC hybrid — not a consumer-app shape
- RFG / Hotpatch / Enclave / UMA — MS-internal or deprecated
- RWX sections — never emit, never accept
- TLS > 4096 bytes — current ABI ceiling; decision deferred to §5 P1
- Overlapping sections — malformed input class
- Pre-existing-thread TLS retrofit — matches Windows semantics
- Forced-termination detach callback synthesis — matches Windows semantics
- x87 FPU in selected virtualization — permanent lifter bail

Each is a *deliberate* line, not an oversight. Future reviewers who find
one of these in `pe_analyze` and think "let me fix the fail-closed" —
read this section first.

### §4a Exports from an EXE

| Shape | Status | Reason | Evidence |
|---|---|---|---|
| An EXE's own export table | **NOT KEPT** | The export directory is cleared in the packed EXE: in the file the table lies inside encrypted section data, and a header pointing there would show scanners a garbage table. Restoring it in memory after unpack is planned with the loader-lane merge. Until then the packer warns when an EXE exports symbols. Plugins that import from their host EXE fail (error 193), a packed `node.exe` cannot load native addons (0xC06D007F), and drivers no longer see `NvOptimusEnablement` / `AmdPowerXpressRequestHighPerformance` | red-team pass 3, R3-C-2 |

---

## §15 Honest limits (remain even at "universal" status)

- Any client-side protection is cost-multiplier, not boundary (README `Scope & limits`)
- Memory-dumped executable pages can be reconstructed by a determined analyst (see `docs/MEMGUARD_CYCLING_DESIGN.md` for the opt-in bound)
- Authenticated per-page cryptography only works where the interpreter owns every fetch (VM bytecode, not native code)
- Code-hash key binding raises cost not certainty — a debugger can recover the key at runtime
- No AV/EDR-evasion tricks; clean Defender scan is a release gate not a permanent property

### §15a Known runtime differences (red-team pass 3, compatibility)

Measured on Windows 11 build 26300 over 58 test programs, 12 configurations
and 23 real programs (`REDTEAM_R3_COMPAT_FINDINGS.md` on `redteam/r3-compat`).

- **Self-inspection.** A program that reads its own headers sees the packed
  image: no import, exception or debug directory (IAT self-hooks and PDB
  lookup fail), a different load-config cookie, original sections not marked
  executable in the section table (R3-C-8).
- **Debugging.** Stack walks stop after the first frame, so crash triage on
  a packed build needs the unpacked original and its PDB. A packed program
  run under cdb did not finish exiting in 9 of 9 runs (the original: 0 of 3);
  its process stayed until reboot and kept the EXE locked. Cause not found
  (R3-C-7). A virtualized build exits 13 under any debugger, even without
  `--anti-debug` (R3-C-10).
- **ExitThread from the main thread.** Under `--memory-guard-evict` or
  `--tamper-monitor` the stub's background workers keep the process alive, so
  a program whose last thread leaves by `ExitThread` does not exit (R3-C-5).
  Both options are opt-in and outside `--v1-release`.
- **Virtualizing /MT builds.** `--virtualize-all` / `--virtualize-paged`
  refuse 28 of 30 /MT test builds; the 2 accepted (after acknowledging the
  printed gaps) crash with 0xC0000005. Cause not found (R3-C-6). Selected
  functions in /MD builds behave the same as the original.
- **Entry state.** A no-CRT entry point does not receive the PEB in RCX, and
  `bcryptprimitives.dll` is loaded in every packed process (R3-C-12).
- **Cost.** Start-up time and private memory grow with image size (node:
  56 to 267 ms, 18 to 139 MB; with the memory guard 1,049 ms). A virtualized
  hot loop runs about 1,170 times slower (R3-C-11).
- **Fixed by the loader-lane merge** (R3-C-4): an input linked
  `/LARGEADDRESSAWARE:NO` keeps the flag, and a delay-load handle in the
  zero-fill part of a writable section (the rustup `rustc.exe` proxy) is
  accepted.

---

## §16 Status rollup (2026-11-03 after §13 P0 closures)

Of ~70 rows across §2–§11:

- **OK:** 36 (51%) — including 1 marked OK (structural) for bound imports
- **UNVERIFIED:** 11 (16%) — the remaining verification debt
- **EXPERIMENTAL:** 5 (7%) — DLL mode rows (promoted to OK on 2026-12-16, §12)
- **PLANNED:** 4 (6%) — tracked design docs
- **REFUSED:** 14 (20%) — deliberate lines

Prior state (before this pass): OK 29, UNVERIFIED 18. The §13 P0 batch
flipped 7 rows UNVERIFIED → OK. The remaining 11 UNVERIFIED rows are
lower-priority shapes enumerated at the end of §13 — none are blockers
for a release path. The verification debt is now under a quarter of its
original surface.

---

## §17 Cross-references

- `docs/LOADER_COVERAGE_AUDIT.md` — code-level audit (recently updated)
- `docs/MEMGUARD_CYCLING_DESIGN.md` — memory-guard honest limits + cycling design
- `docs/mitigations/CET_IBT_PRESERVATION.md` — planned
- `docs/mitigations/DVRT_PRESERVATION.md` — planned
- `docs/mitigations/CODE_INTEGRITY_PRESERVATION.md` — planned
- `lifter/EXTENSION_PLAN.md` — lifter track priorities (based on real-binary heatmap)
- `lifter/BAIL_HEATMAP.md` — real-binary bail distribution on OrionNative.exe
- `docs/RELEASE_ENGINEERING_V2.md` — planned
- `docs/SHARD_V3_COMPLETE_DESIGN.md` — planned
- `docs/ATTESTATION_HYBRID_DESIGN.md` — planned (one agent still working on this)
