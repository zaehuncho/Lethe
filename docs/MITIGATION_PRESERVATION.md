# Mitigation Preservation — tracks (2026-11-03)

> **Correction (2026-11-14): CET-IBT is not preserved.** The MSVC linker has
> no switch that emits `IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT`
> (0x40): `/CETIBT` is rejected with `LNK4044 unrecognized option` and
> ignored, so every stub built from this tree declares only CET Shadow Stack
> (0x1). The slow self-check that claimed otherwise had only ever been
> skipped. `/CETIBT` has been removed from `stub/CMakeLists.txt`, and the
> capability gate refuses (fail-closed) any source that declares a bit the
> stub does not, which now includes every CET-IBT bit. Also note that per
> `winnt.h`, 0x04 is `CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE` and 0x10 is
> reserved; the "strict"/"relaxed IBT" names used for them below and in
> `pe_analyze.py` are wrong. §1 is kept as a record of the attempted design.

**Status (2026-11-03):** all three remaining mitigations after XFG
preservation have now **shipped**. CET-IBT (§1), DVRT (§2), and
CodeIntegrity (§3) are preserved end-to-end — see each section's
`### Status` sub-head for the live code pointers.

Lethe preserves GuardCF, XFG (incl. selected-fn virt), CET-SS and
CET-IBT (as DLL characteristics), DVRT (as its own `.lvdvrt` section
with the three live load-config fields pointing at it), the
CodeIntegrity substructure (verbatim 12-byte pass-through),
suppressed GFIDs, volatile metadata, and CastGuard/GuardMemcpy slots.

1. **CET-IBT** — Hardware forward-edge CFI (indirect branch tracking) — **shipped**, see §1
2. **Dynamic Value Relocation Table (DVRT)** — Retpoline-pattern relocations — **shipped**, see §2
3. **CodeIntegrity substructure** — PE32+ load-config CodeIntegrity block — **shipped**, see §3

Each section below follows the same template: what the mitigation
does, how it's encoded in the PE, Lethe's status + preservation
path, test fixtures, risks, dependencies.

For the XFG preservation precedent (the template this doc draws from),
see `packer/cfg_preservation.py` and the XFG-related tests.

---

## §1 CET-IBT preservation

### 1.1 What it is

CET (Control-flow Enforcement Technology) has two complementary edges:

- **CET Shadow Stack (CET-SS)** — return-edge enforcement; already
  preserved by Lethe via the `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`
  bit, stub is linked `/CETCOMPAT`.
- **CET Indirect Branch Tracking (CET-IBT)** — forward-edge
  enforcement; every indirect call/jump target must be an `ENDBR64`
  instruction, else `#CP` fault.

CET-IBT is a hardware mitigation (requires Intel Tiger Lake / AMD Zen 3
or newer with CPU + OS support). Microsoft's compiler adds `ENDBR64`
landing pads at every address-taken function entry when `/CETIBT` is
set.

### 1.2 PE encoding

Two signals carry CET-IBT in a PE32+:

- **Extended DLL characteristics bits** at IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS:
  - `IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_STRICT_MODE` (bit `0x0004`)
  - `IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE` (bit `0x0010`)
  - `IMAGE_DLLCHARACTERISTICS_EX_CET_DYNAMIC_APIS_ALLOW_IN_PROC` (bit `0x0040`)

- **Function entry pattern** — `F3 0F 1E FA` (ENDBR64) at every indirect-call target.

### 1.3 Status (2026-11-03): **PRESERVED**

The CET-IBT preservation path landed this session. The three family bits
(0x04 strict, 0x10 relaxed, 0x40 forward-CFI) now round-trip through the
packer alongside CET Shadow Stack. The historical fail-closed line
`SUPPORTED_EXTENDED_DLL_CHARACTERISTICS = IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`
has been replaced by a mask covering the whole CET family -- see §1.4.

### 1.4 Preservation path (as shipped)

#### 1.4.1 Supported mask

`packer/pe_analyze.py` (around the `SUPPORTED_EXTENDED_DLL_CHARACTERISTICS`
definition):

```python
IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001
IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_STRICT = 0x0004
IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_RELAXED = 0x0010
IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT = 0x0040

SUPPORTED_EXTENDED_DLL_CHARACTERISTICS = (
    IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT
    | IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_STRICT
    | IMAGE_DLLCHARACTERISTICS_EX_CET_IBT_RELAXED
    | IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT
)
```

A bit outside the mask still fails closed — the mask expansion is additive,
not an accept-all.

#### 1.4.2 Stub ENDBR64 coverage

CET-IBT (forward-edge CFI) requires every indirect-call target start with
the 4-byte `endbr64` pattern (`F3 0F 1E FA`). The stub's indirect-call
surface is six functions in total; each now carries a hand-written landing
pad:

| Symbol | Where it lives | Reason it is reached indirectly |
|---|---|---|
| `StubExeEntry` | `stub/src/entry_thunks.asm` | Exported; resolved by `GetProcAddress` |
| `StubDllMain` | `stub/src/entry_thunks.asm` | Exported; resolved by `GetProcAddress` |
| `daedalus_x64_enter_common` | `stub/src/daedalus_x64_thunk.asm` | Exported; also reached via indirect call from generated shims |
| `daedalus_trampoline_call` | `stub/src/daedalus_trampoline.asm` | Target of `N_CALL_PTR` opcode's function-pointer dispatch |
| `lethe_stub_tls_callback` | `stub/src/cet_wrappers.asm` (shim) → `lethe_stub_tls_callback_impl` in `stub/src/tls_anchor.c` | Windows loader TLS callback array |
| `memguard_veh` | `stub/src/cet_wrappers.asm` (shim) → `memguard_veh_impl` in `stub/src/memguard.c` | `AddVectoredExceptionHandler` VEH |
| `daedalus_x64_continue_handler` | `stub/src/daedalus_x64_thunk.asm` (shim) → `dvm_x64_continue_handler_impl` in `stub/src/daedalus_vm.c` | `AddVectoredContinueHandler` (registered on the first presented guest fault) |

Kept-native epilogue bytes (`lifter/EXCEPTION_FRAME_DESIGN.md` §11.5) add
nothing to this surface. A virtualized function may keep the original
`add rsp / pop / ret` bytes at a native call's return address so that the
unwinder decodes them as it does in the source image. No callback is added,
so no new ENDBR64 pad is needed. The bytes are not indirect-call targets:
they sit in the interior of the selected function, whose interior CFG targets
are removed as before (`packer/cfg_preservation.py`), and only the generated
thunk is declared. Shadow-stack behaviour is unchanged, because nothing
executes them: the callee still returns into the call-out routine.

MSVC 14.44 does not expose `_endbr64()` as a public intrinsic in `<intrin.h>`
or `<immintrin.h>` and MSVC x64 has no inline asm, so the two C-level
callback landing pads live in a sibling ASM translation unit
(`stub/src/cet_wrappers.asm`) that emits
`endbr64; jmp <impl>` wrappers. The C impl functions are renamed with the
`_impl` suffix; only the ASM shim symbol escapes to the Windows loader /
exception machinery.

`__chkstk` (`stub/src/chkstk.asm`) is intentionally NOT given an endbr64 —
it is called only through the MSVC-emitted direct `call __chkstk` sequence
for stack-probe overflow and never has its address taken.

#### 1.4.3 Stub capability gate + output re-emission

The packer's capability gate (`packer/assemble.py::_stub_extended_dll_characteristics`)
reads the stub's own `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry so the
output can only declare mitigations the resident stub actually backs. The
gate propagates the CET-IBT family: declaring 0x40 via `/CETIBT` implicitly
covers 0x04 (strict) and 0x10 (relaxed) because all three ride on the same
ENDBR64-at-indirect-call capability.

The output re-emission path (`packer/assemble.py::_serialize`) already
writes a 1-entry `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` directory keyed
on `ext_dll_characteristics`; the mask expansion from §1.4.1 is all it
needs to carry the new bits onto the packed output.

The stub's `CMakeLists.txt` now links with `/CETIBT` alongside the existing
`/CETCOMPAT` so a freshly-built stub declares both CET-SS and CET-IBT in
its own debug directory.

### 1.4.4 Code pointers (as shipped)

| Piece | File | Symbol / section |
|---|---|---|
| Mask expansion | `packer/pe_analyze.py` | `SUPPORTED_EXTENDED_DLL_CHARACTERISTICS` |
| Parser fail-closed cleanup | `packer/pe_analyze.py` | surrounding `_parse_extended_dll_characteristics` call site |
| Stub capability + family propagation | `packer/assemble.py` | `_stub_extended_dll_characteristics`, `_CET_IBT_FAMILY_BITS` |
| ASM landing pads (public entries) | `stub/src/entry_thunks.asm`, `daedalus_x64_thunk.asm`, `daedalus_trampoline.asm` | at each `PROC` + 0 |
| ASM landing pads (C callbacks) | `stub/src/cet_wrappers.asm` | `lethe_stub_tls_callback`, `memguard_veh` |
| Dispatcher impls | `stub/src/tls_anchor.c::lethe_stub_tls_callback_impl`, `stub/src/memguard.c::memguard_veh_impl` | tail-targets of the ASM shims |
| Linker flag | `stub/CMakeLists.txt` | `/CETIBT` added to `target_link_options(lethe_stub_x64 …)` |
| Helper macro (Clang path) | `stub/src/stub_intrin.h` | `LETHE_ENDBR64()` |
| Round-trip tests | `tests/test_mitigations.py` | parser, serializer, capability-gate, no-CET negative, stub-self-check |
| Policy-constants test | `tests/test_extended_dll_characteristics_preservation.py` | `test_supported_mask_covers_cet_shadow_stack_and_cet_ibt_family` |
| Structural asm-shape tests | `tests/test_loader_tls_lifecycle_contracts.py` | `test_cet_wrappers_asm_provides_endbr64_landing_pads`, `test_asm_entry_thunks_carry_endbr64_landing_pads` |

### 1.5 Test coverage (as shipped)

| Fixture | What it pins |
|---|---|
| `tests/test_mitigations.py::test_parser_round_trips_single_cet_bit[*]` | Each family bit (0x1, 0x4, 0x10, 0x40) survives the parser without triggering the fail-closed path |
| `tests/test_mitigations.py::test_parser_round_trips_full_cet_ibt_family_combined` | All four bits ORed together survive |
| `tests/test_mitigations.py::test_output_re_declares_preserved_cet_bits[*]` | `assemble._serialize` writes the preserved bits into the output debug directory at `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` byte-for-byte |
| `tests/test_mitigations.py::test_output_omits_debug_directory_when_no_cet_bits_preserved` | No-CET input → no debug directory on output (backward compat) |
| `tests/test_mitigations.py::test_stub_capability_propagates_cet_ibt_family_from_forward_cfi_only` | `/CETIBT` (0x40) → gate reports 0x04 + 0x10 + 0x40 (family propagation) |
| `tests/test_mitigations.py::test_stub_capability_does_not_invent_cet_shadow_stack` | Family propagation does NOT grant CET-SS the stub did not declare |
| `tests/test_mitigations.py::test_no_cet_input_stays_no_cet_output` | Negative: no-CET input must not spontaneously grow CET bits |
| `tests/test_mitigations.py::test_stub_public_entries_carry_endbr64_landing_pads` | **slow**; cmake+MSVC: compiles the stub and asserts every indirect-call-target export begins with `F3 0F 1E FA` |
| `tests/test_mitigations.py::test_stub_declares_cet_ibt_in_extended_dll_characteristics` | **slow**; cmake+MSVC: the built stub declares both CET-SS and CET-IBT in its own debug directory |
| `tests/test_loader_tls_lifecycle_contracts.py::test_cet_wrappers_asm_provides_endbr64_landing_pads` | ASM-side structural: shim shape for the two C callbacks |
| `tests/test_loader_tls_lifecycle_contracts.py::test_asm_entry_thunks_carry_endbr64_landing_pads` | ASM-side structural: `endbr64` precedes the first real instruction of each of the four public ASM entries |
| `tests/test_extended_dll_characteristics_preservation.py::test_supported_mask_covers_cet_shadow_stack_and_cet_ibt_family` | Mask equals `0x55` (CET-SS + strict + relaxed + forward-CFI) |
| `tests/test_extended_dll_characteristics_preservation.py::test_unknown_extended_bits_still_fail_closed` | A bit outside the mask (e.g. 0x80000000) remains an unsupported-feature flag; the expansion is not a silent accept-all |

The two **slow** tests `pytest.skip` when the MSVC toolchain or CMake is
not reachable from the test environment, so CI without MSVC installed
still runs the structural + capability-gate coverage.

### 1.6 Risks (post-ship)

- **Stub shims missing ENDBR64** — pinned structurally by
  `test_asm_entry_thunks_carry_endbr64_landing_pads` and
  `test_cet_wrappers_asm_provides_endbr64_landing_pads`. A regression here
  fails pytest before anything ships; the slow stub-self-check catches it
  at the byte level once per release build.
- **MSVC older than 19.33** — doesn't support `/CETIBT`. The project's
  MSVC pin (14.44.35207, VS 2022 17.14) is well past this. Documented in
  `docs/PRODUCTION_COMPATIBILITY.md` and enforced by the stub build matrix.
- **MSVC lacks a user-visible `_endbr64()` intrinsic** — mitigated by
  isolating the two C-callback landing pads in `cet_wrappers.asm`; a future
  MSVC that exposes the intrinsic lets us collapse the shim back into the
  C file (just redefine `LETHE_ENDBR64()` in `stub_intrin.h`).
- **CET-IBT disabled process-wide via `SetProcessMitigationPolicy`** — a
  host application can disable CET-IBT on itself. Not our problem; we
  preserve the input's declaration faithfully.

### 1.7 Dependencies

- MSVC 19.33+ in the build matrix (satisfied by the current 14.44.35207 pin)
- MASM (bundled with Visual Studio C++ workload) — the stub already uses it
- No lifter dependency (CET-IBT is orthogonal to selected-fn virt)

### 1.8 ROI

**High.** CET-IBT is increasingly common on new release-mode consumer apps. **Shipped this session** — second-highest preservation gap after XFG, now closed.

---

## §2 Dynamic Value Relocation Table (DVRT) preservation

### 2.1 What it is

DVRT carries additional relocation entries beyond the standard
`.reloc` directory, used by Microsoft's retpoline mitigation and by
runtime-patchable code paths. When a binary is built with
`/GUARD:RETPOLINE`, the linker emits DVRT entries indicating
locations that need runtime patching based on CPU vulnerability
posture (Spectre v2 mitigations).

### 2.2 PE encoding

In `IMAGE_LOAD_CONFIG_DIRECTORY64`:

- `DynamicValueRelocTableOffset` — offset to the DVRT inside its section (u32 at load-config offset 224)
- `DynamicValueRelocTableSection` — 1-based section index containing the DVRT (u16 at load-config offset 228)
- `DynamicValueRelocTable` — the DVRT VA (u64 at load-config offset 192, legacy layout)

The DVRT itself begins with an 8-byte header:

```c
struct IMAGE_DYNAMIC_RELOCATION_TABLE {
    DWORD Version;    // 1 or 2 — known versions
    DWORD Size;       // bytes of entries that follow
};
```

Entries encode relocation symbol + target type (ret, jmp,
indirect) + address info; their body shape is version-dependent and
Lethe treats it as opaque.

### 2.3 Status (2026-11-03): **PRESERVED**

The DVRT preservation path landed this session. The envelope at a
known version is parsed, carried verbatim through the plan, and
re-emitted in its own `.lvdvrt` section with the three live
load-config fields pointing at it. The historical fail-closed
`unsupported.add("dynamic_value_relocations")` line in
`packer/pe_analyze.py` has been replaced by a strict parse into a
new `ParsedDVRT` carrier. Malformed envelopes (truncated header,
unknown version, section/legacy-form disagreement) still fail
closed at parse time — the preservation path only accepts shapes it
can round-trip losslessly.

### 2.4 Preservation path (as shipped)

#### 2.4.1 Parse the DVRT envelope

`packer/pe_analyze.py::_parse_dvrt` resolves the DVRT location
(section+offset form preferred; legacy VA fallback; both forms must
agree when both are populated), reads the 8-byte wrapper
`IMAGE_DYNAMIC_RELOCATION_TABLE { Version; Size }`, validates
`Version in {1, 2}` (unknown versions fail closed), and reads the
declared body. Returns a frozen
`pe_analyze.ParsedDVRT(blob, declared_version, declared_size,
source_section_offset, source_section_index, source_rva)`. The
`blob` is the verbatim header+body ready for pass-through emission.

#### 2.4.2 Carry through the plan

`ParsedLoadConfig.dvrt: Optional[ParsedDVRT]` was added. The
analyzer sets it when the input carries a DVRT and `None`
otherwise. `"dynamic_value_relocations"` was removed from the
`unsupported_features` emission; the strict parse at §2.4.1 handles
all rejection cases, so this field is no longer a planner blocker.

#### 2.4.3 Emit a dedicated section + patch live load-config fields

`packer/assemble.py` (the `cfg_plan.source_load_config_present`
branch): emits a `.lvdvrt` section at the current `layout_cursor`
BEFORE building the live load-config clone, computes the eventual
PE section index for it (1-based, equals `len(out_sections) + 1`
because sections are emitted at monotonically increasing RVAs and
`out_sections.sort(key=lambda s: s.rva)` is a stable no-op on an
already-sorted list), and threads both `dvrt_output_rva` and
`dvrt_output_section_index` into `build_live_load_config`.

`packer/cfg_preservation.build_live_load_config` writes the three
output load-config fields: `DynamicValueRelocTable` at offset 192
as a VA (`image_base + lvdvrt_rva`) with a relocation entry so ASLR
keeps it valid; `DynamicValueRelocTableOffset` at offset 224 as 0
(`.lvdvrt` starts at section base); `DynamicValueRelocTableSection`
at offset 228 as the 1-based output section index. The function
asserts the DVRT output params are present if the parsed
load-config carries DVRT and absent otherwise — mismatched calls
fail closed with a clear error.

#### 2.4.4 Preservation storage

The DVRT blob is emitted verbatim into `.lvdvrt`
(`IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`) at a
page-aligned RVA before `.lcfg`. Entry bodies are not
reinterpreted — the Windows loader walks them at module-map time
and the pack-time contract is bitwise identity of the envelope.

### 2.5 Code pointers (as shipped)

| Piece | File | Symbol / section |
|---|---|---|
| DVRT dataclass | `packer/pe_analyze.py` | `ParsedDVRT`, `_DVRT_KNOWN_VERSIONS` |
| DVRT parser | `packer/pe_analyze.py` | `_parse_dvrt` |
| Load-config carrier field | `packer/pe_analyze.py` | `ParsedLoadConfig.dvrt` |
| Removal of fail-closed marker | `packer/pe_analyze.py` | `_parse_load_config` (no `unsupported.add("dynamic_value_relocations")` emission) |
| Live-clone field emission | `packer/cfg_preservation.py` | `build_live_load_config` (offsets 192/224/228) |
| `.lvdvrt` section emission + section-index assignment | `packer/assemble.py` | the `cfg_plan.source_load_config_present` branch |
| Parser round-trip + rejection tests | `tests/test_mitigations.py` | `TestDvrtPreservation` |
| Output-emission tests | `tests/test_mitigations.py` | `TestDvrtOutputEmission` |
| Updated inventory tests (DVRT no longer unsupported) | `tests/test_load_config_inventory.py` | `test_dvrt_well_formed_envelope_is_preserved_not_unsupported`, `test_dvrt_unknown_version_fails_closed`, `test_chpe_remains_unsupported_while_xfg_slots_are_inventory` |

### 2.6 Test coverage (as shipped)

| Fixture | What it pins |
|---|---|
| `TestDvrtPreservation::test_parser_round_trips_v1_dvrt_byte_identical` | Version 1 envelope with body survives byte-identical through the parser; `source_rva` resolves correctly from the legacy VA form |
| `TestDvrtPreservation::test_parser_round_trips_v2_dvrt_byte_identical` | Version 2 envelope with full-byte-range body survives byte-identical |
| `TestDvrtPreservation::test_parser_resolves_section_plus_offset_form` | (section_index, offset) pair resolves to the same RVA as the legacy form |
| `TestDvrtPreservation::test_parser_zero_size_dvrt_header_is_well_formed` | Header-only (size=0) envelope is accepted, blob length == 8 |
| `TestDvrtPreservation::test_parser_rejects_unknown_version` | Unknown version (e.g. 99) raises `ValueError` at parse time |
| `TestDvrtPreservation::test_parser_rejects_truncated_body` | Declared size exceeding available bytes raises |
| `TestDvrtPreservation::test_parser_rejects_disagreeing_section_and_legacy_forms` | Section+offset and legacy VA resolving to different RVAs raises |
| `TestDvrtPreservation::test_no_dvrt_input_leaves_parsed_dvrt_as_none` | Zero-DVRT input → `dvrt is None`, no unsupported marker |
| `TestDvrtOutputEmission::test_live_load_config_writes_dvrt_va_at_offset_192` | Live clone carries output VA at 192; offset 224 is 0; offset 228 is the section index; VA field is relocation-tagged |
| `TestDvrtOutputEmission::test_live_load_config_requires_dvrt_output_params_when_dvrt_present` | DVRT-present load-config refuses to emit without `dvrt_output_rva` / `dvrt_output_section_index` |
| `TestDvrtOutputEmission::test_live_load_config_rejects_mismatched_dvrt_params` | No-DVRT load-config refuses when DVRT output params are supplied |
| `TestDvrtOutputEmission::test_no_dvrt_leaves_live_clone_fields_zero` | Backward-compat: no-DVRT input → fields 192/224/228 stay zero |

### 2.7 Risks (post-ship)

- **DVRT entry addresses are RVAs** — if the output image moves a
  section the DVRT points into, entries become stale. Lethe's
  packed outputs preserve input section RVAs via the normal
  section-graft layout, so this is a structural property of the
  packer. A follow-up pass should add an invariant check that
  walks DVRT entries (version-dependent format) and asserts each
  target RVA still falls inside an output section with the same
  offset. For now, the opaque pass-through is byte-identical and
  the field pointers are correct; entry-level reinterpretation can
  land independently.
- **Runtime patching semantics unknown to Lethe** — DVRT is applied
  by the Windows loader at module-map time (retpoline, importoptimization
  rewrites). The preservation contract is "the bytes the loader
  reads are the bytes the compiler wrote"; semantics are not
  Lethe's business.
- **Unknown-version envelopes fail closed** — intentional. A newer
  linker emitting DVRT v3 would trip `_parse_dvrt`'s version check;
  the fix is to bump `_DVRT_KNOWN_VERSIONS` after confirming the
  new envelope is bytewise forward-compatible (header unchanged,
  body extensions tolerated by older loaders) and that preservation
  remains a byte-identical operation.

### 2.8 Dependencies

- None. Independent of CET-IBT and lifter work.

### 2.9 ROI

**Medium → shipped.** Preserving DVRT lets a packed output ride
the Windows loader's Spectre v2 / importoptimization rewrites just
like the input would have. Without it, hardened MSVC releases
targeting retpoline-aware code paths would silently lose that
layer across the repack.

---

## §3 CodeIntegrity substructure preservation

### 3.1 What it is

The `IMAGE_LOAD_CONFIG_CODE_INTEGRITY` substructure inside the
load-config carries a signed catalog reference used by Windows
CodeIntegrity for page-hash verification. Common in system DLLs,
uncommon in consumer apps.

### 3.2 PE encoding

In `IMAGE_LOAD_CONFIG_DIRECTORY64`:

```c
struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY {
    uint16_t Flags;          // offset 148
    uint16_t Catalog;        // offset 150
    uint32_t CatalogOffset;  // offset 152
    uint32_t Reserved;       // offset 156
};
```

Occupies 12 bytes at load-config offsets 148..160.

### 3.3 Status (2026-11-03): **PRESERVED**

The CodeIntegrity substructure is preserved verbatim across the
repack. The historical fail-closed emission at `_parse_load_config`
(`unsupported.add("code_integrity")`) has been removed. The 12
bytes flow through byte-identical because
`cfg_preservation.build_live_load_config` initializes the output
`data` bytearray from `load_config.raw` and no `shadow` / `emit_table`
/ `write_va` write path in the function overlaps offsets 148..160
(the surrounding writers hit 128/136, 144 for GuardFlags, 160/168,
etc. — the CodeIntegrity window is deliberately untouched).

### 3.4 Preservation path (as shipped)

#### 3.4.1 Carrier field

`ParsedLoadConfig.code_integrity_block: bytes` was added
(`packer/pe_analyze.py`). It carries the raw 12 bytes when
`declared_size >= 160`; empty bytes otherwise. The pre-existing
truncation guard
(`if 148 < declared_size < 160: raise ValueError("malformed
load-config directory: declared size truncates CodeIntegrity")`)
stays — half-substructures remain a strict parse error.

#### 3.4.2 Verbatim pass-through

No new write path is needed in `build_live_load_config`: the
substructure's 12 bytes are already carried by the raw-copy
initialization and the function's existing write offsets (88, 112,
120, 128, 136, 144, 160, 168, 176, 184, 192, 224, 228, 256, 264,
272, 280, 288, 296, 304, 312) deliberately skip the 148..160
window. This invariant is pinned by
`TestCodeIntegrityPreservation::test_build_live_load_config_does_not_clobber_code_integrity_bytes`,
which plants a sentinel pattern (0xA0..0xAB) at those offsets and
asserts byte-exact survival.

#### 3.4.3 Removal of fail-closed marker

The `unsupported.add("code_integrity")` emission was removed from
`_parse_load_config`. The planner no longer rejects a load-config
on the strength of a nonzero CodeIntegrity substructure.

### 3.5 Code pointers (as shipped)

| Piece | File | Symbol / section |
|---|---|---|
| Carrier field | `packer/pe_analyze.py` | `ParsedLoadConfig.code_integrity_block` |
| Verbatim raw-copy initializer | `packer/cfg_preservation.py` | `build_live_load_config` opening `data = bytearray(load_config.raw)` |
| Truncation guard (unchanged) | `packer/pe_analyze.py` | the 148 < declared_size < 160 raise |
| Removal of fail-closed marker | `packer/pe_analyze.py` | `_parse_load_config` (no `unsupported.add("code_integrity")` emission) |
| Round-trip tests | `tests/test_mitigations.py` | `TestCodeIntegrityPreservation` |

### 3.6 Test coverage (as shipped)

| Fixture | What it pins |
|---|---|
| `TestCodeIntegrityPreservation::test_parser_surfaces_12_byte_block_verbatim` | Nonzero substructure appears byte-for-byte in `code_integrity_block` |
| `TestCodeIntegrityPreservation::test_parser_leaves_block_empty_when_declared_size_too_small` | Declared size < 160 → empty bytes, not synthetic zeros |
| `TestCodeIntegrityPreservation::test_parser_rejects_truncated_code_integrity` | Declared size in (148, 160) raises (half-substructure is malformed) |
| `TestCodeIntegrityPreservation::test_code_integrity_is_not_marked_unsupported` | Nonzero substructure must no longer be in `unsupported_features` |
| `TestCodeIntegrityPreservation::test_live_clone_preserves_12_bytes_byte_identical` | End-to-end: nonzero substructure round-trips through `build_live_load_config` |
| `TestCodeIntegrityPreservation::test_zero_code_integrity_in_zero_out` | Backward-compat: zero in → zero out |
| `TestCodeIntegrityPreservation::test_build_live_load_config_does_not_clobber_code_integrity_bytes` | Structural: sentinel bytes 0xA0..0xAB at offsets 148..160 survive verbatim — pins the "no write path touches this range" invariant |

### 3.7 Risks (post-ship)

- **Catalog reference is external** — the catalog file lives
  outside the PE on the target system. Lethe does not and need not
  touch it; the pointer-preservation above is sufficient.
- **Non-zero `Reserved` field in unusual inputs** — preserved
  verbatim by the raw-copy initializer; MS reserves the right to
  use the field later and the test suite already pins round-trip
  identity under arbitrary byte patterns.
- **New writer field at offset 148..160 could regress preservation
  silently** — the sentinel test above is the trip-wire. Anyone
  adding a `shadow` / `emit_table` / `write_va` call that happens
  to land in this window would fail that test on the next pytest.

### 3.8 Dependencies

- None.

### 3.9 ROI

**Low → shipped.** CodeIntegrity preservation is cheap (0 new
code paths; relies on raw-copy identity) and matches the
"preserve everything we can preserve correctly" discipline the
rest of the mitigation surface already follows.

---

## §4 Implementation order (historical)

Recommended sequence used — all three shipped in sequence:

1. **CET-IBT (High ROI)** — most common gap on new release binaries. Shipped first; includes the stub ENDBR64 audit which was a one-time hardening win for the stub itself.
2. **DVRT (Medium ROI)** — straightforward blob preservation; one new section (`.lvdvrt`), three load-config fields, strict version-gated parse. Shipped this round.
3. **CodeIntegrity (Low ROI)** — trivial 12-byte pass-through; relied on the raw-copy initializer already in `build_live_load_config`. Shipped this round alongside DVRT.

Each is independent — no dependency chain between them. All three
landed on `hardening/native` across two sessions.

---

## §5 Known MS-internal / deprecated mitigations

Keep **fail-closed** for the foreseeable future — not consumer-app shapes:

- **Return Flow Guard (RFG)** — deprecated by Microsoft
- **Hotpatch metadata** — MS-internal (Windows kernel + components)
- **Enclave configuration** — Intel SGX; vanishingly rare
- **UMA function pointers** — MS-internal
- **CHPE metadata** — ARM64EC hybrid; not an x64 consumer shape

Document these as deliberate refusals in `docs/LOADER_COVERAGE_AUDIT.md` so future reviewers don't "fix" them.

---

## §6 Cross-references

- `packer/cfg_preservation.py` — the XFG preservation precedent (template)
- `packer/pe_analyze.py` — `ParsedLoadConfig` + `SUPPORTED_EXTENDED_DLL_CHARACTERISTICS`
- `packer/assemble.py` — output IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS emission
- `stub/src/load_config_binding.c` — stub-side load-config emission
- `docs/LOADER_COVERAGE_AUDIT.md` — current coverage status
- `docs/PE_UNIVERSAL_READINESS.md` — §9 Load config and mitigations table
