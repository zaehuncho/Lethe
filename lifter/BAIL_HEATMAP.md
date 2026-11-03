# Bail Heatmap — `OrionNative.exe`

Source: `tools/virtualization_report.py --format json` over
`C:\Users\aaron\Desktop\NexusVision\native_orion\build\Release\OrionNative.exe`.
4,874 candidate functions total; 5 liftable, 4,869 rejected.

## Bail reasons ranked by function count

| Rank | Bucket | Functions blocked | % of rejections |
|---|---|---|---|
| 1 | exception_bearing (EHANDLER\|UHANDLER, UHANDLER, CHAININFO, EHANDLER) | 3,576 | 73.4% |
| 2 | cross_extent_target (call target outside lifted function) | 527 | 10.8% |
| 3 | indirect_call (indirect/non-near call) | 507 | 10.4% |
| 4 | other (branch target not an instruction boundary) | 170 | 3.5% |
| 5 | other (declared extent must end in plain RET) | 45 | 0.9% |
| 6 | indirect_jmp (indirect/non-near branch + 1 export-leaf jmp-qword) | 37 | 0.8% |
| 7 | simd_fp (movsd/movups/vmovd) | 4 | 0.1% |
| 8 | other (cpuid, gs-segment override, too-small-for-patch) | 3 | 0.1% |

x87, locked, wide_div, oversize_shld_shrd, recursive: 0 observed — none of the
surveyed functions reach those lifter-internal checks; they're dominated out
by the exception_bearing / cross_extent_target gates upstream.

## Top 10 individual bailing functions (by size)

| Function | Size (bytes) | Bail reason |
|---|---|---|
| sub_0006A4F0 | 54,137 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_001B6550 | 31,656 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_00022040 | 23,338 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_0007C7F0 | 18,071 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_00049720 | 13,793 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_00035BE0 | 10,105 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_00032550 | 9,267 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_0002E200 | 8,071 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_00020070 | 6,848 | exception_bearing (EHANDLER\|UHANDLER) |
| sub_000CFA60 | 6,613 | exception_bearing (EHANDLER\|UHANDLER) |

The largest bailing functions are uniformly C++ exception-frame bearers, not
SIMD/FP users — the biggest instruction-level bail (SIMD) only appears in
tiny leaf functions (movsd/movups/vmovd single instructions).

## What would unlock the most functions

1. **Exception/SEH-frame support** (model EHANDLER/UHANDLER/CHAININFO unwind
   data or accept functions whose handler is a no-op path) — unlocks ~3,576
   functions (73%), including all 10 largest bailing functions.
2. **Cross-extent/indirect-call resolution** (whole-program call graph instead
   of per-function extent, or a safe native-call escape) — unlocks 527 + 507
   = 1,034 functions (21%) combined.
3. **Instruction-boundary/extent-shape fixes** (branch target validation,
   RET-terminated extents) — 215 functions (4.4%), likely decoder/PDATA
   extent-accuracy bugs rather than ISA gaps.
4. **Indirect jmp resolution** — 37 functions (0.8%).
5. **SIMD/FP scalar support** — only 4 functions (0.1%) observed bailing on
   this binary; low yield here despite being the headline ISA gap.
