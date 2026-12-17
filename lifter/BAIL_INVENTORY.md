# Bail Inventory — `lifter/x64_lifter.py`

One row per `LiftUnsupported` call site (line numbers as of `hardening/native`).

> **Stale since Cut 12 (lifter/README.md):** direct CALLs out of the extent and
> `call qword ptr [rip+disp]` no longer bail (native call-outs); `call reg`,
> `call [reg+disp]` and every JMP leaving the extent still do. New bails live in
> `_stack_transfer` / `_analyze_internal_calls` (untracked stack-pointer write,
> frame deeper than `GUEST_STACK_BYTES`, RSP above the entry RSP, unbalanced
> outer RET, misaligned native call, INT3 that is not call padding) and are only
> enforced under `strict_frame=True` (production). Line numbers below predate
> these changes. PUSH/POP/LEAVE also bail on every non-64-bit operand-size
> encoding (`_require_qword_stack_transfer`, both frame modes), and DIV/IDIV
> at every width on the encodings whose Windows #DE status does not follow
> from the divisor (`_divide_kernel_quirk`: AH/CH/DH/BH divisor, memory
> divisor without a base register, segment/REP/LOCK or redundant prefixes).

| Line | Mnemonic/pattern | Bucket |
|---|---|---|
| 182 | unsupported register | other |
| 242,245 | memory operand width (no scalar width / unsupported width) | other |
| 258,271,275,280,306 | mixed-width / non-reg-mem operand kind | other |
| 301 | LOCK-prefixed memory RMW | locked |
| 414,424,429,433,435,450 | push/pop/leave operand shape | other |
| 464,481,483 | movsx/movzx/movsxd width combos | other |
| 491–507 | setcc destination shape | other |
| 512 | cmovcc width | other |
| 526,530 | xchg memory/width mismatch | locked |
| 539 | bswap width | other |
| 656,735 | shift/rotate count not imm/CL | other |
| 892,919 | segment-overridden memory operand | other |
| 902,904,935,937 | base/index not supported 64-bit GPR | other |
| 958,964,966,973 | one-operand MUL width / LOCK | locked |
| 1060,1069 | imul width/operand count | other |
| 1144–1148 | **DIV/IDIV width == 64** | wide_div |
| 1251,1254,1256,1259,1272 | SHLD/SHRD mem dest, non-32/64 width, width mismatch | oversize_shld_shrd |
| 1394,1406,1428 | bit test width/index/mnemonic | other |
| 1472 | unrecognized Jcc condition | other |
| 1476,1843 | indirect/non-near branch | indirect_jmp |
| 1479,1846 | branch target outside lifted function | cross_extent_target |
| 1655,1661,1898 | RET imm16 cleanup / unclassified RET | other |
| 1663 | mnemonic not in dispatch (covers all SIMD/FP/x87 opcodes, CPUID, etc.) | simd_fp / x87 / other |
| 1822,1826,1829 | empty function / undecodable byte | other |
| 1848 | indirect call target (CALL variant of 1843) | indirect_call |
| 1872,1875,1879 | internal call-graph analysis bound / fallthrough / unreachable | recursive |
| 1886,1890 | internal call depth/topology violation | recursive |
| 1911,1918,1921 | unreachable/unsound RET role | other |

## Bucket rationale

- **simd_fp / x87**: `Mnemonic` dispatch at line 1663 is a closed `elif` chain over scalar-GPR ops only; no XMM/x87 register file, no SSE/x87 opcodes are decoded or have VM register slots.
- **indirect_call / indirect_jmp**: `_branch_target` (1474) only accepts `OpKind.NEAR_BRANCH64`; register/memory-indirect targets have no resolvable static destination, so no VM label can be emitted.
- **cross_extent_target**: branch/call targets must satisfy `base <= tgt < end` of the single lifted extent — the VM has no cross-function jump table.
- **exception_bearing**: not a direct `LiftUnsupported` here but gates upstream in `virtualization_report.py`/packer: functions with EHANDLER/UHANDLER/CHAININFO unwind data are rejected before lifting even starts (SEH frames aren't modeled).
- **locked**: LOCK-prefixed memory RMW/XCHG/MUL bail because the VM has no atomic memory primitive.
- **wide_div**: 64-bit DIV/IDIV needs #DE fault delivery through a VM/native-thunk contract that isn't implemented for 128-bit dividends.
- **oversize_shld_shrd**: SHLD/SHRD restricted to 32/64-bit register destinations; memory dest and 16-bit forms unmodeled.
- **recursive**: internal call-graph prover bounds call depth/topology to keep static analysis decidable; deep/irregular call graphs bail.

## Application corpus (`tests/sample/vm_app_corpus.c`, 2026-12-16)

A first-party program of 50 exported `app_*` functions shaped like code
publishers protect, built by MSVC 19.44 (VS 2022 17.14) with `/O2 /GS /MD`
(`/EHsc` for the C++ file) and a linker MAP. Checked by
`tests/test_native_virtualization_app_corpus.py`
(`LETHE_RUN_NATIVE_VM_CORPUS=1`): every function below that is packed gives
exactly the original's output, in both bytecode formats, over thousands of
inputs per function and three seeds. **No mis-lift was found.**

### Envelope summary

| Outcome | Functions |
|---|---|
| Selected by `lifter.selection` (`--only app_*`) and packed | 26 (25 functions and one `__except` filter funclet) |
| No `.pdata` (frameless leaf): not offered by the selector, but lifts and packs from an exact explicit extent | 17 |
| No `.pdata`, and cannot be packed even explicitly | 2 |
| Has `.pdata`, refused by the lifter or the exception policy | 6, plus the `__finally` funclet of a selected function |

Selected and packed (handler class in brackets): `app_apply_transfers`,
`app_base64_encode`, `app_bytecode_run` [GS], `app_compare_names`,
`app_day_number`, `app_evaluate` [GS], `app_find`, `app_guarded_sum`
[`__C_specific_handler`, `__finally`], `app_heap_roundtrip`, `app_hex_decode`,
`app_isqrt`, `app_license_derive`, `app_license_format_ok`,
`app_license_verify` [GS], `app_matrix3_multiply`, `app_normalize_name`,
`app_parse_status_line`, `app_rle_decode`, `app_rle_encode`,
`app_safe_read$filt$0`, `app_sort_accounts`, `app_tokenize`,
`app_tree_checksum` [GS], `app_utf8_count`, `app_wide_roundtrip` [GS],
`app_cpp_scoped` [`__CxxFrameHandler4`]. Together they cover native call-outs
to Win32 (`MultiByteToWideChar`, `CharUpperBuffW`, `HeapAlloc`,
`lstrcmpiA`, ...) and to CRT helpers, calls between virtualized functions,
in-VM faults unwinding through `__finally`, and C++ exceptions thrown through
a destructor-only frame.

### Refusals and the construct that causes each

| Function | Refused by | Blocker | Bucket |
|---|---|---|---|
| `app_fold` | lifter | `call r14`: a caller-supplied callback through a register | indirect_call |
| `app_cpp_shape_total` | lifter | `call qword ptr [rax+10h]`: a virtual call through the vtable | indirect_call |
| `app_qsort_accounts` | lifter | `/O2` vectorized a counting loop: `punpckldq` (first), `pcmpeqd`, `paddd` (packed SSE2 integer). Its other SSE (`movdqa`, `movdqu`, `movd`, `psrldq`, `punpcklqdq`, `andnps`, `xorps`) already lifts | simd_packed_int |
| `app_tree_height` | lifter | recursion: calls its own entry | recursive |
| `app_safe_read` | exception policy | `__except` handler resumes inside the function | exception_bearing |
| `app_cpp_catching` | exception policy | FH4 try-block map: `catch` resumes inside the function | exception_bearing |
| `app_guarded_sum$fin$0` | direct-control proof | the `__finally` funclet ends in a tail `jmp corpus_note`, and `corpus_note` is a frameless leaf with no RUNTIME_FUNCTION, so the tail-exit approval names no decoded range entry. Its parent `app_guarded_sum` is selected; the funclet stays native | cross_extent_target |
| `app_lerp_clamped` | no `.pdata`, then lifter | scalar single-precision arithmetic: `comiss` (first), `minss`, `subss`, `mulss`, `addss`. (`movss`/`xorps`/`movaps` already lift) | simd_fp (single) |
| `app_rms` | no `.pdata`, then extent | the inlined `sqrt`'s negative-input path tail-jumps to the CRT `sqrt` outside the function; the arithmetic itself (`cvtdq2pd`, `mulsd`, `addsd`, `divsd`, `ucomisd`, `sqrtsd`) lifts | cross_extent_target |

### Frameless leaves (no `.pdata`)

MSVC emits no RUNTIME_FUNCTION for a leaf that never moves RSP or saves a
register. Discovery can then only size it heuristically (straight-line code to
a plain RET within 64 bytes), and the selector never picks a heuristic
extent. In this corpus that excludes many of the hot loops a publisher would
most want protected:

* no extent at all (a branch before the first RET, or longer than 64 bytes):
  `app_adler32`, `app_binary_search`, `app_compare_accounts` (the `qsort`
  comparator), `app_crc32_bitwise`, `app_crc32_build_table`,
  `app_crc32_table`, `app_fnv1a64`, `app_gcd`, `app_gray_roundtrip`,
  `app_pack_rgb565a1`, `app_popcount64`, `app_rotate_mix`, `app_tree_insert`,
  `app_wildcard_match` (and `app_lerp_clamped`, `app_rms` above);
* heuristic extent only: `app_highest_bit`, `app_mix64`,
  `app_reverse_bits32`.

All 17 of these lift, and pack and run correctly as explicit
`--virtualize-function NAME:RVA:SIZE` specs, which the planner already accepts
for a function without a source record. The test derives each exact extent by
recursive descent from the export (every byte reachable code, INT3 after). A
publisher has no supported tool that produces those sizes today, so they are
outside the promoted envelope until discovery can prove a branching leaf's
extent the same way.

### Switch table in a chained fragment refuses the whole image

Build variant `-DAPP_CORPUS_SWITCH_TABLE` replaces the interpreter's range
tests with a dense `switch`. MSVC splits `app_bytecode_run` into a primary range and
CHAININFO fragments, with the `jmp reg` dispatch in one fragment and the
jump table at the end of another. `function_discovery._scan_direct_control`
and `direct_control_flow.decode_runtime_instructions` decode each
RUNTIME_FUNCTION record on its own (no `range_blobs`), so the table bytes are
"unexplained bytes" and the whole-image direct-control proof fails. Discovery
marks every candidate rejected, the selector selects nothing, and
`analyze_direct_control_flow` refuses even `app_find`, which the main build
packs. This fails closed, but one switch statement anywhere in an image turns
virtualization off for the whole image. The fix belongs in the lifter:
decode a function's chained fragments together, as the multi-range planner
already does. The test pins the current refusal so the fix shows up there.
