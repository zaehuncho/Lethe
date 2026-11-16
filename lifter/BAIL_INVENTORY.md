# Bail Inventory — `lifter/x64_lifter.py`

One row per `LiftUnsupported` call site (line numbers as of `hardening/native`).

> **Stale since Cut 12 (lifter/README.md):** direct CALLs out of the extent and
> `call qword ptr [rip+disp]` no longer bail (native call-outs); `call reg`,
> `call [reg+disp]` and every JMP leaving the extent still do. New bails live in
> `_stack_transfer` / `_analyze_internal_calls` (untracked stack-pointer write,
> frame deeper than `GUEST_STACK_BYTES`, RSP above the entry RSP, unbalanced
> outer RET, misaligned native call, INT3 that is not call padding) and are only
> enforced under `strict_frame=True` (production). Line numbers below predate
> these changes.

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
