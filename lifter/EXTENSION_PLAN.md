# Extension Plan — Lifter ISA/Control-Flow Tracks

Scoped to the four requested tracks. Note: survey data (`BAIL_HEATMAP.md`)
shows exception-frame handling and cross-extent/indirect-call resolution
dominate real bails; the SIMD tracks below unlock far fewer functions on
`OrionNative.exe` (4 of 4,869) than their engineering cost suggests — see
recommendation.

## Track: `simd_sse2_scalar_fp` (movsd/movss/addsd/cvtsi2sd/etc.)
- **Status: scalar double landed** (lifter/README.md, Cut 14). `addsd subsd
  mulsd divsd maxsd minsd sqrtsd comisd ucomisd cvtsi2sd cvttsd2si` lift in
  their legacy `xmm, xmm` / `xmm, m64` forms through twelve VM opcodes
  (`0xC0..0xCB`). On the production target the liftable set went from 3,887
  to 4,103 of 4,328 candidates. The early estimate above this section ("4 of
  4,869") predates the call-out and exception work: once those landed,
  scalar-double arithmetic was the largest remaining first-blocker.
- **How the MXCSR risk was removed**: the VM does not model MXCSR. The
  shipping interpreter executes the host instruction under the thread's live
  MXCSR in one-instruction MASM leaves, and a build-time audit
  (`tools/stub_mxcsr_audit.py`) proves nothing else in the stub touches
  floating-point state. The reference VM uses an exact rational model held to
  a hardware recording; Unicorn is used only for what it can see (it sets no
  status flags and differs in three documented value corners).
- **Still open in this track**:
  - scalar single (`addss mulss comiss cvtss2sd cvtsi2ss ...`): the same
    design applies (one leaf and one model function per instruction, a 32-bit
    corpus); nothing in the production target blocks on it first except one
    `cvtss2sd`.
  - `cvtsd2si` (rounding conversion): not in the target; the model work is a
    small follow-on.
  - `movss`, `andps`/`andpd` (10 first-blockers), `xorps` with a memory
    operand (8), `unpcklpd`/`unpckhpd` (8), `sqrtpd` (1): data movement and
    packed forms, i.e. the start of the packed tracks below.
  - `ldmxcsr`/`stmxcsr`: refused by design. Lifting them needs a dedicated
    opcode that reads or writes the thread's MXCSR, plus an exemption in the
    stub audit.
  - Intel hardware, and stubs built with clang-cl or the obfuscating
    compiler, have not been measured.
  - A fault published at entry+1..entry+4 lands inside the tombstone's
    `E9 rel32` displacement bytes, which the unwinder may read as an epilogue.
    The planner now scans the placed bytes at every such PC
    (`virtualization_plan._audit_entry_patch`) and refuses a placement that
    reads as one; scalar-double RVAs go through the same check. What remains
    open is moving the thunk instead of refusing, and predicting the refusal
    at selection time.

## Track: `simd_sse2_packed_int` (movdqa, paddb/w/d, pcmpeq, pand/por, etc.)
- **Estimate**: 4–6 eng-weeks.
- **VM/Daedalus prerequisites**: 128-bit wide local/register slots (new VM
  value width or lane-split emulation over two 64-bit locals), lane-wise
  integer ops.
- **Oracle work**: per-lane equivalence checking in Unicorn harness;
  alignment-fault parity for unaligned `movdqa`.
- **Risk**: high — widest semantic gap from current 64-bit scalar VM; largest
  new-opcode surface.

## Track: `indirect_call_rip_disp` (call [rip+disp] / call qword ptr [reg+disp] resolvable at lift time, e.g. IAT/vtable thunks with provably static targets)
- **Estimate**: 1.5–2 eng-weeks.
- **VM/Daedalus prerequisites**: none new — reuses existing direct-call
  depth/topology prover, extended to resolve one level of static memory
  indirection (constant RIP-relative or module-relocation-relative loads).
- **Oracle work**: low — targets are still direct once resolved; add corpus
  of IAT-thunk and vtable-call patterns.
- **Risk**: low — this is the single highest-yield track per the heatmap
  (527+507 functions bail on exactly this class today).

## Track: `indirect_call_native_escape` (fully dynamic indirect call/jmp — unresolvable at lift time)
- **Estimate**: 3–4 eng-weeks.
- **VM/Daedalus prerequisites**: a VM opcode to exit the sandbox, marshal
  args/return per native ABI, call through the native bridge, and resume —
  larger trust-boundary and register-save surface than today's direct-call bridge.
- **Oracle work**: medium-high — must validate ABI marshaling across calling
  conventions and exception propagation through the escape.
- **Risk**: high — security-sensitive (sandbox escape path), broad ABI surface.

## Dependency DAG

```
indirect_call_rip_disp  ──┐
                          ├─> indirect_call_native_escape (shares ABI/bridge work)
simd_sse2_scalar_fp  ──> simd_sse2_packed_int (packed int reuses scalar FP's
                          register-slot infra)
```

`indirect_call_rip_disp` has no dependency on the SIMD tracks and is
independent of `indirect_call_native_escape` (can ship first and de-risk it).
