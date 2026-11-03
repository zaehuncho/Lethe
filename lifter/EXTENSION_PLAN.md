# Extension Plan — Lifter ISA/Control-Flow Tracks

Scoped to the four requested tracks. Note: survey data (`BAIL_HEATMAP.md`)
shows exception-frame handling and cross-extent/indirect-call resolution
dominate real bails; the SIMD tracks below unlock far fewer functions on
`OrionNative.exe` (4 of 4,869) than their engineering cost suggests — see
recommendation.

## Track: `simd_sse2_scalar_fp` (movsd/movss/addsd/cvtsi2sd/etc.)
- **Estimate**: 2–3 eng-weeks.
- **VM/Daedalus prerequisites**: new XMM-scalar register/local slots; FP
  ALU ops (add/sub/mul/div/compare) with IEEE-754 semantics in the VM ISA.
- **Oracle (Unicorn) work**: enable FP register diffing in the existing
  Unicorn harness; add FP rounding-mode/flag edge-case corpora (NaN, denormals).
- **Risk**: medium — rounding-mode and flag (MXCSR) fidelity vs. native.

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
