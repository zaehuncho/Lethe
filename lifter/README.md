# Lethe x64 → Daedalus lifter

Lifts selected x64 functions of a target binary into Daedalus VM bytecode, so the
packer can **virtualize the app's own functions** (not just the stub's hand-
authored programs). This is the hardest component of a virtualizing protector, so
it is built the safe way: a supported subset + a **hard bail-out** on anything
else + a **differential oracle** that proves every lift correct.

## Files
- `x64_lifter.py` — decode (iced-x86) → lift to Daedalus asm. `lift_function(code,
  base)` returns `.vasm` text or raises `LiftUnsupported`.
- `oracle.py` — `check(code, init, flags)`: run the x64 in **Unicorn** and the
  lifted bytecode in the **Daedalus reference interpreter**; the 16 GPRs, the
  requested flags, the memory region and all sixteen XMM registers must match,
  and the lifted program must HALT with 0, or it raises. `init_flags` seeds
  CF/PF/ZF/SF/OF in both engines (otherwise both start clear). `check_fault`
  requires the same #DE at the same instruction: the Windows status, GUEST_RIP
  and the state at the fault. A layout that maps guest memory over the
  reference VM's synthetic windows (0x10000, 0x20000) is refused. Nothing
  lands without this.
- `lift_verify.py` — **pack-time lift verification** (1.1): every function a
  pack virtualizes is run as original x64 (reference engine) and as lifted
  bytecode (reference VM) from the same deterministic generated states; any
  divergence refuses the pack. Also produces the per-function coverage report.
  See "Pack-time lift verification" below.
- `../tools/lift_verify.py` — the same verification without packing, for a
  list of functions (`--function NAME:RVA:SIZE`) or every liftable one
  (`--all-liftable`); exit 1 when one diverges.
- `win64_thunk.py` — deterministic MASM entry-shim generator and fixed code,
  relocation, and unwind constants.
- `virtualization_plan.py` — builder-only explicit-function compiler. It accepts
  `(name, RVA, size)` specs plus strict section bytes, rejects partial or
  ambiguous functions, and emits a deterministic no-write placement manifest.
- `function_discovery.py` — read-only pdata/export discovery, optional exact
  MSVC MAP binding, lift diagnostics, direct-reference coverage gaps, and
  deterministic JSON/starter manifests. Export-only leaf sizing is deliberately
  heuristic, capped, labelled, and never selected for production automatically.
- `../tools/virtualization_report.py` — CLI renderer for that report; it does
  not invoke the packer or mutate the inspected image.

## Fixed model (do NOT change without updating both sides)
- 16 GPRs → VM locals at offsets `0,8,…,120` (`REG_OFF`, order = `GPR_NAMES`).
- Flags `CF/PF/ZF/SF/OF` → locals `128/232/136/144/152`.
- Scratch `SA/SB/SR` → `160/168/176` (operand a, b, result for flag math).
- Internal-call depth uses local `240`, 32 shadow return VAs use `248..503`,
  and the loader-relocated image base uses local `504`.
- Interpreter facts the lifting relies on: `cmp_lt/gt/ge` are **unsigned**;
  `shr` is **logical**; `store64` pops `[addr, val]`; shift counts mask by 63.
- Sixteen XMM registers → locals `536..791`, two 64-bit lanes each.
- MXCSR is **not** a local: the thread's live MXCSR is the guest's (Cut 14).

## Coverage (proven by the oracle)
- **Cut 1** — `mov, add, sub, and, or, xor, cmp, test, inc, dec, neg, not,
  shl, shr, jmp, jcc, ret, nop`, 64-bit register + immediate.
- **Cut 2** — 32-bit register operands (`eax..r15d`); reads mask low-32, writes
  zero-extend the parent; flags at bit 31.
- **Cut 3** — `lea` (address arithmetic), `imul` (2/3-operand, with the
  128-bit-product CF/OF), `sar`, `rol`/`ror`, and shift/rotate by `CL`.
- **Cut 4** — **memory operands**: `mov` load/store (32/64-bit) and ALU/`imul`
  with a memory **source**, over `[base + index*scale + disp]`. Verified against
  Unicorn on registers, flags, **and a shared memory region**.
- **Cut 5** — low 8-bit (`AL/CL/DL/BL`, `SPL/BPL/SIL/DIL`, `R8B..R15B`) and
  16-bit (`AX..R15W`) register reads/writes; narrow writes preserve untouched
  parent bits while 32-bit writes still zero-extend. Adds `movzx`, `movsx`,
  64-bit-destination `movsxd`, non-parity `setcc`/`cmovcc`, register `xchg`,
  32/64-bit `bswap`, and exact `adc`/`sbb` CF/PF/ZF/SF/OF behavior. Scalar memory
  sources are supported where their decoded width exactly matches; `setcc`
  supports a byte memory destination, and memory `xchg` remains rejected.
- **Cut 6** — scalar memory destinations: immediate/register `mov` stores and
  ordinary non-LOCK `add/sub/xor/and/or/adc/sbb/cmp/test/inc/dec/neg/not`
  read-modify-write forms at 8/16/32/64 bits. Effective addresses are captured
  before source evaluation and the full register/flag/memory result is checked
  against Unicorn. `LOCK` and implicit-atomic memory `xchg` remain fail-closed.
- **Cut 7** — parity flag import/export and even-low-byte parity updates for
  arithmetic, logical, shift, compare, and test operations. This enables
  `jp`/`jnp`, `setp`/`setnp`, and `cmovp`/`cmovnp` with oracle coverage.
- **Cut 8** — Win64 stack-frame primitives: 64-bit register/immediate/memory
  `push`, register/memory `pop` (including architectural `pop rsp` ordering),
  and `leave`. The oracle can now map a caller stack region and compares both
  register and stack-memory effects. Only the 64-bit operand-size encodings
  are lifted, decided on `instr.code` (`PUSH_R64`, `PUSH_RM64`, `PUSHQ_IMM8`,
  `PUSHQ_IMM32`, `POP_R64`, `POP_RM64`, `LEAVEQ`): the 66-prefixed forms
  (`pushw imm`, `push/pop r/m16`, `leavew`) move RSP by 2 and fail closed in
  the emitters and in `_stack_transfer`, in both frame modes.
- **Cut 9** — direct near `call` targets wholly inside one selected extent.
  Context-sensitive analysis gives every plain `ret` exactly one role: internal
  VM return or top-level native-thunk return. CALL writes the ASLR-correct next
  RIP to the architectural stack and a 32-frame VM-local shadow; internal RET
  validates that slot, restores RSP, then uses the Daedalus return stack. Nested
  and early-return paths are checked against Unicorn and the native C runtime.
- **Cut 10** — one-operand unsigned `mul` and signed `imul` at 8/16/32/64
  bits, including register and scalar-memory sources. The implicit
  `AX`/`DX:AX`/`EDX:EAX`/`RDX:RAX` products, narrow parent preservation,
  32-bit zero-extension, and defined `CF`/`OF` results are differential-checked
  against Unicorn. The packed native corpus exercises both 64-bit forms.
- **Cut 11** — expanded scalar capabilities, RMW memory shifts, bit-tests, and bytecode compaction:
  - Sign-extension primitives: `cbw`, `cwde`, `cdqe`, `cwd`, `cdq`, `cqo` for accumulator and DX:AX / EDX:EAX / RDX:RAX pairs.
  - Narrow 8-bit and 16-bit shifts and rotates (`shl`, `shr`, `sar`, `rol`, `ror`) with immediate and `CL` shift counts.
  - 16-bit two- and three-operand `imul` with exact 16-bit product overflow calculation for `CF`/`OF`.
  - Memory destinations for shifts and rotates (RMW forms: `op [mem], imm` and `op [mem], cl`).
  - Bit-test family: `bt`, `bts`, `btr`, `btc` across 16/32/64-bit register and memory destinations, with immediate and register indices, calculating exact `CF` updates.
  - High-8 sub-registers: `ah`, `bh`, `ch`, `dh` reads, writes, and in-place arithmetic with architectural parent GPR preservation (bits 0..7 and 16..63 untouched).
  - Backward-liveness dead-flag elimination (`optimize_flags=True`): prunes dead flag-computation bytecode when overwritten before consumption, reducing bytecode size while maintaining strict differential parity.

- **Cut 12** — native call-outs and a proven guest stack frame:
  - **Guest stack reservation.** The lifted function's stack lives at its native
    addresses below the entry RSP. The common bridge now reserves
    `GUEST_STACK_BYTES` (0x800) there and keeps its own context, saved
    nonvolatiles and the interpreter strictly below; the guest may reuse the
    shim's 48 bytes (the bridge restores the shim's return slot before RET).
    Production lifting (`strict_frame=True`, used by `analyze_internal_calls`,
    the plan and discovery) tracks RSP/RBP offsets through every state and
    rejects untracked stack-pointer writes (`mov rsp, rax`, `and rsp, -16`,
    `pop rsp`, `sub rsp, reg`), frames deeper than the reservation, an RSP that
    rises above the entry RSP, and an outer RET on an unbalanced frame.
    *Before this cut the bridge frame sat directly below the entry RSP: any
    lifted frame deeper than ~40 bytes overwrote the shim return slot and the
    bridge's saved nonvolatiles (a six-push + 0x28 function crashed with
    0xC0000005 through the HEAD bridge).*
  - **Native calls.** `call rel32` out of the extent and `call qword ptr
    [rip+disp]` (IAT, CFG/XFG dispatch pointers, function-pointer globals) lift
    to `call_import <window_qwords>` (opcode 0xB0, previously reserved). The
    target is computed exactly as the CPU does (`image_base + rva`, or a load of
    the slot at call time), so CFG/XFG dispatch through
    `__guard_dispatch_icall_fptr` keeps RAX/R10 and its checks. The runtime
    (`stub/src/daedalus_x64_callout.asm`) copies the statically proven guest
    frame (home space + stack arguments, at least 32 bytes) into an aligned
    argument area below the interpreter, loads every guest GPR except RSP, the
    arithmetic flags and XMM0-XMM5, calls, then commits every GPR except RSP,
    the callee's flags, XMM0-XMM5 and every argument-area byte the callee
    changed. Its unwind data is a machine frame carrying the original return
    VA and the guest RSP, and the plan **retains the function's source
    RUNTIME_FUNCTION**, so an exception from a callee unwinds the bit-identical
    guest frame exactly as the original would. A misaligned native call, `call
    reg`, `call [reg+disp]` and unreachable native calls stay rejected.
  - **XMM0-XMM5 pass through the VM** (bridge capture/restore + context fields);
    before this cut the interpreter's own volatile XMM use could clobber a
    double argument or return value the function never touches.
  - **INT3 padding after a CALL** (MSVC's no-return padding) lifts to a fail-fast
    HALT and closes an extent; any other INT3 is rejected.
  - Oracle: `oracle.check_native_calls` runs the caller and callees natively in
    Unicorn and the bytecode with `UnicornCallout` (the reference model of the
    call-out); GPRs, flags, XMM0-XMM5, heap, slots and the guest stack must
    match except dead memory a native callee wrote below the call-time RSP.

- **Cut 13 (r2/vm): exception-bearing functions, Tier 1.**
  - **Frames are presented for faults inside the VM.** Before every guest
    instruction whose memory access can fault (`_may_fault`), the lift stores
    its RVA into local `GUEST_RIP` (512). The bridge's guarded inner frame has a
    language handler that, on the first pass, rewrites the presenter frame's
    unwind slots (8 nonvolatiles + machine frame) with the guest state, so the
    unwinder continues in the original function at the faulting instruction;
    on the unwind pass it wipes the VM. The call-out's handler wipes the VM
    when a callee's exception unwinds past it.
  - **`gs:[disp32]`** operands (TEB/TLS) address local `GS_BASE` (520), which the
    bridge fills with the TEB.
  - **Stack aliases**: registers holding stack addresses (`lea r11,[rsp+N] ...
    mov rsp, r11`, frame pointers) are tracked through the analysis; volatile
    aliases die across native calls.
  - **Dead code** (unreachable from the entry) lifts to a fail-fast HALT and no
    longer has to be liftable; a final `call; nop` closes an extent like INT3
    padding; alignment INT3 after a final RET/JMP is accepted.
  - **Handler-bearing functions** pass `lifter/exception_policy.py` (resume-free
    handlers only; EXCEPTION_FRAME_DESIGN.md §11.4). In production a
    RIP-relative operand pointing into the selected extent is rejected.
  - **Tail jumps.** A top-level `jmp rel` out of the extent or `jmp qword ptr
    [rip+slot]` (IAT tail call) with the frame torn down (proven RSP == entry
    RSP, no internal call active) lifts to: TAIL_TARGET (local 528) = target
    VA, then HALT 0. The bridge stores the target in the function's own home
    slot and returns status 2; the entry shim (now 56 bytes) does `add rsp,40`
    and `jmp qword ptr [rsp+8]`, the latter outside its RUNTIME_FUNCTION so it
    unwinds as a leaf. Production packing requires an approved edge for a
    direct tail exit whose target is a decoded runtime entry or a pdata-less
    forwarding stub (`jmp rel` chain or import thunk). Oracle:
    `oracle.check_function_exits`; native: call-out harness cases fg-fj and the
    packed EH corpus (`vm_tail`, `vm_tail_import`).

- **Cut 14 — SSE2 scalar double.**
  - **What lifts.** Legacy encodings only, `xmm, xmm` and `xmm, m64`:
    `addsd subsd mulsd divsd maxsd minsd sqrtsd comisd ucomisd`,
    `cvtsi2sd xmm, r/m32 | r/m64` and `cvttsd2si r32 | r64, xmm/m64`. Memory
    operands go through the same address path as every other lifted operand
    (GPR base/index, RSP, RIP- and EIP-relative, `gs:[disp32]`) and are read
    at exactly the operand's width, 4 bytes for `cvtsi2sd xmm, m32` and 8
    otherwise: an operand that ends where mapped memory ends does not fault
    (Unicorn and native tests place it there). Only the destination's low
    qword is written; bits 64..127 are preserved.
  - **Twelve VM opcodes** at canonical `0xC0..0xCB` (`f64add f64sub f64mul
    f64div f64max f64min f64sqrt f64comi f64ucomi i64tof64 f64toi32t
    f64toi64t`) work on 64-bit patterns in x86 operand order (deeper =
    destination, top = source). Order is architecturally visible: `addsd` and
    `mulsd` return the FIRST operand when both are NaN, `maxsd`/`minsd` the
    SECOND for a NaN or equal zeros. `cvtsi2sd` from 32 bits is exact, so it
    stays in integer ops and uses no opcode. The interpreter reads the
    operands in place, so each opcode group checks the stack depth itself; on
    a short stack the run fails before a slot is read, the host instruction
    runs or anything is written (`tests/test_lifter_native_fp_runtime.py`,
    in the plain, rolling and paged decoders).
  - **MXCSR is the thread's, not VM state.** The shipping interpreter runs the
    host CPU's own instruction in a one-instruction MASM leaf
    (`stub/src/daedalus_fp64.asm`) under the live MXCSR, and nothing in the
    bridge, interpreter or call-out reads or writes MXCSR. Rounding mode,
    DAZ/FTZ, NaN selection and the sticky status flags are therefore the
    CPU's by construction; a native callee that changes the rounding mode or
    raises flags affects later lifted code exactly as natively.
    `tools/stub_mxcsr_audit.py` proves the precondition on a built stub (no
    MXCSR write, no floating-point instruction outside the twelve leaves);
    run it on every stub that is promoted, including clang-cl and obfuscating
    compiler builds, which were not measured here. No lifted code may touch
    MXCSR directly, so `ldmxcsr stmxcsr fxsave fxrstor xsave xrstor` stay
    refused.
  - **Flags.** `comisd`/`ucomisd` set CF/PF/ZF from the opcode's result and
    clear SF/OF, honouring flag liveness; they kill all five flags for the
    liveness analysis. The opcode always runs, even with no live flag: it
    still raises into MXCSR. Nothing else here writes flags.
  - **Reference VM and oracle.** `daedalus/daedalus_fp.py` models the same
    instructions in exact rational arithmetic (four rounding modes, DAZ, FTZ,
    every status flag) and is held, case for case, to a recording made on a
    real CPU (`tests/vectors/fp64_hardware_v1.json`, 1,034,856 cases;
    `tests/test_fp64_hardware.py` re-runs the corpus on the CPU executing the
    suite). `oracle.check_fp` seeds both engines with an MXCSR and can pin the
    final one. **Unicorn is a partial witness**: it never sets an MXCSR status
    flag, does not raise SSE exceptions, and its values differ from hardware
    in exactly three corners, which `daedalus_fp.unicorn_divergence` names so
    that only that destination's low qword is excluded: FTZ flushing a tiny
    result, `maxsd`/`minsd` returning a denormal under DAZ, and
    add/sub/mul/div of two NaNs where the x87 rule picks the second. Unicorn
    also decodes redundant-prefix encodings (`66 F2 0F 58`) differently from
    a CPU; those are checked against the CPU itself.
  - **Unmasked SSE exceptions.** Every instruction that can raise `#XM`
    publishes its RVA first (`_publishes_guest_ip`), so the fault raised
    inside the leaf is presented as the original instruction: status code,
    both exception parameters, `ExceptionAddress`, RIP, every GPR,
    XMM0-XMM15 with pre-instruction values (operands are read, the opcode
    runs, then the destination is written) and `CONTEXT.MxCsr`, which needs
    no rewriting because it already is the guest's. A handler that masks the
    exception in the CONTEXT and continues gets the instruction retried.
    Proven field by field against native for #Z, #P, #I, #D, #O and #U in
    `tests/test_lifter_native_fp_runtime.py`. What is **not** exact, and why
    that is safe:
    - `CONTEXT.EFlags`: the bridge rebuilds CF/PF/ZF/SF/OF from flag locals
      the lifter stores only when a later instruction reads them, and AF is
      not modeled, so a flag that is dead at the faulting instruction shows an
      older value than native. No lifted code can read it, flags are
      undefined across an unwind, and a resumed fault is compared against the
      same locals. This is the existing contract for memory faults.
    - Vectored exception handlers run before any frame handler and see the
      interpreter's registers.
    - A handler that resumes at the same RIP with changed guest registers
      fails fast; one that resumes at a different RIP abandons the VM, so the
      "patch the result and skip the instruction" FP-trap pattern does not
      work and fails closed (the tombstoned range traps).
    - A handler that decodes the instruction at `ExceptionAddress` (MSVC
      `_fpieee_flt`) reads tombstone bytes, not the original instruction.
    - The reference VM refuses to run any f64 opcode with an exception
      unmasked; only the native tests cover those modes.
  - **Still refused**: scalar single (`addss` ...), packed FP, `cvtsd2si` and
    the other conversions, SSE `cmpsd`, `roundsd`, `andps`/`andpd`,
    `unpcklpd`/`unpckhpd`, `xorps` with a memory operand, and every VEX/EVEX
    form.
  - **Measured only on one AMD Zen 3.** The recording and every hardware
    comparison were made on that CPU. The suite re-runs the corpus on whatever
    CPU executes it and reports the first differing case, so an Intel machine
    that disagrees fails with a diagnosis.
  - **Coverage.** On the production target `function_discovery` went from
    3,887 to 4,103 liftable of 4,328 candidates (4,244 together with the
    return-site epilogue work), every liftable one still passing the
    direct-control proof. The next first-blockers behind this cut
    are `andps` (10), `xorps` with a memory operand (8), `unpcklpd` (6),
    64-bit `idiv` (5), `lock` (4) and `lzcnt` (4); the largest remaining
    class is not an instruction at all (141 functions whose native call
    returns into an epilogue).

- **Cut 15 — integer instructions with no short bytecode form.**
  - **Thirteen VM opcodes** at canonical `0xD0..0xDC`, appended after every
    existing table entry so no existing opcode changes its shuffled wire byte
    for a given seed: `udiv128 sdiv128 lzcnt64 cmpxchg8 cmpxchg16 cmpxchg32
    cmpxchg64 cpuid rep_stos8 rep_stos16 rep_stos32 rep_stos64 xgetbv`. None
    has inline operands; the rolling decoder accepts the block and the paged
    runtime fetches it with the full window. `daedalus/daedalus_intops.py` is
    the reference model; `daedalus_vm.c` implements the same contracts.
  - **64-bit DIV/IDIV** (register or memory divisor). A zero divisor raises
    `STATUS_INTEGER_DIVIDE_BY_ZERO` before the opcode runs; the opcode
    reports a quotient that does not fit (unsigned `RDX >= divisor`, signed
    outside the int64 range, including INT64_MIN / -1 and -2^127 / ±1) and
    the lifter raises `STATUS_INTEGER_OVERFLOW`. Neither commits a register.
    The interpreter runs the host DIV only after proving the quotient fits,
    so it can never take a #DE of its own. Flags are undefined and left
    unchanged. At every width, a DIV/IDIV whose native #DE status Windows
    derives from something other than the divisor stays native
    (`_divide_kernel_quirk`): the kernel decodes the divisor itself and reads
    SPL/BPL/SIL/DIL for an AH/CH/DH/BH divisor, reports every memory divisor
    without a base register as divide-by-zero, and misreads repeated
    REX/66/segment prefixes. Accepted are the canonical encodings only (no
    segment, REP or LOCK prefix; 66 and REX only where the operand needs
    them; a register or base-register divisor), for which the status is the
    true cause on every build.
  - **LZCNT** r16/r32/r64 from a register or memory: CF = source zero, ZF =
    result zero. **BSR r64**: the same opcode; a zero source leaves the
    destination unchanged (AMD documents it, Intel hardware does it for
    64-bit operands) and sets ZF. The undefined flags (OF/SF/PF, and CF for
    BSR) are left as they were; hardware differs (Zen 3 clears SF/PF after
    LZCNT, Unicorn derives them from the result) and compiled code never
    reads them. 16/32-bit BSR stayed refused here because vendors disagree on
    whether a zero source zero-extends the destination; Cut 16 runs the
    32-bit form as the host's own instruction. The interpreter
    counts with BSR, never the LZCNT instruction, so the result does not
    depend on whether the host has LZCNT (natively, a pre-LZCNT CPU would
    execute the encoding as BSR; the production code guards it with
    `__isa_available`).
  - **CMPXCHG** with a memory destination, LOCK or not, at every width, via
    `_InterlockedCompareExchange{8,16,,64}` (one locked cycle, which also
    writes back when the compare fails, as the CPU does). Flags are CMP
    accumulator, old. The accumulator is written only on failure, so a
    successful 32-bit CMPXCHG keeps RAX's upper half: measured on Zen 3 and
    pinned against the host CPU; Unicorn 2.1 zero-extends there, so the
    oracle tests keep that one case out of the Unicorn comparison. Register
    destinations and HLE-hinted forms stay refused.
  - **CPUID and XGETBV** execute on the host CPU (`__cpuidex`, `_xgetbv`) on
    the guest's own thread, so a virtualized `__isa_available` initializer
    sees the same CPU as the native one. XGETBV publishes its RVA: a #GP or
    #UD it raises is presented at the guest instruction. The reference VM
    takes a model for each; the oracle answers from Unicorn's CPU so both
    sides of the differential see one CPU.
  - **STOS and REP STOS** (byte/word/dword/qword, 64-bit addressing,
    DF = 0, which the Win64 ABI guarantees at entry and after every call;
    STD is never lifted). `rep_stos{w}` takes the addresses of the RDI and
    RCX locals and commits both after every element, so a fault part-way
    presents exactly the CPU's RCX/RDI and a handler that resumes retries the
    faulting element. The single form is a store and an RDI increment.
    String instructions publish their RVA explicitly (their ES:[RDI] operand
    is not an ordinary memory operand). REPNE, LOCK and the 32-bit address
    size are refused. A long REP STOS is one VM dispatch step.
  - **Tests.** `tests/test_lifter_div.py` (64-bit exact, memory divisor,
    both #DE kinds, a 600-case fuzz), `tests/test_lifter_int_opcodes.py`
    (oracle per instruction and fuzz, reference-VM opcode contracts, table
    consistency), `tests/test_lifter_native_int_runtime.py` (every form run
    natively and through the production interpreter on the host CPU,
    byte-identical), `tests/test_lifter_native_eh_runtime.py` (64-bit #DE of
    both kinds, a page fault part-way through REP STOSW and a faulting LOCK
    CMPXCHG presented field by field as natively),
    `tests/test_rolling_bytecode.py` (the block through the rolling codec).
  - **Coverage.** On the production target (`OrionNative.exe`, SHA-256
    `84328D70...9B69AE`) `function_discovery` goes from 4,269 to 4,286
    liftable of 4,328 candidates; all 17 functions of the bucket lift, every
    one passing the direct-control proof. Four of them also needed BSR (the
    pre-LZCNT fallback) and one XGETBV (the rest of `__isa_available`).
  - **Measured only on one AMD Zen 3.** Intel hardware has not been run;
    the native harness compares against whatever CPU executes it, so a
    disagreement there fails with the differing word.

- **Cut 16 — single precision, PTEST, 32-bit BSR and bit strings.**
  - **Three host-executed opcodes**, appended after Cut 15 so no existing
    opcode changes its wire byte for a seed: `f32tof64` (0xCC) and `f64tof32`
    (0xCD) are MASM leaves in `stub/src/daedalus_fp64.asm` around CVTSS2SD and
    CVTSD2SS, run under the live MXCSR like the other f64 leaves (and in the
    `stub_mxcsr_audit.py` allowlist); `bsr32` (0xDD) is a leaf in
    `daedalus_x64_callout.asm` that runs `bsr r32` with the register holding
    the old destination. Harnesses that do not link those files resolve all
    three to the fast-failing fallback.
  - **CVTSS2SD / CVTSD2SS / CVTPD2PS.** `daedalus_fp.cvtss2sd` and `cvtsd2ss`
    are exact models (float32 rounding with tininess after rounding, FTZ
    flushing exact tiny results too, DAZ, NaN payloads moved by 29 bits).
    Each matches the live CPU on every case of its own corpus in
    `tests/fp64_corpus.py`; the corpora sit outside `OPS`, so the recorded
    hardware fixture and its hash are unchanged. Unicorn does not apply FTZ
    to these conversions, so lifter tests compare with it only in modes
    without FTZ. CVTPD2PS converts both lanes before writing and zeroes bits
    64..127; like SQRTPD, an unmasked exception in the low lane is taken
    before the high lane sets its own status flags.
  - **PADDQ / PSUBQ / SQRTPD / MOVSS / PTEST** use integer VM operations and
    the existing f64sqrt. PTEST sets ZF and CF over 128 bits and clears
    OF/SF/PF; its memory source goes through the aligned load (#GP).
  - **BSR r32** runs the host's instruction on the full 64-bit register, so a
    zero source leaves whatever this CPU leaves. The reference VM takes a
    model (`oracle.unicorn_bsr32`); the native harness compares the
    interpreter with the CPU.
  - **BT/BTS/BTR/BTC m, r** (the bit-string form): the signed register
    offset selects the operand-size element at address + floor(offset / 8),
    aligned down to the operand size; CF is the old bit. The IP is always
    published, because the element can lie outside every stack window. The
    LOCK form still bails.
  - **Coverage.** On `OrionNative.exe` SHA-256 `93C7915E...783F69`, 4,301 of
    4,353 candidates lift (from 4,297); BAIL_HEATMAP.md round 9 lists the
    rest. The two largest remaining buckets, self-recursion (11) and
    `__chkstk` frames larger than the bridge's 4 KB guest window (7), are
    stack-layout decisions in the VM bridge, not lifter work.
- **Cut 17 — `__chkstk` frames and the large bridge entry.**
  - **Recognition.** `stack_probe_targets` returns the direct callees whose
    bytes are exactly `MSVC_CHKSTK_X64` (the CRT routine; it is position
    independent). The callers with image access (planner, discovery,
    selection) pass them as `stack_probe_rvas`. A CALL to one is accepted
    only as `mov eax, imm32; call __chkstk; sub rsp, rax`, contiguous, with
    neither the CALL nor the SUB a branch target or the entry; any other use
    bails.
  - **Lift.** The CALL lifts to a `nop`: the probe preserves every register
    and the SUB overwrites the flags it leaves. The stack analysis applies
    the immediate at the SUB. With a proven probe the frame may use up to
    `GUEST_STACK_BYTES_LARGE` (96 KB); `InternalCallAnalysis.guest_stack_bytes`
    says which reservation the function needs. Call-out windows from a deep
    frame are capped at `CALLOUT_WINDOW_MAX_QWORDS`.
  - **Bridge.** `daedalus_x64_thunk.asm` builds both entries from one macro.
    The large entry's validator commits its whole frame page by page before
    the entry writes below its RSP, so the guard page grows the stack in
    order. The shim bytes are unchanged; only the CALL target differs, and
    the planner and materializer pick the export from `guest_stack_bytes`.
  - **Coverage.** All 7 `__chkstk` functions on `OrionNative.exe` lift;
    4,308 of 4,353 (BAIL_HEATMAP.md round 10).

## Choosing what to virtualize

`tools/virtualization_select.py IN.exe --output sel.json --emit-args args.txt`
plans a selection for an unmanaged x64 EXE. The default ranking skips small
functions and one-call wrappers and respects the `--hot-list`.

| Choice | Selector options |
| --- | --- |
| Exact functions or name groups | Repeat `--only PATTERN`. Use a symbol name, a glob, or a hexadecimal RVA. |
| Executable PE sections | Repeat `--section PATTERN` with section names such as `.text`. |
| Linker modules | Supply `--map` from the same build and repeat `--module PATTERN`. The pattern matches the MSVC `Lib:Object` label case-insensitively, such as `*rules.obj`. |
| All eligible functions in scope | Use `--all-eligible` to consider small functions and wrappers. An explicit `--min-size` remains effective. |

Within each filter type, any pattern can match. A function must match every
filter type supplied. `--only` also considers small functions and wrappers.
`--exclude` wins within the scope. `--include` overrides the automatic size,
wrapper and hot-list filters within the scope.

`--target-functions-percent N` aims for a percentage of all discovered
functions in scope, including ineligible ones. `--target-code-percent N` uses
the sum of exact discovered native function lengths in scope. The function
report lists executable coverage gaps separately. A target rounds up to a
whole function or byte, and whole-function choices can take the achieved
coverage above the target. `--require-target` exits with status 1 on a
shortfall and writes the JSON report when requested. Use the exit status
before consuming an existing arguments file in automated builds.

`--limit` and `--max-bytecode` cap automatic selection.
`--max-generated-bytes BYTES` caps the planner's combined text and data
sizes, including explicitly included functions, before PE section alignment
and compression. To cap the finished file, pass `--max-output-bytes BYTES`
to `lethe.py`. That check runs before the packed file replaces the destination.

Pass the emitted arguments file to `lethe.py --selection-args args.txt`.
If the selector used `--map`, also pass `--selection-map` with that linker MAP.
The report and arguments file record SHA-256 hashes of the EXE and any MAP
used during selection. Lethe verifies those hashes before packing. Regenerate
the selection after rebuilding the EXE or if the arguments file has no hash
header.
Review the reported coverage gaps and record any exact
`--virtualization-gap` acknowledgements yourself. The pack command requires
the experimental virtualization opt-in and indirect-target acknowledgement.

The final set is validated by the production planner (`packer/virtualize.py`
configuration: DIR64, exception metadata, Tier-1 policy, lift) and the
whole-selection direct-control proof; anything rejected is dropped with its
reason. Output: the packer arguments (`--virtualize-function` and the exact
`--virtualization-tail-exit` approvals), per-function bytecode and sealed
envelope size, the planner's exact generated text/data size, the exclusions,
and the coverage gaps the owner still has to acknowledge with
`--virtualization-gap`. End-to-end proof:
`test_selection_tool_output_packs_and_matches_original` (the whole CRT-linked
corpus, CRT startup included, packed from the tool's arguments).

### Virtualization release roadmap

1. **Reduce bytes per selected function.** Prototype versioned compression before
   page sealing. Keep page authentication and reject invalid decoded sizes.
   Qualify the change on the same selected functions and compare final file
   size, startup, and warm VM calls.
2. **Expand proven native coverage.** Start with chained unwind ranges, then
   common SSE moves. Add differential and native regression fixtures and
   rerun scoped function and byte coverage on the same representative inputs.
3. **Qualify a release profile.** Run representative packed EXEs on the supported
   Windows matrix with the chosen coverage, size, and latency budgets.
   Document the supported compiler and function shapes before promoting the
   experimental profile.

Still **bails** (left native — correctness over coverage): indirect
(`call reg`, `call [reg]`), recursive, over-depth, or context-ambiguous
`call`/`ret` graphs; conditional jumps leaving the extent (chained
fragments) and tail jumps from inside an internal call; `ret imm16`;
64-bit `div`/`idiv`; LOCK/atomic memory forms; segment memory other than
`gs:[disp32]`; scalar-single and packed FP, SIMD other than the modeled XMM
moves, bitwise operations, qword unpacks and byte shifts, and x87; string ops; stack frames deeper than 0x800 bytes or
with dynamic RSP; handlers that can resume inside the function (catch,
`__except`); and CHAININFO fragments.

## Extending it (the fan-out contract)
To add an instruction:
1. Add a lifter branch in `_Lifter.lift()` and a helper if needed. Reuse
   `rd_reg/wr_reg`, `push_operand`, the `SA/SB/SR` scratch, and the `flags_*`
   emitters. Bail (`raise LiftUnsupported`) on any operand form you don't handle.
2. Add a directed `oracle.check(...)` test AND extend the fuzzer in
   `tests/test_lifter.py`. **A change is not done until the oracle passes** —
   especially flags. Flags are the #1 source of silent mis-lifts.
3. For undefined-flag cases (e.g. `shl` by n≠1 leaves OF undefined), restrict the
   test's `flags=(...)` to the defined ones. Seed the incoming flags with
   `init_flags=` (an instruction that must preserve a flag is untested from
   all-clear flags) and add the new shape to `tests/test_lifter_random_state.py`,
   which runs every family from random registers, flags, memory and image base.
   A flag-liveness change also needs `tests/test_lifter_flag_liveness.py`
   (random sequences, `optimize_flags` on and off).
4. For anything that computes under MXCSR use `oracle.check_fp` and take the
   expected MXCSR from hardware, not from Unicorn (Cut 14). A new opcode also
   needs its model in `daedalus_fp.py`, its cases in `tests/fp64_corpus.py`
   and a fresh recording made on real hardware.

## Next
The native VM exposes `daedalus_vm_exec_x64`, and `win64_thunk.py` emits a small
descriptor-selecting entry shim backed by `daedalus_x64_enter_common`. The bridge
captures the fixed 16-GPR + CF/PF/ZF/SF/OF frame, preserves the original entry RSP
for stack arguments, restores Win64 nonvolatiles, and has MASM unwind metadata.
The VM frame still exports CF/PF/ZF/SF/OF for lifted semantics, but physical Win64
return flags are ABI-volatile and are not restored by the legal
`add rsp,40; ret` epilogue. A nonzero VM HALT/status takes the generated
fail-fast path. Descriptor versions 3 (plain, 24 bytes) and 4 (paged, 40 bytes)
carry a separate loader-relocated image-base pointer. The bridge rejects a zero
base and imports it into VM local 504, so internal CALL return slots remain exact
after ASLR. Native calls use the dedicated `call_import` call-out (Cut 12), never
the legacy generic pointer-call opcode. The bridge's own unwind data is a
machine frame plus the eight nonvolatile slots, initialized to the caller's
state and rewritten with the guest state by the guarded frame's handler when a
fault occurs at a published guest instruction (Cut 13), so the unwinder never
trusts guest-owned stack slots it has not been handed. In a packed image the stub registers its grafted `.lpdata` table at
entry (`stub_main.c`), which is what makes the bridge, interpreter and call-out
frames unwindable at all. Each instruction addition remains oracle-gated.

The oracle models a writable memory region: `oracle.check(code, init, flags,
mem=<initial bytes>)` maps it in both Unicorn and the reference VM (via the
additive `RefVM(mem=..., mem_base=...)` param) and compares the final bytes.

## Runtime integration (build-time C, not in this Python reference)
The next packer interface is:

```python
manifest = compile_virtualization_manifest(
    specs,  # explicit FunctionSpec(name, rva, size) allowlist only
    SectionImage.from_parsed_sections(parsed.sections),
    generated_text_rva=reserved_vtext_rva,
    generated_data_rva=reserved_vdata_rva,
    rolling=False,
    # Production supplies a sealer that returns
    # (authenticated_DVPG_v1_envelope, expected_program_id).
    program_sealer=seal_with_pack_master_key,
    opcode_table=OpcodeTable.from_mapping(
        generated_stub_opcode_map,
        identity=stub_build_id,
    ),
    require_shuffled_opcodes=True,
    expected_opcode_mapping_sha256=stub_exports[
        "daedalus_opcode_mapping_sha256"
    ],
    source_dir64_relocations=tuple(
        SourceDir64Relocation(rva) for rva in parsed_dir64_target_rvas
    ),
    require_source_relocation_metadata=True,
    source_exception_metadata=SourceExceptionMetadata(
        table_rva=parsed_exception_directory_rva,
        records=tuple(parsed_runtime_functions),
    ),
    require_source_exception_metadata=True,
    runtime_common_rva=(
        stub_graft_delta + stub_export_rvas["daedalus_x64_enter_common"]
    ),
)
```

The stub exports `daedalus_x64_enter_common`, `daedalus_opcode_mapping_sha256`,
and `daedalus_handler_variant_sha256`; these survive stripping. Production
materialization requires both hashes, the authenticated-paging capability, and
the numeric post-graft common-entry RVA to match the exact fresh build. Missing
provenance is a hard error. Production emits only the version-2 descriptor:
trusted envelope size, relocated envelope pointer, and an expected 16-byte
program identity. The VM authenticates metadata once, validates record geometry
again on each page open, and decrypts only through an invocation-local one-page
cache. The packer consumes this
manifest transactionally: verify the opcode-map hash against the stub build and
every original-byte hash; copy each program, unwind
blob, descriptor, and fixed 40-byte `thunk_template` at the declared RVAs; fill
its zeroed `REL32`/`DIR64` holes, including the descriptor's program pointer and
image-base pointer (using the recorded numeric common RVA, never a
PDB or link-map symbol); merge/register the emitted `RUNTIME_FUNCTION`
records; add every declared CFG target; then apply each deterministic full-extent
`target_entry_patch` only after all validation succeeds. That replacement is an
`E9 rel32` entry followed by one-byte `INT3` tombstones at every remaining RVA,
so the original tail is scrubbed and an interior entry faults. A selected extent
under five bytes, a target-to-thunk displacement outside signed rel32 reach, or any
source DIR64 relocation target overlapping a selected extent is a hard bailout.
An explicit empty DIR64 metadata set is distinct from missing metadata. Rolling
containers and nonempty VM data regions are rejected for production-selected
functions; the raw program is never materialized beside its paged envelope.

The exception mutation plan is also all-or-nothing. Source AMD64
`RUNTIME_FUNCTION` records must arrive as an immutable tuple sorted by
`BeginAddress`, with non-overlapping code ranges and explicit unwind flags. A
record exactly matching a selected function is removed and replaced by the
generated thunk record, except for a function that can call out, fault inside
the VM, or carries a language handler: its source record is retained beside
the thunk record (the call-out's machine frame and the bridge's presented
fault frame point into it; the tombstoned range only ever executes its entry
JMP). EHANDLER/UHANDLER records are admitted only through the planner's
`source_policy` (production: `lifter/exception_policy.py`, Tier 1 = handlers
proven never to resume inside the function; see EXCEPTION_FRAME_DESIGN.md
§11.4). Partial overlaps and CHAININFO are rejected. Retained and generated records are merged
in address order into one deterministic table allocated inside the declared
generated-data reservation; each generated record and each function unwind plan
contains its final record RVA. The manifest carries the retained, removed,
generated, merged, and packed-table views so the materializer can replace the
exception directory without rediscovering policy.

Every external caller or branch must enter at the selected function's first
byte. An edge into any interior RVA could bypass the entry JMP and is therefore
outside this milestone's contract. The production transform remains explicit
selection only and has no partial-lift fallback; the separate discovery report's
bounded export-leaf heuristic is advisory and excluded from starter selection.
The materializer now merges unwind records and the loader registers the restored
exception table. Supported modern MSVC GuardCF inputs retain a live outer load
config, merged target tables/relocations, restored support slots, and runtime
target registration; unsupported load-config families fail closed. CET-specific
metadata remains future validation work. XFG-enabled inputs fail preflight when
selected-function virtualization would add a generated thunk GFID: the thunk
does not yet carry the source-compatible 8-byte function hash required by XFG.

## Dependencies (builder-side, test-only here)
`iced-x86` (decode), `unicorn` + `keystone` (oracle/tests). The tests
`importorskip` them, so the suite still runs where they're absent.

## Pack-time lift verification (`lift_verify.py`)

The oracle above proves the lifter on test snippets. `lift_verify.py` runs the
same differential at pack time on the functions a pack actually virtualizes,
so a mis-lift refuses the pack (`lift_verification_failed`, naming the
function, the generated state and the first difference) instead of shipping.
It runs whenever a pack has selected functions and the x64 reference engine
is installed (PackOptions `lift_verification="auto"`, the default). Packing
does not depend on that engine: without it the pack warns, packs the
functions unverified and the report says `ran: false` with the reason.
`--require-lift-verification` (`"required"`) refuses such a pack instead, and
a `v1_release` pack is always `"required"` and may not skip.
`--skip-lift-verification` (`"skip"`) is the explicit, warned opt-out. Whether
plain packs should require the engine too is an open licensing and product
decision.

- **Lift.** Each function is read and lifted exactly as
  `virtualization_plan._compile_one` does (strict frame, ranges, proven stack
  probes), then assembled with the canonical opcode table the reference VM
  decodes. The build's shuffled table and operand masks are a permutation and
  an encoding of that program, proven by the opcode-table and rolling tests.
- **States.** `generate_states` derives a seed from the function's RVA, ranges
  and bytes, and cycles through argument profiles: pointers into a populated
  arena, pointers into a zeroed arena, boundary integers, pointers to text,
  mixed values, random values, all-zero arguments. Each state also seeds
  random CF/PF/ZF/SF/OF and finite (never NaN) XMM values. Memory is the
  image at its preferred base, a 256 KiB stack with a populated caller frame,
  a 64 KiB arena, a TEB (`gs:`) and a return sentinel; anything else faults in
  both engines. Default: 14 states per function (`--lift-verification-states`).
- **Native calls** are a deterministic stub on both sides (RAX and XMM0 mixed
  from target, RCX/RDX/R8/R9 and the call-out window); the target, return VA
  and every one of those inputs must match for every call. Proven `__chkstk`
  calls are skipped on both sides.
- **Compared.** Completion kind (return, or tail jump with its target), all
  GPRs, flags, XMM0-XMM15, MXCSR control bits, the call sequence and every
  touched byte of image, stack, arena and TEB; or the same stop (#DE with
  its status at the same RVA, a memory fault at the same RVA, a trap that the
  lift presents as its fail-fast HALT, a call through a null pointer) AND the
  same call sequence and memory up to that stop. Registers and flags are not
  compared at a stop (a HALT commits none, and the lift elides dead register
  writes), so the call and memory checks are what make a faulting state
  evidence: a wrong call target or argument before a fault, or a no-return
  call with a wrong argument, still diverges. States that exceed the x64
  budget (50,000 instructions) or touch the reference VM's own
  0x10000/0x20000 windows are inconclusive: run, but not compared and never
  counted as agreement (`states.compared` counts the compared ones). A
  function none of whose states was compared is `unverified`, and the pack is
  refused for it (`lift_verification_inconclusive`) exactly as for a
  divergence.
- **Engine.** The x64 side is the `X64Reference` protocol; `UnicornReference`
  is the only implementation. Unicorn is GPL-2.0 and a development dependency
  only: it is imported lazily, never listed in `[project.dependencies]`, and
  without it the pack proceeds unverified (warned, recorded) unless it is
  `"required"`, which refuses it with `lift_verification_unavailable`. The backend applies the hardware rule where Unicorn
  differs and compiled code reaches it: successful 32-bit CMPXCHG keeps RAX's
  upper half, unaligned 16-byte legacy-SSE operands raise #GP, explicit
  memory operands at non-canonical addresses fault (Unicorn truncates to 48
  bits), and a CALL through a null pointer faults.
- **Report** (`lethe.lift-verification/1`, `render_text` for humans): per
  function what was lifted (instructions, blocks, bytecode size and hash,
  native/internal calls, tail exits, fault-publishing sites), how the states
  ended, instructions and blocks covered, every instruction form with whether a
  state exercised it, and `unexercised_classes`: forms the lifter accepted that
  no state reached, so the publisher knows exactly what the inputs did not
  test. The CLI prints it, puts it in `--json` output as `lift_verification`
  and writes it with `--lift-verification-report FILE` (JSON + `.txt`).
- **Limits.** Agreement on the generated states is evidence, not equivalence:
  paths guarded by values no profile produces (a magic constant, a global
  that is zero in the file) stay unverified and are listed as uncovered.
  Pointer-chasing code often faults early on generated data; those states
  still compare the fault, the calls and memory up to it, but not the
  registers, so the coverage report also counts the instructions covered by
  completing states alone (`instructions_covered_by_completed_states`). The native thunk, bridge and
  interpreter are not exercised here; the native corpus tests cover them.
