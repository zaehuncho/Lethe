# Lifter: exception-bearing function support (2026-11-03)

**Status:** design spec. Owner: the maintainer.

Per `lifter/BAIL_HEATMAP.md`, exception-bearing functions are **73.4% of
real-binary bails** on OrionNative.exe (3,576 of 4,869 rejected functions).
This is the single biggest lifter unlock. The track was out of the original
four-track scope in `lifter/EXTENSION_PLAN.md` but is flagged there as the
true largest lever; this document is the full design to add it.

Companion: `lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md` (second-highest track).

---

## §1 Scope

An "exception-bearing" function is one whose Windows x64 `UNWIND_INFO`
carries any of:

- `UNW_FLAG_EHANDLER` — the function has an exception handler
- `UNW_FLAG_UHANDLER` — the function participates in C++ unwinding
- `UNW_FLAG_CHAININFO` — the function's unwind continues at another entry

In practice this covers:

- Functions with `__try` / `__except` / `__finally` (SEH)
- Functions with C++ try/catch (`__CxxFrameHandler3`)
- Functions with destructors that run during unwind (`__GSHandlerCheck` / `__GSHandlerCheck_SEH` /`__CxxFrameHandler4`)
- Functions in chained unwind (optimizer-fragmented bodies)

Target: 73% of real-binary bails. Secondary target: Chained-unwind
functions (small — part of the same track).

---

## §2 Why it currently bails

`lifter/x64_lifter.py` rejects any function whose `UNWIND_INFO` flags
include EHANDLER/UHANDLER/CHAININFO:

```python
# lifter/x64_lifter.py (approximate — grep for UNW_FLAG checks)
if unwind_flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO):
    raise LiftUnsupported("exception-bearing function body")
```

Reasons:
- Daedalus VM has no fault model. VM instructions can't raise structured exceptions.
- VM has no notion of unwind info to replay through nested frames.
- Native-side exception dispatcher (`RtlDispatchException`) walks native frames; a VM-interpreted function has no native frame visible to it.

---

## §3 Approach: hybrid passthrough + VM fault model

Two tiers, each catching a subset:

### 3.1 Tier 1 — passthrough with preserved unwind info (fastest ship)

**Scope:** functions whose exception handling is *propagation only* —
the function doesn't catch, it propagates up to a caller. Includes:

- Functions with destructors in local objects (run during unwind)
- Functions that call something that may throw, with no catch
- `/EHsc` C++ bodies that just forward exceptions

Mechanism:

1. The generated thunk preserves the source function's full
   `UNWIND_INFO` + language-specific data. The thunk's own `.pdata`
   entry has an unwind info structure that:
   - Preserves the EHANDLER/UHANDLER/CHAININFO flags
   - Points its personality routine at a Lethe-provided shim
     (`__lethe_passthrough_handler`) that:
     - On a dispatch, calls the SOURCE function's personality routine
       (loaded from the preserved metadata)
     - Normalizes RSP/RIP to look like a native frame at the original
       entry point
2. The VM body itself is wrapped in a native try-frame via asm shim.
   If the VM raises a fault (via a VM opcode designed for this), the
   asm shim converts to a native `RaiseException` which the normal
   dispatcher handles.
3. Destructor-driven unwind: VM opcodes for cleanup actions
   (`vm_cleanup_push` / `vm_cleanup_pop`) register destructor-equivalents
   on a VM-side cleanup stack. On unwind, the shim replays this stack
   bottom-up before unwinding past the thunk.

This covers ~85% of exception-bearing bodies in typical consumer code.

### 3.2 Tier 2 — full VM fault model (longer tail)

**Scope:** functions that *catch* exceptions, where the VM body must
decide to continue, catch, or re-raise based on an exception's type /
value.

Mechanism:

1. New VM opcodes:

| Opcode | Mnemonic | Operands | Semantics |
|---|---|---|---|
| `0x90` | `fault_raise` | `exception_code: u32` | Raise a VM-level fault with the given code |
| `0x91` | `fault_raise_record` | `record_ptr: local` | Raise with a full `EXCEPTION_RECORD` from a VM local |
| `0x92` | `fault_begin_try` | `scope_id: u16` | Begin a try scope; subsequent faults checked against `scope_handlers[scope_id]` |
| `0x93` | `fault_end_try` | `scope_id: u16` | End try scope; faults propagate up |
| `0x94` | `fault_handler_dispatch` | `handler_table_ref: local` | Look up a handler for a given fault code; jump to its VM entry |
| `0x95` | `fault_continue` | — | Resume execution after a handled fault |
| `0x96` | `fault_rethrow` | — | Re-raise current fault |
| `0x97` | `cleanup_push` | `cleanup_fn_vm_entry: u16` | Register a destructor-equivalent in the VM cleanup stack |
| `0x98` | `cleanup_pop` | — | Pop and execute the top cleanup entry |
| `0x99` | `cleanup_pop_quiet` | — | Pop without executing (normal exit) |

2. The VM gains an exception state block per interpreter instance:

```c
typedef struct {
    uint32_t pending_fault_code;
    uint64_t pending_fault_record_offset;  // offset in VM data
    uint16_t active_scope_id;
    uint16_t cleanup_stack_depth;
    uint16_t cleanup_stack[VM_CLEANUP_MAX];
    uint32_t handler_table_offset;
} VmFaultState;
```

3. Scope handlers are compile-time constants, keyed by `scope_id`:

```c
typedef struct {
    uint32_t exception_code;    // or 0xFFFFFFFF for "any"
    uint32_t handler_vm_entry;  // VM bytecode offset
} VmScopeHandler;
```

4. On a native exception raised during VM execution (e.g. division by
zero, access violation), the VM's own fault handler translates to a
`fault_raise` with the equivalent code, then runs the scope dispatcher.

### 3.3 Which tier for which function

The lifter inspects source bytecode patterns:

- **No catch** (no filter-expression bodies, no `__except` scopes) → Tier 1 passthrough
- **Only destructors** (unwind-only cleanup) → Tier 1 passthrough with `cleanup_push`
- **Any catch block** → Tier 2 full fault model

Tier 1 is the P1 ship. Tier 2 is P2.

---

## §4 Required Daedalus VM extensions

### 4.1 Opcode count

**P1 (Tier 1 passthrough):** 3 new opcodes (`cleanup_push`,
`cleanup_pop`, `cleanup_pop_quiet`). Minimal VM change.

**P2 (Tier 2 full fault):** 10 new opcodes (listed in §3.2.1 above).

### 4.2 Interpreter changes

- Add `VmFaultState` to the per-interpreter context
- Add fault-propagation fast path in the main dispatch loop:
  if `pending_fault_code != 0` after any opcode, break to the scope
  dispatcher
- `fault_raise`-pseudocode:
  ```
  state.pending_fault_code = exception_code
  state.pending_fault_record_offset = <construct minimal record>
  goto fault_propagate
  ```
- `fault_propagate`:
  ```
  if state.active_scope_id has a handler for state.pending_fault_code:
      pc = handler.handler_vm_entry
      <keep pending_fault_code for handler to inspect>
  else:
      <run cleanup stack entries for current frame>
      <call native dispatcher via asm shim to propagate up>
  ```

### 4.3 Register/state ABI changes

- No new register bank
- Exception record / state lives in VM data section
- Caller's registers preserved per existing VM ABI (no change)

---

## §5 Oracle extension

The Unicorn differential oracle at `lifter/oracle.py` currently diffs
scalar GPR + FLAGS state. Exception-bearing functions need:

### 5.1 Native-side exception setup

Unicorn can emulate CPU-level exceptions (`#DE` div-by-zero, `#UD`
invalid opcode) but doesn't naturally dispatch through Windows SEH.
The oracle must:

1. Set up a mock vector table in emulated memory
2. On a Unicorn hook for `UC_HOOK_INTR`, synthesize an
   `EXCEPTION_RECORD` and consult the function's preserved
   `UNWIND_INFO` to determine the handler, dispatching into
   whichever VM scope corresponds
3. Compare: did the VM arrive at the same exception-handler
   bytecode offset as the native would've reached its handler?

### 5.2 Cleanup-order verification

For destructor-driven unwind:

1. Instrument the fixture C code's destructors with ordered side-effect
   markers (e.g. appending to a shared buffer)
2. Native execution produces one ordering
3. VM execution produces another
4. Oracle asserts byte-identical ordering

### 5.3 ULP / timing tolerance

Not applicable — exception dispatch is deterministic in both paths.
Compare equality.

### 5.4 Cost

New oracle code: ~800 LOC Python + a ~200-LOC asm/C shim for the
Unicorn-side mock dispatcher.

---

## §6 Test corpus

### 6.1 P1 (Tier 1 passthrough) fixtures

```c
// corpus/eh/eh_propagate.c
void inner(void) {
    throw 42;
}

int outer(void) {
    try {
        inner();
    } catch (...) {
        return 1;
    }
    return 0;
}
// Virtualize `inner`; `outer` runs native. The thunk for `inner` must
// propagate the exception correctly to `outer`'s native try/catch.
```

```c
// corpus/eh/eh_destructor.c
struct Guard { ~Guard() { log("destroyed"); } };

void inner(void) {
    Guard g;
    throw 42;  // g's destructor runs during unwind
}
// Virtualize `inner`; destructor side-effect must still occur.
```

```c
// corpus/eh/eh_seh_filter.c
int outer(void) {
    int result = 0;
    __try {
        volatile int* p = 0;
        *p = 5;  // AV
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result = 1;
    }
    return result;
}
// Virtualize `outer`; AV must dispatch through VM to filter + handler.
// This is Tier 2 — only landed when the full fault model is live.
```

### 6.2 P2 (Tier 2 full fault) fixtures

- Nested try/catch (3 levels)
- Try with filter expression (not just a bare handler)
- Rethrow mid-handler
- C++ exception with virtual destructor
- Mixed C++ + SEH in same function
- `__finally` block

### 6.3 Fixture structure

Each fixture compiles with `/EHsc /GS /guard:cf`, generates both a
native and virtualized version, runs both, asserts identical:

- Return value
- Stdout
- Observable side effects (log buffer order)

Fixtures live under `lifter/tests/corpus/eh/`. Driver harness:
`tests/test_lifter_eh_corpus.py`.

---

## §7 Cost estimate

| Phase | Scope | Engineer-weeks |
|---|---|---|
| **P0** | Design review + VM ABI reserved opcode space | 0.25 |
| **P1** | Tier 1 passthrough: 3 opcodes + asm shim + oracle v1 + 5 fixtures | 2.0 |
| **P2** | Tier 2 full fault model: 10 opcodes + VM state + oracle v2 + 15 fixtures | 3.5 |
| **P3** | Chained-unwind support (UNW_FLAG_CHAININFO) | 1.0 |
| **Total** | | **6.75 weeks** |

Compare to the heatmap: 73% of real-binary bails unlocked, 1,034 of 4,869 functions move to supported.

---

## §8 Rollout phases

| Phase | Scope | Gate |
|---|---|---|
| **P0** | Reserve opcode space (`0x90`-`0x99`) in `daedalus_asm.py`; add VmFaultState struct scaffolding; no interpreter logic yet | VM round-trip tests still green |
| **P1 (Tier 1)** | 3 opcodes, asm shim, passthrough handler, 5-fixture corpus, oracle v1 | Oracle green on all P1 fixtures; existing lifter corpus still green |
| **P2 (Tier 2)** | 10 opcodes, full fault model, 15-fixture corpus, oracle v2 | Oracle green on P1 + P2; `virtualization_report.py` on OrionNative shows exception_bearing bucket shrinks to < 5% |
| **P3** | Chained-unwind (UNW_FLAG_CHAININFO) + edge cases | All lifter bail buckets < 1% except documented perma-bails (x87) |

---

## §9 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Personality routine shim mis-translates frame state → crash during unwind | HIGH | Extensive fixture coverage before promotion; dogfood on OrionNative for 2 weeks |
| VM fault state leaks between interpreter invocations | MEDIUM | VmFaultState is per-invocation stack-allocated, not static |
| Oracle doesn't catch divergence in cleanup ordering | MEDIUM | Explicit side-effect-buffer assertions in each cleanup fixture |
| XFG + exception-bearing interact (XFG hash on an unwind thunk) | LOW | XFG preservation already shipped; test the combined fixture explicitly |
| Chained-unwind fragments produced by optimizer bypass handler mapping | LOW | P3 phase; separate workstream |

---

## §10 Dependencies

- **Daedalus VM:** opcode space + VmFaultState (P0)
- **Oracle:** mock dispatcher + cleanup-order diff (P1 side)
- **Lifter:** classification logic (Tier 1 vs Tier 2) + bytecode emission
- **Stub:** `__lethe_passthrough_handler` C symbol + asm shim
- **Fixture infra:** `/EHsc /GS /guard:cf` build recipe in test harness
- **No external dependencies** — all first-party

---

## §11 Open questions

1. **C++ exception ABI version** — `__CxxFrameHandler3` vs `__CxxFrameHandler4`
   produce different preserved metadata layouts. MSVC 19.33+ emits
   handler4 by default. Does the lifter detect + handle both, or require
   a specific MSVC version? Likely detect + support both; add compat
   matrix.
2. **Interaction with `/GS` buffer security checks** — `__GSHandlerCheck`
   wraps the user's own handler. Does the passthrough shim need to be
   aware of this wrapper, or does carrying the preserved personality
   routine cover it transparently? Likely transparent, but verify with
   a `/GS`-enabled fixture.
3. **Fiber-local-storage interaction** — SEH frames reference FLS slots.
   Does virtualization need to preserve any FLS state across the
   thunk? Unknown; test with a fiber fixture.
4. **Perf cost of passthrough shim** — on every exception dispatch, the
   shim introduces one extra frame + one extra personality routine call.
   Measure in P1; document.
5. **Can we lift `__finally` into Tier 1?** `__finally` always runs, regardless of whether an exception is raised. Looks like a `cleanup_push` + always-pop at function exit. Yes, likely in Tier 1.

---

## §11.1 P0 scaffolding landed (2026-11-03)

Status: **P0 done** per §8's gate ("Reserve opcode space (`0x90`-`0x99`) ...
no interpreter logic yet; VM round-trip tests still green"). Code pointers
for the Tier-2 implementation agent:

| Piece | Location |
|---|---|
| Opcode space reserved (mnemonic -> wire byte) | `daedalus/daedalus_asm.py:OPCODES` (0x90-0x99 block, end of dict) |
| Opcode space reserved (wire byte -> mnemonic), decoder mirror | `daedalus/daedalus_disasm.py:OPCODE_TABLE` (0x90-0x99 block, end of dict) |
| C enum reservation (not dispatched; `default:` in `daedalus_vm.c` still handles these bytes unchanged) | `stub/src/daedalus_vm.h:VvmOpcode` (`DVM_FAULT_RAISE` .. `DVM_CLEANUP_POP_QUIET`) |
| C `DaedalusVM` struct extension-point note (no field added this pass) | `stub/src/daedalus_vm.h` (comment immediately above `typedef struct DaedalusVM`) |
| Canonical list of the 10 reserved opcodes + spec-row comments | `lifter/exception_frame.py:TIER2_EXCEPTION_OPCODES` |
| Dispatch-table stub (mnemonic -> `NotImplementedError` callable) | `lifter/exception_frame.py:TIER2_EXCEPTION_DISPATCH`, built by `lifter/exception_frame.py:_make_stub` |
| P1/Tier-1-only subset marker | `lifter/exception_frame.py:TIER1_CLEANUP_OPCODES` |
| `VmFaultState` struct (Python mirror of §3.2/§4.2's C sketch) | `lifter/exception_frame.py:VmFaultState` (fields, defaults, `pack`/`from_bytes`) |
| `VM_CLEANUP_MAX` placeholder constant (16; not corpus-derived, revisit at Tier-2 time) | `lifter/exception_frame.py:VM_CLEANUP_MAX` |
| Oracle mock dispatcher scaffolding (§5.1) | `lifter/oracle.py:_mock_exception_dispatch` |
| Oracle cleanup-order diff scaffolding (§5.2) | `lifter/oracle.py:_mock_cleanup_order_diff` |
| P0 scaffolding test corpus | `tests/test_lifter_exceptions.py` |

Note on opcode count: §4.1 describes "3 P1 + 10 P2" opcodes, but the §3.2
opcode table itself lists exactly **10 distinct mnemonics** -- the 3 P1
(Tier 1) opcodes (`cleanup_push`, `cleanup_pop`, `cleanup_pop_quiet`) are
reused unchanged by Tier 2, not additional to the 10. All 10 are reserved
at `0x90`-`0x99`; there is no collision with the existing `0x00`-`0x37`
range, so no alternate range was needed.

Not done in P0 (left for P1/P2 per §8): asm shim, passthrough handler,
interpreter dispatch logic (fault-propagation fast path, scope dispatcher),
C-side `VmFaultState`/`VmScopeHandler` struct definitions, fixture corpus,
and wiring the oracle mocks into `check`/`check_function`/`check_fault`.

---

## §11.2 Tier-1 cleanup opcodes landed (2026-11-03)

Status: **3 of 3 Tier-1 (SS3.1) cleanup opcodes live** with real
state-manipulation semantics on both the Python and C sides. The 7 P2
fault opcodes remain `NotImplementedError` stubs for the next round.

Code pointers for the P1 Tier-1 passthrough agent (asm shim + lifter
emission) + the Tier-2 agent:

| Piece | Location |
|---|---|
| Python dispatch (live callables) | `lifter/exception_frame.py:TIER1_CLEANUP_DISPATCH` |
| Python `cleanup_push` | `lifter/exception_frame.py:cleanup_push` |
| Python `cleanup_pop` (takes optional `on_cleanup` callback) | `lifter/exception_frame.py:cleanup_pop` |
| Python `cleanup_pop_quiet` | `lifter/exception_frame.py:cleanup_pop_quiet` |
| Python overflow / underflow exception types | `lifter/exception_frame.py:CleanupStackOverflow` / `CleanupStackUnderflow` |
| C-side VM state fields (zeroed by `dvm_state_wipe`) | `stub/src/daedalus_vm.h:DaedalusVM.cleanup_stack` / `cleanup_stack_depth` / `cleanup_pop_count` |
| C-side `DVM_CLEANUP_MAX` definition (= 32) | `stub/src/daedalus_vm.h` (comment-adjacent `#define DVM_CLEANUP_MAX`) |
| C-side `DVM_CLEANUP_PUSH` dispatch (0xA7) | `stub/src/daedalus_vm.c` case `DVM_CLEANUP_PUSH` |
| C-side `DVM_CLEANUP_POP` dispatch (0xA8) | `stub/src/daedalus_vm.c` case `DVM_CLEANUP_POP` -- increments `cleanup_pop_count` |
| C-side `DVM_CLEANUP_POP_QUIET` dispatch (0xA9) | `stub/src/daedalus_vm.c` case `DVM_CLEANUP_POP_QUIET` -- does NOT increment counter |
| Oracle: real cleanup-order diff | `lifter/oracle.py:_check_cleanup_order_matches_native` -- returns first-divergence `(i, native, vm)` or `("length", nlen, vlen)` |
| Oracle: backward-compat alias | `lifter/oracle.py:_mock_cleanup_order_diff` -- thin wrapper, delegates |
| Tier-1 behavior tests (push, pop, pop_quiet, overflow, underflow, LIFO roundtrip, mixed pop_quiet+pop, u16 bounds, oracle diff) | `tests/test_lifter_exceptions.py` -- 14 behavior tests + updated dispatch-table tests |

### §11.2.1 Observable-side-effect convention

The Python-side callback (`on_cleanup`) and the C-side counter
(`cleanup_pop_count`) carry the same semantic: `cleanup_pop` fires the
destructor equivalent, `cleanup_pop_quiet` does not. The actual
destructor invocation (CALL into the recorded cleanup bytecode) lives in
the Tier-1 asm shim per §3.1 point 3 and is wired at the Tier-1 lifter
emission phase; this layer tracks what the shim needs to replay without
coupling to the shim's calling convention.

### §11.2.2 VM_CLEANUP_MAX resolved

Final value: **32** (both `lifter/exception_frame.py:VM_CLEANUP_MAX` and
`stub/src/daedalus_vm.h:DVM_CLEANUP_MAX`).

Rationale: MSVC's `_C_EH_MAX_NESTING` ceiling is 65 535 (theoretical).
Observed real-world nesting on consumer code peaks at ~6–8 nested
`__try` / `catch` bodies; templated RAII generators occasionally reach
10–12 at compiler-emitted unwind sites. 32 gives ~4× empirical headroom
and keeps the C-side cleanup stack to 64 bytes (`uint16_t * 32` — one
cache-line pair), cheap to zero on every VM entry via `dvm_state_wipe`.
If a later corpus survey of real-binary unwind-site nesting shows a true
max > 24, revisit; the overflow path raises cleanly either way
(`CleanupStackOverflow` / `-1` return).

### §11.2.3 Resolved by §11.2.4 (Tier-2 P1 landing)

The items previously listed here (7 fault-opcode behaviors, C-side
`VmFaultState` struct) are **done** — see §11.2.4 below.

Items still deferred to the next round:

- **Tier-1 / Tier-2 lifter emission.** Classification of exception-bearing
  functions (`__try` / `__except` / destructor sites) and bytecode
  generation into the new opcodes. The lifter still bails at
  `x64_lifter.py`'s UNW_FLAG check.
- **`__lethe_passthrough_handler` asm shim.** Native→VM fault handoff on
  `#DE`, `#UD`, AV. Required to translate CPU-level faults into
  `fault_raise` opcode sequences.
- **Oracle wiring into `check` / `check_function` / `check_fault` live
  paths.** `_check_exception_dispatch_matches_native` and
  `_check_cleanup_order_matches_native` are production-ready; the live
  entry points do not yet route through them.
- **Handler-table data-section emission.** The C-side dispatch walks a
  (code, entry) table stored in `vm->locals`; the lifter needs to emit
  these tables alongside the bytecode. Format pinned by
  `stub/src/daedalus_vm.c:case DVM_FAULT_HANDLER_DISPATCH`.

---

## §11.2.4 Tier-2 P1 fault opcodes landed (2026-11-03)

Status: **All 7 Tier-2 fault opcodes have live Python + C dispatch.** The
`TIER2_EXCEPTION_DISPATCH` dict is now retained empty for backward
compatibility; real callables live in `TIER2_FAULT_DISPATCH`.

Code pointers for the Tier-1 passthrough + lifter-emission agents:

| Piece | Location |
|---|---|
| Python dispatch (live callables) | `lifter/exception_frame.py:TIER2_FAULT_DISPATCH` |
| Python `fault_raise` | `lifter/exception_frame.py:fault_raise` |
| Python `fault_raise_record` | `lifter/exception_frame.py:fault_raise_record` |
| Python `fault_begin_try` | `lifter/exception_frame.py:fault_begin_try` |
| Python `fault_end_try` | `lifter/exception_frame.py:fault_end_try` |
| Python `fault_handler_dispatch` | `lifter/exception_frame.py:fault_handler_dispatch` |
| Python `fault_continue` | `lifter/exception_frame.py:fault_continue` |
| Python `fault_rethrow` | `lifter/exception_frame.py:fault_rethrow` |
| Python scope-stack overflow / underflow / mismatch / no-fault | `lifter/exception_frame.py:ScopeStackOverflow` / `ScopeStackUnderflow` / `ScopeIdMismatch` / `NoFaultPending` |
| Python `HANDLER_ANY` wildcard constant | `lifter/exception_frame.py:HANDLER_ANY` |
| Python `VM_SCOPE_STACK_MAX = 32` | `lifter/exception_frame.py:VM_SCOPE_STACK_MAX` |
| `VmFaultState` scope_stack / scope_stack_depth fields | `lifter/exception_frame.py:VmFaultState` (dataclass) |
| C-side VM state fields | `stub/src/daedalus_vm.h:DaedalusVM.pending_fault_code` / `pending_fault_record_offset` / `active_scope_id` / `scope_stack` / `scope_stack_depth` / `handler_table_offset` / `fault_raise_count` / `fault_continue_count` |
| C-side `DVM_SCOPE_STACK_MAX` = 32 | `stub/src/daedalus_vm.h` (`#define DVM_SCOPE_STACK_MAX`) |
| C-side `DVM_HANDLER_TABLE_SENTINEL` / `DVM_HANDLER_ANY` | `stub/src/daedalus_vm.h` |
| C-side `DVM_FAULT_RAISE` dispatch (0xA0) | `stub/src/daedalus_vm.c:case DVM_FAULT_RAISE` — bumps `fault_raise_count` |
| C-side `DVM_FAULT_RAISE_RECORD` dispatch (0xA1) | `stub/src/daedalus_vm.c:case DVM_FAULT_RAISE_RECORD` — reads ExceptionCode from `vm->locals[record_offset]` |
| C-side `DVM_FAULT_BEGIN_TRY` dispatch (0xA2) | `stub/src/daedalus_vm.c:case DVM_FAULT_BEGIN_TRY` |
| C-side `DVM_FAULT_END_TRY` dispatch (0xA3) | `stub/src/daedalus_vm.c:case DVM_FAULT_END_TRY` — enforces scope_id balance |
| C-side `DVM_FAULT_HANDLER_DISPATCH` dispatch (0xA4) | `stub/src/daedalus_vm.c:case DVM_FAULT_HANDLER_DISPATCH` — walks (code, entry) table in `vm->locals` until sentinel or match |
| C-side `DVM_FAULT_CONTINUE` dispatch (0xA5) | `stub/src/daedalus_vm.c:case DVM_FAULT_CONTINUE` — bumps `fault_continue_count` |
| C-side `DVM_FAULT_RETHROW` dispatch (0xA6) | `stub/src/daedalus_vm.c:case DVM_FAULT_RETHROW` — bumps `fault_raise_count` |
| Oracle: real exception-dispatch comparison | `lifter/oracle.py:_check_exception_dispatch_matches_native` — returns per-field `(name, native, vm)` diffs; `cleanup_order` diffs tag as `cleanup[k]` / `cleanup_length` |
| Oracle: VmFaultState→dict coercion | `lifter/oracle.py:_coerce_dispatch_view` |
| Oracle: backward-compat scaffolding alias | `lifter/oracle.py:_mock_exception_dispatch` — thin wrapper, delegates nothing (returns scaffolding placeholder unchanged) |
| Tier-2 behavior tests (raise / raise_record / begin_try / end_try / handler_dispatch / continue / rethrow / nested / rethrow-chain / EXCEPTION_RECORD propagation / overflow / underflow) | `tests/test_lifter_exceptions.py` — 39 new behavior tests + 7 new oracle tests |

### §11.2.4.1 Handler-table wire format

The C-side dispatch walks a handler table living in `vm->locals`:

```c
// At offset `table_off` in vm->locals:
struct VmHandlerTableEntry {
    uint32_t exception_code;    // DVM_HANDLER_ANY (0xFFFFFFFF) matches any
    uint32_t handler_vm_entry;  // byte offset into vm->code
};
// Table is terminated by the (0, 0) sentinel.
```

The operand of `DVM_FAULT_HANDLER_DISPATCH` is a u16 local offset; the u32
at that offset is the byte offset of the table itself. First match wins
(lifter emits in priority order; `catch (...)` / `__except(1)` wildcards
go last by convention).

### §11.2.4.2 Observable counters

Two u32 counters on `DaedalusVM` expose fault-path activity to oracle +
tests without coupling to internal PC state:

- `fault_raise_count` — incremented by `DVM_FAULT_RAISE`,
  `DVM_FAULT_RAISE_RECORD`, and `DVM_FAULT_RETHROW` (rethrow is another
  raise event).
- `fault_continue_count` — incremented by `DVM_FAULT_CONTINUE` only;
  measures how many faults were cleanly handled vs. rethrown or escaped.

Matches the Tier-1 convention (`cleanup_pop_count`) — observable
side-effect handles that let tests + the asm shim pin behavior without
peeking at private PC/dispatch state.

### §11.2.4.3 Pending next round

- Lifter emission + bail removal (the actual 73% unlock).
- `__lethe_passthrough_handler` asm shim for native→VM fault handoff.
- Oracle wire-up into `check` / `check_function` / `check_fault`.
- Handler-table emission on the packer side (lifter owns the data-section
  byte layout per §11.2.4.1).
- Chained-unwind (`UNW_FLAG_CHAININFO`) handling — P3 per §8.

---

## §11.3 Status check (2026-11-16, lane/virt-coverage)

Verified in code: the §11.2/§11.2.4 opcodes exist in `daedalus_asm.py`,
`exception_frame.py` and `daedalus_vm.c` as state machines only. Nothing emits
them, the reference VM (`daedalus_ref.py`) does not dispatch them, no
`__lethe_passthrough_handler` exists, and every source record with
EHANDLER/UHANDLER/CHAININFO is still rejected by discovery
(`function_discovery._lift_status`) and by the plan
(`virtualization_plan._validate_source_exceptions`). Tier 1 has not started.

New groundwork from the native call-out work (`lifter/README.md` Cut 12) that
changes the Tier-1 design:

- A virtualized function's stack frame is now **bit-identical to native** (same
  addresses, guest-owned reservation below the entry RSP).
- A native call-out publishes a **machine frame** whose RIP is the original
  return-site VA and whose RSP is the guest RSP, and the plan **retains the
  source RUNTIME_FUNCTION**. An exception raised by a callee therefore reaches
  the original function's unwind data *and its language handler* with the
  correct ControlPc (IP-to-state) and establisher frame, and native funclets
  (destructors) run against the real guest frame. This is proven for
  flags-0 functions (`tests/test_lifter_native_callout_runtime.py`,
  `tests/test_native_virtualization_callouts.py`).

This makes the §3.1 personality-shim and `cleanup_push` replay unnecessary for
**unwind-only C++ frames (UHANDLER via `__CxxFrameHandler3/4`)**: the original
handler runs as-is. Recommended next round:

1. Accept UHANDLER-only records whose handler is `__CxxFrameHandler3/4` or
   `__GSHandlerCheck_EH*`, retaining the record exactly as for call-outs.
2. Keep rejecting EHANDLER with catch blocks: a catch funclet returns a
   continuation inside the tombstoned original body, which the VM cannot resume
   (Tier 2 needs a VM continuation entry).
3. Gap to close first: a fault raised *inside the interpreter* (guest memory
   access) unwinds through the bridge's machine frame directly to the caller,
   skipping the original frame. For C++ `/EHsc` frames that matches native
   only if no destructor would run for an SEH exception at that IP; either
   prove that from the IP-to-state map or publish the current guest RVA in the
   bridge machine frame before every guest memory access.
4. Native fixture: `/EHsc` C++ with RAII locals thrown through by a callee,
   packed, destructor side effects compared against the unpacked binary.

---

## §11.4 Tier 1 landed (2026-11-16, r2/vm)

All four §11.3 steps are done; the §3.1 shim/replay design is superseded. The
original language handler runs unchanged against the real guest frame.

**Frame presentation for faults inside the interpreter** (step 3, the
prerequisite). The bridge thunk (`daedalus_x64_thunk.asm`) now has a presenter
frame: its unwind codes are `UWOP_PUSH_MACHFRAME` plus `UWOP_SAVE_NONVOL` for
all eight Win64 nonvolatiles, and the slots are initialized to the caller's
state. The interpreter runs inside `daedalus_x64_run_guarded`, whose language
handler (`dvm_x64_bridge_handler_impl`) runs first in `RtlDispatchException`
(a lower frame's handler runs before the upper frame is unwound) and rewrites
the slots with guest state: nonvolatiles from the VM locals, RIP =
image base + `GUEST_RIP`, RSP = guest RSP. The lifter stores the RVA of every
instruction that may fault into the `GUEST_RIP` local (512) before executing
it (`_may_fault`: any memory operand that is not a proven in-frame stack slot,
RIP-relative, or a fixed TEB offset). The unwinder therefore continues in the
ORIGINAL function frame at the faulting instruction, exactly like native, and
then into the real caller. With no published IP (a function that cannot
fault) the slots keep the caller's state and the frame is skipped as before.

**VM wipe on unwind** (work item 2). On the unwind pass the bridge handler and
the call-out's handler (`dvm_x64_callout_handler_impl`) wipe the VM register
locals, operand stack, the saved x64 context, and the call-out's argument copy.
`tests/test_lifter_native_eh_runtime.py` scans dead stack for the VM's locals
after the exception is caught (mutations removing either wipe are detected).

**Acceptance** (`lifter/exception_policy.py`, used by discovery and by the
packer's planner through `source_policy`): a handler-bearing function is
accepted only when its handler can never resume inside the tombstoned body:

| handler (identified by)                                   | accepted when                         |
|-----------------------------------------------------------|---------------------------------------|
| `__CxxFrameHandler4` (import thunk name)                  | FuncInfo4 has no try-block map, not a catch funclet |
| `__GSHandlerCheck_EH4` (exact VS2022 code fingerprint, its FH4 call must reach the import) | same FuncInfo4 rule |
| `__CxxFrameHandler3` (import)                             | zero try blocks                       |
| `__GSHandlerCheck` (exact fingerprint incl. `__GSHandlerCheckCommon` and `__security_check_cookie`) | always (cookie check only) |
| `__C_specific_handler` (import)                           | every scope has `JumpTarget == 0` (`__finally` only) |
| anything else, UNWIND_INFO v3, CHAININFO                  | rejected                              |

Further Tier-1 rules: no native call may target a frame-capturing import
(`_setjmp*`, `_local_unwind`, `RtlUnwind*`, `RtlCaptureContext*`,
`RtlRestoreContext`, `RtlVirtualUnwind`); in a handler-bearing function a
native call that returns straight into an epilogue is accepted only for the
canonical `add rsp / pop / ret` shape, whose bytes then stay native (§11.5:
on INT3 tombstones the unwinder's byte-pattern epilogue test would call a
handler it skips natively); a PC at a handler-bearing function's first byte
(a fault, or a call's return address) is accepted only where the tombstone's
`E9`, which the unwinder takes for a tail-jump epilogue, gives the source
image's result (§11.5, "The entry jump"); and in
production the lift rejects any RIP-relative operand that points into the
selected extent (a `_local_unwind`/`RtlUnwindEx` target or self-read would
reach tombstones). The source RUNTIME_FUNCTION of every selected function that
can call out, fault, or has a handler is retained.

**Native proof**: `tests/test_native_virtualization_eh_corpus.py` builds a
CRT-linked (/MD, /CETCOMPAT) C++/C program with destructor-only frames
(/EHsc callee throw; /EHa in-VM access violation caught by `catch(...)`),
`__GSHandlerCheck` and `__GSHandlerCheck_EH4` frames, and `__finally`-only
frames (in-VM AV and callee SEH), packs it with the production packer, and
requires byte-identical output to the original (destructor/finally order,
`AbnormalTermination()`, catch results). A `try/catch` function is rejected.
Disabling the bridge presentation makes the corpus fail. Both native
harnesses run under user-mode CET shadow stacks (compatibility mode, enforced
on the test machine).

**Where the line is** (still rejected or not modeled):

- Tier 2 (catch / `__except` continuation inside the virtualized function,
  `_local_unwind`, setjmp/longjmp into it): rejected. On OrionNative only 6
  handler-bearing functions are rejected by the handler rule itself.
- CHAININFO fragments: rejected (work item 4).
- A fault at an instruction the lifter proves cannot fault (in-frame stack
  slot, RIP-relative image data, fixed TEB offset) presents the most recently
  published IP; only a broken stack or a hostile page protection can cause it.
- For a fault inside the interpreter, the bridge handler rewrites
  `ExceptionRecord->ExceptionAddress` and the dispatch's `ContextRecord` to the
  guest's: the faulting guest instruction, GPRs, RSP, CF/PF/ZF/SF/OF and
  XMM0-XMM15 (`daedalus_vm.c`, "guest fault presentation"). Frame handlers,
  filters, the unhandled-exception filter, WER and second-chance debugging see
  the native fault. Not covered: vectored exception handlers and first-chance
  debugger events run before the bridge handler and still see the interpreter;
  arithmetic flags no guest instruction reads are not materialized, so they
  show their last computed value.
- Resuming a presented fault (`EXCEPTION_CONTINUE_EXECUTION` from a filter or
  handler) goes through a vectored continue handler registered first in the
  chain on the first presented fault. Unchanged guest state restores the
  interpreter, which retries the access; a new RIP is honored as a redirect
  and abandons the VM; the guest RIP with changed registers fails fast, since
  the VM cannot apply them mid-instruction. A program continue handler that
  is registered first afterwards and itself returns `CONTINUE_EXECUTION` would
  skip that restore.
- #DE inside the VM (8/16/32-bit DIV/IDIV) is raised as
  `STATUS_INTEGER_DIVIDE_BY_ZERO` or `STATUS_INTEGER_OVERFLOW` at the division,
  exactly as Windows reports the native instruction. Resuming it aborts the
  call (fail fast). 64-bit DIV/IDIV are still rejected.

---

## §11.5 Native calls that return into an epilogue (2026-12-04, lane/epilogue-return)

**The hazard.** A call-out presents the original function's frame with RIP =
the call's return address (§11.4). `RtlVirtualUnwind` decides whether that PC
is inside an epilogue by decoding the code bytes there (U11: inside the prolog
too). If it is, the frame counts as already exiting: the language handler is
not returned or called and the frame is unwound by simulating the remaining
instructions.
INT3 is never an epilogue, so on an all-INT3 tombstone the unwinder reports
and calls a handler it skips natively. Tier 1 used to refuse every
handler-bearing function with such a call; on OrionNative that was 140 of the
441 rejected functions.

**What the unwinder does** (ntdll 10.0.26100.9974 on Windows 11 26200, probed
through `RtlVirtualUnwind` on a synthetic image that is never executed,
`tests/unwind_probe.py`):

| | Fact |
|---|---|
| U1 | At `add rsp,28h; pop rdi; pop rbx; ret` in an EHANDLER\|UHANDLER function no handler is returned and the epilogue is simulated; with INT3 there the handler is returned and the unwind codes are used. |
| U2 | When the epilogue matches the prolog, both paths leave the same context (RIP, RSP, nonvolatile GPRs, XMM6-XMM15). Only the handler decision differs. |
| U3 | Detection reads code bytes only, from the PC through the deciding bytes of the terminator. A tombstone costs one byte read. Nothing past a `ret` epilogue is read. |
| U4 | Grammar: optional `48 83 C4 ib` / `48 81 C4 id` / `48\|49 8D` with modrm `60..67`/`A0..A7` whose base is `UNWIND_INFO.FrameRegister`; any `58..5F` or `4x 58..5F`; optional `F2`; then `C3`, `C2`, `F3 C3`, `EB`/`E9`, `FF 25` or `48..4F FF /4`. |
| U5 | The lea form is skipped as four or seven bytes whatever follows: with r12 as frame register, `49 8D 64 10 C3` (`lea rsp,[r8+rdx-3Dh]` to a decoder) is an epilogue. An instruction-level check cannot see this. |
| U6 | `EB`/`E9`: a target outside the function is an epilogue; so is the function's own first byte (not for a CHAININFO fragment's own first byte); any other target inside is not. |
| U7 | For a target outside the current RUNTIME_FUNCTION the unwinder looks the target up in the registered function table: another fragment of the same function is "inside" unless it is the primary's first byte. |
| U8 | In a CHAININFO fragment a `ret` epilogue behaves as U1; tombstoned, the primary's handler is returned. |
| U9 | UNWIND_INFO version 2 (`UWOP_EPILOG`) never reads code bytes: original and INT3 bytes give identical results. |
| U10 | A walk does not stop at the first frame. When a step leaves RIP inside the same function (the return address of an in-extent call, which the lifted CALL writes to the guest stack), the unwinder looks the function up again and applies U1-U8 at that PC. |
| U11 | The epilogue test also runs at a PC inside the prolog: after `push rbx` of `push rbx; sub rsp,20h`, INT3 is unwound through the one unwind code in effect (RSP + 10h), while `add rsp,20h; pop rbx; ret` there is simulated instead (RSP + 30h); no handler either way. It is skipped only for an unchained range with no unwind codes. |
| U12 | `E9 rel32` to another function at a range's first byte is a tail-jump epilogue: no handler, no unwind code, RIP = [RSP]. Plain source bytes there give the same result when the range is not chained, `SizeOfProlog` is not 0 and no unwind operation has `CodeOffset` 0; with `SizeOfProlog` 0 and an unwind code, or an operation at offset 0, they do not (the handler is returned, or the operation is undone). |

`lifter/unwind_epilogue.py` models U3-U7 byte for byte;
`tests/test_lifter_unwind_epilogue_model.py` compares it with ntdll on a
grammar table, jump targets, chained fragments with and without a registered
table, 20,000 seeded random sequences (frame registers none, rbx, rbp, r12)
and the number of bytes read; U11 and U12 have their own cases there.

**What compilers emit.** MSVC (VS 2022, `/O2`) puts a NOP after a call at an
EH-state or `__try` boundary, so those return addresses are never epilogues.
The call-then-epilogue layout appears when the last call is outside every
state and nothing has to be reloaded before `add rsp`: with two live
nonvolatile registers MSVC spills one to the home space and emits
`mov rbx,[rsp+N]` after the call, which is not an epilogue. Examples that do
produce it: `{ Guard g; f(x); } int v = x - 2; return g(&v);`, a `__finally`
function whose last call follows the `__try`, and a `/GS` function with such
a frame, whose last call is `__security_check_cookie`. `tests/test_native_virtualization_epilogue_corpus.py`
compiles one of each and fails if the layout disappears. On OrionNative the
140 functions are 92 `__GSHandlerCheck`, 40 `__GSHandlerCheck_EH4` and 8
`__CxxFrameHandler4`, with 145 such sites: 137 return from
`__security_check_cookie`, 8 from an import call; 134 are `add rsp; pop...;
ret` and 11 `add rsp; ret`, every immediate at least 0x20, all UNWIND_INFO
version 1, no frame register, 6 sites in chained fragments. The cookie check
never raises (its failure path is `__fastfail`), so at those 137 sites the
difference is visible only to a stack walker that looks at the handler
`RtlVirtualUnwind` returns; at the other 8 an exception can pass through.

**The fix: keep the bytes.** For an accepted site the tombstone keeps the
original epilogue bytes, `[return address, end of ret)`, and nothing else
(`virtualization_plan.tombstone_patches`). The unwinder's inputs at that PC
are then the source image's: the retained RUNTIME_FUNCTION and UNWIND_INFO,
the code bytes it decodes, the guest RSP, the guest stack and the guest GPRs.
No stub, VM or bytecode change is involved.

`exception_policy.tier1_decision` classifies every PC at which the unwinder
can find a handler-bearing function: the PCs the runtime presents (native call
return addresses, published fault RVAs) and the return addresses of internal
calls (U10). Each is judged by the UNWIND_INFO of the range that holds it, so
both callers pass one `(begin, end, unwind_info_rva)` record per range
(`function_discovery._lift_status`, `packer.virtualize._source_policy`;
`tests/test_epilogue_return_wiring.py` runs them over fragments whose headers
differ from the primary's):

- the byte model and the instruction decode (`starts_epilogue`) both say "not
  an epilogue": the site is tombstoned like the rest. This is where the model
  must be exact, and why both views must agree;
- a native call returns to exactly `48 83 C4 ib | 48 81 C4 id`, then `58..5F`
  (not `5C`) or `41 58..5F` pops, then `C3`: accepted, bytes kept, when the
  range is version 1, the immediate is at least 0x20, the `ret` is the
  function's top-level return and no instruction of the function names
  XMM6-XMM15;
- everything else is refused with its reason.

**The entry jump.** The first five bytes of a tombstone are `E9 rel32`, not
INT3, so "plain code, tombstoned" needs a second look when one of those PCs
lies there:

- the first byte (a fault published at the first instruction; the return
  address of a call that is the last instruction of a fragment ending where
  the primary begins, native or in-extent): the policy accepts it exactly
  under U12, reading the range's own header and walking its unwind codes
  (`_PresentedPcs.entry_patch`);
- the other four bytes hold the displacement, which is known only when the
  thunk is placed. No call may return there (the policy refuses; no call the
  lifter accepts is short enough anyway). A fault can be published there, and
  by U11 a prolog does not shield it: the planner scans the placed bytes at
  each such PC, for every frame register and with every jump out of the range
  taken as leaving the function, and rejects the function when they could be
  an epilogue (`virtualization_plan._audit_entry_patch`, for every function
  that keeps its RUNTIME_FUNCTION, with or without a handler). For a thunk
  less than 16 MiB above the function a fault at entry+4 is never refused;
  one at entry+3 is refused when the third displacement byte is C2, C3 or E9
  (a thunk 12.125 to 12.25 MiB or 14.56 to 14.63 MiB above it); one at
  entry+2 for 1,022 of the 65,536 values of the second and third bytes. On
  OrionNative (3.5 MiB) 13 handler-bearing and 16 other liftable functions
  publish a fault inside the jump (offsets 2 to 4) and all 29 placements pass.

| Refused | Reason given | Why |
|---|---|---|
| no `add rsp`, or an immediate below 0x20 | the epilogue reads stack slots inside the callee's home space | The callee may write `[RSP, RSP+20h)`; a call-out runs it on a copy of the argument window and writes changes back only on a normal return, so the unwinder would read stale slots. |
| terminator is a jump | the epilogue ends in a jump, whose classification depends on the function table | U6/U7; no instance on the target, needs its own native proof. |
| `lea rsp,[frame+disp]` | the epilogue restores RSP through a frame register | Same. |
| `C2`, `F3 C3`, `F2`, a REX pop other than `41`, `pop rsp`, a negative add | the epilogue is not the canonical add rsp / pop / ret sequence | Not emitted by MSVC here; fail closed. |
| the function names XMM6-XMM15 | the function uses XMM6-XMM15, which a call-out does not present to the unwinder | The epilogue path restores no XMM register and a call-out loads only XMM0-XMM5. |
| UNWIND_INFO version 2 on the range | UNWIND_INFO version 2 epilogue descriptors are not modeled | Conservative: by U9 INT3 is probably exact already, but only a synthetic probe says so. |
| the two views disagree | the instruction decode and the unwinder's byte scan disagree about the epilogue | U5 and the decode's over-approximations. |
| the scan needs bytes past the range | the unwinder's epilogue scan runs past the end of the function's range | The decision would depend on a neighbour's bytes. |
| a fault RVA at an epilogue | a fault at 0x... would be presented at the start of an epilogue of a handler-bearing function | No instance on the target. |
| the PC is not an instruction of the function, or its range has unreadable unwind data or a version other than 1 or 2 | native call at 0x... of a handler-bearing function returns to 0x..., which/whose ... | Nothing can be decided there. |
| the epilogue's `ret` is an internal return (the native call is inside an in-extent subroutine) | the epilogue ends in an internal return, after which the unwinder continues inside the function | U10. The ntdll probe shows equal walks when the internal return address is plain code, but nothing proves that through the interpreter; no instance on the target. |
| an internal call's return address starts an epilogue (kept or not, whatever its shape) | internal call at 0x... returns into an epilogue of a handler-bearing function: the unwinder reaches that return address on the guest stack and would decode the tombstone | U10: natively that frame is already exiting; on INT3 its handler is called a second time. This shape was accepted before this work whenever the subroutine's own native calls returned to plain code. No instance on the target. |
| more than 40 bytes | the epilogue is longer than the 40 bytes that may stay native | The planner's bound (`add rsp, imm32`, sixteen REX pops, `ret`). |
| several ranges but no per-range records | a handler-bearing function with several ranges needs the unwind record of each range | A caller error; one range spanning the gaps would be judged by the primary's header. |
| a fault or a call's return address at the first byte, outside U12 | ... 0x..., which is the function's first byte: the unwinder takes the tombstone's entry jump for a tail-call epilogue, but (with an empty prolog the source image has the handler called there / an unwind code of the source image applies at offset 0 / the range's unwind codes cannot be walked / the range holding it is not a primary range starting there) | U12. Before this work only a fault with `SizeOfProlog` 0 was refused; an in-extent call returning to the first byte of a function with an empty prolog and an unwind code was accepted. No instance on the target (no handler-bearing function there has such a PC at all). |
| a call's return address at entry+1..4 | ... 0x..., which is inside the tombstone's five-byte entry jump, where the unwinder would decode displacement bytes | The bytes are not known to the policy. |
| a fault at entry+1..4 whose placed displacement bytes could be an epilogue (planner) | RVA 0x... can be presented to the unwinder inside the entry jump, whose displacement bytes for this thunk placement read as an epilogue | U11. Decided per thunk placement, so discovery and the selection tool cannot predict it; the pack is refused and names the function. |

Handler-less functions are unchanged and fully tombstoned.

**What "kept native" means.** 5 to 20 bytes of original machine code per
accepted site stay at their original RVAs: `add rsp,N`, `pop reg`, `ret`. On
OrionNative that is 1,546 bytes in 140 functions that hold 39,413 code bytes.
They reveal the frame size and the saved-register list, both already in the
retained UNWIND_INFO, and where a call ends. The statement that a virtualized
function no longer exists as native code holds except for these bytes. They
are never executed: the bytes before them are INT3, the direct-control proof
rejects every edge into the interior of a selected function, the lift cannot
form a code address inside the extent, DIR64 relocations into it are rejected,
interior CFG targets are removed, accepted handlers never resume in the
function, and the presented return address is never a real return address
(the callee returns into the call-out). An indirect transfer the owner
acknowledged as unproven, or a forged thread context, that lands exactly there
would run the native frame teardown instead of trapping.

The planner admits a kept range independently of the policy
(`_validate_preserved`: exactly one such epilogue of the original bytes, at
the return address of the native call it names, ending in a top-level return,
inside one range, clear of the entry patch, sorted and disjoint), and the
packer recomputes every
tombstone from the image it is about to patch (`verify_target_patch`), so a
manifest cannot keep anything else native. `tools/virtualization_select.py`
reports the kept bytes per function and in total (`preserved_native_bytes`).

**Assumptions.** The callee writes only its home space and its own stack
arguments, which a compiled caller allocates below the `add rsp` amount. The
interpreter's frames between the bridge and the call-out do not hold modified
XMM6-XMM15: a call-out's machine frame skips those frames, on the epilogue
path and on the unwind-code path alike. The native harness checks the latter
at run time for its own build of the interpreter.

**Proofs.**

- `tests/test_lifter_unwind_epilogue_model.py`: besides the model, the
  planner's patch against the original bytes in ntdll's own unwinder, at
  every presented PC, for single-range and CHAININFO functions (handler,
  establisher and full context equal; an all-INT3 tombstone differs). For
  functions with an internal subroutine the walk is followed step by step
  while it stays in the function: equal for the accepted shape, and for the
  two refused shapes of U10 the second step differs (handler withheld
  natively, returned on the tombstone). For the entry jump: the first-byte
  rule against ntdll on 4,000 random unwind infos (never accepted where the
  results differ), the planner's audit against ntdll on 12,000 random
  displacements (never passed where they differ), and a two-step walk from a
  fault under an in-extent call that returns to the first byte (equal inside
  a real prolog; with an empty prolog and one unwind code the handler is
  returned natively and withheld on the tombstone).
- `tests/test_lifter_native_epilogue_return.py`: each function natively, on an
  all-INT3 tombstone and on the production tombstone, through the shipping
  shim, bridge, interpreter and call-out. A callee that writes its home space
  walks to the frame and raises (or faults). Handler calls per pass are 0/0
  natively, 1/1 on INT3 and 0/0 with the bytes kept; the walk record, the
  catching frame's nonvolatiles and XMM6-XMM15 are equal to native, also
  after XMM work in the interpreter; a nested virtualized callee's handler
  still runs and both VMs are wiped. One function has an internal subroutine:
  raised under it, the handler runs twice per pass in all three images (the
  dispatcher finds the function again at the internal return address on the
  guest stack); raised at its top-level call, 0/0, 1/1, 0/0 as above.
- `tests/test_native_virtualization_epilogue_corpus.py` (opt-in): the
  production packer on MSVC output with the four real handlers.

**Still refused or open.** Jump-terminated (tail-call) epilogues and
frame-register epilogues at a native call's return address; version-2 ranges
with such a site; a subroutine's native call that returns into the
subroutine's epilogue, and any internal call that returns into an epilogue
(U10); lifting `__security_check_cookie` inline, which would remove
137 of the 145 sites (and their kept bytes) on the target. The entry-jump
audit refuses a colliding thunk placement instead of moving the thunk, and
only when the final layout is computed. The first-byte rule (U12) is applied
to handler-bearing functions only: a handler-less function with an empty
prolog and unwind codes, or an operation at offset 0, still unwinds to a
different context from a PC at its first byte. Other Windows builds were not
measured: the model test runs against whatever ntdll the test machine has.

---

## §12 Cross-references

- `lifter/x64_lifter.py` — current bail site
- `lifter/BAIL_INVENTORY.md` — bucketed bails
- `lifter/BAIL_HEATMAP.md` — real-binary distribution (73.4% exception_bearing)
- `lifter/EXTENSION_PLAN.md` — four-track plan (this doc adds the fifth)
- `lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md` — companion (second-highest track)
- `daedalus/daedalus_asm.py` — current ~50 opcodes
- `daedalus/daedalus_ref.py` — reference interpreter
- `stub/src/daedalus_vm.c` — stub-side VM interpreter
- `packer/virtualize.py` — selected-function virtualization pipeline
- `tests/test_lifter.py` + `tests/test_lifter_native_runtime.py` — existing lifter tests
