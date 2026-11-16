# Lifter: exception-bearing function support (2026-11-03)

**Status:** design spec. Owner: Isaiah.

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
`RtlRestoreContext`, `RtlVirtualUnwind`); in a handler-bearing function no
native call may return straight into an epilogue (the unwinder's byte-pattern
epilogue test would see INT3 tombstones instead and call a handler it skips
natively); a handler-bearing function with an empty prolog may not fault at
its entry (the tombstone's `E9` looks like a tail-jump epilogue); and in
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
- For a fault inside the interpreter, `ExceptionRecord->ExceptionAddress` and
  the `ContextRecord` handed to vectored handlers, filters and handlers
  describe the interpreter's faulting instruction, not the guest's; the
  dispatcher's ControlPc/EstablisherFrame for every guest and caller frame are
  native-equal. (Callee exceptions are unaffected: their records are native.)
- #DE inside the VM is still a fail-fast HALT (DIV/IDIV are rejected).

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
