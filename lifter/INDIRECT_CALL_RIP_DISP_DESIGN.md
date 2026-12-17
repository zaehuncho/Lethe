# Lifter: indirect-call RIP-disp resolution (2026-11-03)

**Status:** design spec. Owner: the maintainer.

Per `lifter/BAIL_HEATMAP.md`, `indirect_call` + `cross_extent_target`
account for ~21% of real-binary bails on OrionNative.exe (1,034 of 4,869
rejected functions). This is the second-highest lifter unlock after
exception-bearing (see `lifter/EXCEPTION_FRAME_DESIGN.md`).

This document covers the common subset — `call [rip+disp32]` where the
disp32 target resolves to an IAT (Import Address Table) entry at pack
time. Full indirect-call support via a native-escape thunk is scoped as
a follow-on track at the end of this document.

---

## §1 Scope

### 1.1 Primary: `call [rip+disp32]` through the IAT

Pattern:
```
FF 15 xx xx xx xx     call qword ptr [rip + disp32]
```

Where `rip + disp32 + 6` (the next instruction address) + disp32 falls
within a known IAT section (`.idata` or merged into `.rdata`).

507 of 4,869 bails on OrionNative.exe (per heatmap). Classic shape for
calls to imported Win32/CRT functions:

```c
HANDLE h = CreateFileW(...);   // compiles to call [rip + disp_CreateFileW]
```

### 1.2 Secondary: `jmp [rip+disp32]` tail calls

Pattern:
```
FF 25 xx xx xx xx     jmp qword ptr [rip + disp32]
```

Same resolution logic. Common in optimizer-produced tail calls to
imports.

### 1.3 Secondary: Switch-table JMP

Pattern:
```
cmp reg, N
ja default
movsxd rax, [table + reg*4]  ; or similar
add rax, table_base
jmp rax
```

Produces a bounded fan-out set from a jump table. Not an indirect-import
call, but shares machinery (bounded-target resolution).

### 1.4 Out of scope (requires native-escape, §8)

- `call rax` / `call reg` where the target isn't provably bounded
- `call [reg+disp]` with reg not constant-propagated
- Virtual method calls through C++ vtables
- Function pointer parameters passed in registers

These are the follow-on track.

---

## §2 Why it currently bails

`lifter/x64_lifter.py` rejects any CALL / JMP whose target isn't a
direct `NEAR_BRANCH64`:

```python
# approximate — grep for FlowControl checks around line 1843
if branch.flow_control not in (FC_NEXT, FC_UNCOND_BR, FC_COND_BR, FC_CALL, FC_RET):
    raise LiftUnsupported("non-direct flow control")

if not branch_target_is_direct:
    raise LiftUnsupported("indirect call/jmp")
```

VM has no `call_import` or `jmp_import` opcode; targets must be VM-local labels.

---

## §3 Approach: static resolution to VM-level import call

At pack time, recognize `call [rip+disp32]` and resolve the disp32 to
an IAT entry index. Emit a new VM opcode that, at runtime, calls the
resolved import address through the IAT.

### 3.1 Lifter recognition

```python
# approximate — new code in lifter/x64_lifter.py

def _try_lift_indirect_call(instruction, iat_resolver):
    if instruction.mnemonic not in (CALL, JMP):
        return None
    if instruction.memory_base != RIP:
        return None
    disp = instruction.memory_displacement
    target_rva = instruction.next_rva + disp
    import_desc = iat_resolver.resolve(target_rva)
    if import_desc is None:
        return None  # not an IAT entry; fall through to native-escape (§8)
    return LiftedImportCall(
        dll_name=import_desc.dll_name,
        symbol_name=import_desc.symbol_name,
        ordinal=import_desc.ordinal,
        is_tail_call=(instruction.mnemonic == JMP),
    )
```

`iat_resolver` is a per-pack-session helper that pre-indexes the input
PE's IAT entries by RVA.

### 3.2 VM opcode emission

Two new opcodes:

| Opcode | Mnemonic | Operands | Semantics |
|---|---|---|---|
| `0x2B` | `call_import` | `import_index: u16` | Call via resolved IAT slot `import_index`; standard Win64 ABI |
| `0x2C` | `jmp_import` | `import_index: u16` | Tail-call via resolved IAT slot (no return) |

**Note:** `0x2B` is already seeded in the current opcode table as
`n_call_ptr` per the lifter audit; this track formalizes its ABI and
adds `0x2C`.

### 3.3 Import descriptor table

Each virtualized function gets an **import descriptor array**
indexed by the opcode operand:

```c
typedef struct {
    uint32_t iat_rva;        // RVA of the IAT slot in the OUTPUT image
    uint32_t name_hash;      // hash of "DLL!Symbol" for integrity check
    uint16_t flags;          // e.g. IS_FORWARDED, IS_ORDINAL
    uint16_t reserved;
} ImportDescriptor;
```

Emitted in the function's descriptor data section at pack time. The VM
interpreter reads the descriptor to resolve the actual call target.

### 3.4 ABI shim

`call_import` executes a Win64 ABI call from inside the VM:

```asm
; stub/src/daedalus_x64_thunk.asm — new routine
daedalus_call_import PROC
    ; rcx = IAT slot address (already loaded by interpreter)
    ; VM arguments already arranged in rcx/rdx/r8/r9 per standard ABI
    ; (interpreter marshals VM locals to native registers before calling)
    sub rsp, 32         ; shadow space
    call qword ptr [rcx]
    add rsp, 32
    ; rax contains return value
    ret
daedalus_call_import ENDP
```

The interpreter calls into this routine. On return, `rax` is marshaled
back into a VM local.

### 3.5 Tail-call variant

`jmp_import` is identical except it uses JMP instead of CALL, which
requires the VM interpreter to tear down its own frame first. Simplest
approach for P1: treat `jmp_import` as `call_import; ret` — one extra
instruction, acceptable overhead.

---

## §4 Daedalus VM extensions

### 4.1 Opcode count

**P1:** 2 new opcodes (`call_import`, `jmp_import`) — formalizes
`0x2B` seed and adds `0x2C`.

**P2 (switch-table):** 1 new opcode (`jmp_table`).

**P3 (native-escape, §8):** 1 new opcode (`call_native_abs`).

### 4.2 Interpreter changes

Decode path:
```c
case OP_CALL_IMPORT:
    uint16_t idx = read_u16(pc);
    pc += 2;
    const ImportDescriptor* desc = &function_descriptors->imports[idx];
    void* target_slot = (void*)(image_base + desc->iat_rva);
    // Marshal VM locals to Win64 ABI registers
    marshal_to_native_abi(local_frame);
    // Call via asm shim
    uint64_t result = daedalus_call_import(target_slot);
    // Marshal return value back to VM local
    local_frame[dest_local] = result;
    break;
```

### 4.3 Integrity check

The `name_hash` field lets the VM verify at runtime that the IAT slot
hasn't been swapped (defense-in-depth; not a security boundary, but
catches benign tampering + accidental corruption):

```c
if (hash_fnv1a(iat_target_dll_and_symbol) != desc->name_hash) {
    // Report tamper; fail-closed or continue depending on policy
}
```

Optional for P1; enabled by default in P2.

---

## §5 Oracle extension

The Unicorn differential oracle currently can't call across the
Unicorn boundary into native APIs. For import calls, this means:

### 5.1 Mock IAT

The oracle sets up a mock IAT in Unicorn's address space, pointing
every IAT slot at a **side-effect-recording stub**:

```python
# lifter/oracle.py — new mock import stub
MOCK_IMPORT_STUB_ADDR = 0x7FFF_0000_0000

def install_mock_imports(uc, iat_entries):
    for iat_rva, dll_name, symbol_name in iat_entries:
        stub_addr = MOCK_IMPORT_STUB_ADDR + hash32(symbol_name) * 0x10
        uc.mem_write(iat_slot_addr(iat_rva), stub_addr.to_bytes(8, 'little'))
        uc.hook_add(UC_HOOK_CODE, _mock_import_handler, begin=stub_addr, end=stub_addr+0x10)

def _mock_import_handler(uc, address, size, user_data):
    # Record (symbol, rcx, rdx, r8, r9) tuple to compare between native and VM runs
    record_call(symbol_from_addr(address), uc.reg_read(UC_X86_REG_RCX), ...)
    # Return a canned value (0 by default; override per-fixture)
    uc.reg_write(UC_X86_REG_RAX, 0)
    uc.reg_write(UC_X86_REG_RIP, uc.reg_read(UC_X86_REG_RSP))  # fake ret
    uc.reg_write(UC_X86_REG_RSP, uc.reg_read(UC_X86_REG_RSP) + 8)
```

### 5.2 Call-sequence diff

Native and VM runs each produce an ordered list of
`(symbol, rcx, rdx, r8, r9, xmm0_f32)` tuples. Oracle asserts
byte-identical sequences.

### 5.3 Return-value handling

Per-fixture canned return values set via a config dict. More elaborate
fixtures (e.g. functions whose return value affects control flow) need
their mock imports to return meaningful values; config supports this.

### 5.4 Cost

New oracle code: ~400 LOC Python + a 50-LOC asm/C shim for the
Unicorn-side stub.

---

## §6 Test corpus

### 6.1 P1 (RIP-disp import call) fixtures

```c
// corpus/indirect/kernel32_getstdhandle.c
#include <windows.h>
int main(void) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    return h ? 0 : 1;
}
// Entire main() virtualized. The call to GetStdHandle becomes a
// call_import opcode. Oracle asserts the kernel32 import is called
// with the correct argument.
```

```c
// corpus/indirect/crt_strlen_tail.c
size_t my_strlen(const char* s) {
    return strlen(s);   // tail call -> jmp_import
}
// Virtualize my_strlen. jmp_import opcode. Oracle asserts strlen called,
// VM returns strlen's return directly.
```

```c
// corpus/indirect/multiple_imports.c
#include <windows.h>
int worker(void) {
    DWORD pid = GetCurrentProcessId();
    Sleep(10);
    return GetLastError();
}
// Virtualize worker. Three call_import opcodes, three import descriptors.
```

```c
// corpus/indirect/delayload_import.c
#pragma comment(linker, "/DELAYLOAD:myext.dll")
__declspec(dllimport) int ext_fn(int);

int outer(int x) {
    return ext_fn(x);
}
// Delay-loaded imports resolve through a different stub pattern.
// Document whether lifter handles them in P1 (likely yes if the
// delay-load helper is itself an IAT entry).
```

### 6.2 P2 (switch-table) fixtures

```c
// corpus/indirect/switch_dispatch.c
int dispatch(int op) {
    switch (op) {
        case 0: return 10;
        case 1: return 20;
        case 2: return 30;
        case 3: return 40;
        default: return -1;
    }
}
// Compiled with /O2 produces a jump-table pattern. Lifter recognizes it
// and emits jmp_table opcode with the bounded target set.
```

### 6.3 Fixture structure

Each fixture compiles with `/O2 /guard:cf`, generates both native and
virtualized versions, runs under the Unicorn differential, asserts
identical call sequences + return values. Fixtures under
`lifter/tests/corpus/indirect/`. Driver harness:
`tests/test_lifter_indirect_corpus.py`.

---

## §7 Cost estimate

| Phase | Scope | Engineer-weeks |
|---|---|---|
| **P0** | Design review + opcode reservation (`0x2B` formalize + `0x2C`) | 0.25 |
| **P1** | RIP-disp recognition, 2 opcodes, descriptor emission, asm shim, 4 fixtures, oracle v1 | 1.5 |
| **P2** | Switch-table recognition, `jmp_table` opcode, 2 fixtures | 1.0 |
| **Total (P1+P2)** | | **2.75 weeks** |

Unlocks ~21% of real-binary bails. Combined with exception-frame
support (`EXCEPTION_FRAME_DESIGN.md`), ~94% of OrionNative.exe
functions become supportable.

---

## §8 Follow-on: native-escape thunk (full indirect-call support)

Beyond RIP-disp IAT resolution, the remaining indirect calls are
`call rax` / `call reg` without constant-propagated targets. These
need a **native-escape thunk**:

### 8.1 Design sketch

New opcode `0x2D` `call_native_abs <reg>`: executes a native CALL
through a register-held address. The VM:

1. Marshals current VM locals to the Win64 ABI (rcx/rdx/r8/r9 + stack)
2. Calls a native asm shim `daedalus_call_native_abs`:
   - Preserves VM interpreter state
   - Loads the target address from the designated VM local
   - Executes native CALL
   - Returns to the interpreter after the CALL returns
3. Marshals return value back to VM

### 8.2 Oracle problem

Unicorn can't run arbitrary external calls. The oracle must either:

- **Mock all possible targets** — not scalable for generic indirect
- **Record and replay** — run native once, record every indirect call
  target + arguments + return value; replay in VM run with same
  recorded responses
- **Boundary mocks** — accept that indirect targets outside the
  function are "oracle-boundary" and only compare up to the call,
  not through it

Recommend record-and-replay for P3.

### 8.3 Cost estimate

| Phase | Scope | Weeks |
|---|---|---|
| **P3** | `call_native_abs` opcode + asm shim + record-replay oracle + 4 fixtures | 2.0 |

Unlocks the remaining 5-6% of indirect-call bails. Diminishing returns
vs P1+P2.

---

## §9 Rollout phases

| Phase | Scope | Gate |
|---|---|---|
| **P0** | Opcode reservation + ImportDescriptor ABI | VM round-trip tests green |
| **P1** | RIP-disp IAT call_import + jmp_import + 4 fixtures | Oracle green; `virtualization_report` shows indirect_call bucket shrinks from 507 to <50 |
| **P2** | Switch-table jmp_table + 2 fixtures | Oracle green; cross_extent_target bucket shrinks |
| **P3** | Native-escape call_native_abs + record-replay oracle | Full indirect-call coverage; <1% of real binary bails on indirect |

---

## §10 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| IAT slot rebased at load time → VM uses stale RVA | HIGH | Descriptor stores RVA relative to current image base; interpreter reads current `image_base` from `peb->image_base` not pack-time constant |
| Forwarded imports (DllA.sym → DllB.sym) | MEDIUM | `IS_FORWARDED` flag triggers runtime re-resolution via GetProcAddress; test with explicit fixture |
| Delay-loaded imports (first-call-triggers-load) | MEDIUM | If delay-load helper is itself an IAT entry, standard path works. Verify with fixture. |
| ABI marshalling mistake → wrong register for arg N | HIGH | Oracle catches via arg-value diff |
| Switch-table pattern recognizer false-positive on a general indirect | MEDIUM | Require all of: `cmp reg, N` + `ja default` + `movsxd rax, [table + reg*4]` + `add rax, table_base` + `jmp rax` — strict pattern match |
| Pack-time IAT resolution misidentifies an RVA | LOW | Validate against `pe_analyze` parsed imports; fall through to native-escape if ambiguous |

---

## §11 Dependencies

- **Daedalus VM:** 2-3 new opcodes + ImportDescriptor table (P1-P2)
- **Lifter:** RIP-disp recognizer + switch-table recognizer + IAT resolver (P1-P2)
- **Oracle:** mock IAT + call-sequence diff (P1)
- **Stub:** `daedalus_call_import` asm shim + `daedalus_call_native_abs` (P1 + P3)
- **No external dependencies**

---

## §12 Open questions

1. **Delay-load behavior** — does the pattern `call [rip+disp]` where
   disp points to a `__imp_load_` helper work transparently, or does
   the delay-load helper itself need to be recognized? Verify with the
   delayload fixture.
2. **API-set imports** — `api-ms-win-*` DLLs resolve to platform-specific
   DLLs at load. The IAT points at the API-set entry, which the OS
   redirects. Standard path should work. Verify.
3. **Forwarded imports at runtime** — if an import is forwarded
   (A.dll resolves symbol to B.dll's), does `GetProcAddress`-style
   runtime resolution handle this transparently, or does the lifter
   need to detect forwarding at pack time? Verify.
4. **IAT slot address vs pointer-to-pointer** — in some PE layouts,
   the IAT is a pointer to a pointer. Confirm the lifter's RVA
   calculation handles both the HINT_NAME form and the pointer-form.
5. **Integrity check at runtime** — the `name_hash` field is defensive;
   should the stub crash or continue if it fails? Policy decision —
   recommend policy-driven (loud log in dev, silent in release).

---

## §11 P0 scaffolding — code pointers

Status as of the P0 landing pass (2026-11-03): opcode space reserved,
`ImportDescriptor` struct and dispatch stubs scaffolded, oracle mocks
scaffolded. No live code path touches any of this yet; a later agent
implements P1 (RIP-disp recognition + opcode handler bodies + asm shim).

**Opcode reservation (fresh range 0xB0-0xB1).** The spec's example pair
0x2B/0x2C is stale: `0x2B` is `n_call_ptr` (operand kind `none`, pops the
function pointer and argc from the stack — see
`daedalus/daedalus_asm.py:77`), and `0x2C` is `div` (also `none` — same
file). Both are ABI-incompatible with the required `import_index: u16`
operand, and repurposing either would break the existing wire-format
round-trip. The P0 landing uses `0xB0` (`call_import`) and `0xB1`
(`jmp_import`), the next free range above the Tier-2 exception block
(`0xA0-0xA9`, see `lifter/EXCEPTION_FRAME_DESIGN.md §11.1`) and clear of
`0x00-0x37` real opcodes, `0x80-0x90` decoys, and `0xFF` trap.

**Wire-format mirror files (all additive, no existing-opcode behavior change):**

| File | Where | What |
|---|---|---|
| `daedalus/daedalus_asm.py` | `OPCODES` dict, immediately after `cleanup_pop_quiet` | `call_import` and `jmp_import` as `(0xB?, 2, 'imm')` |
| `daedalus/daedalus_disasm.py` | `OPCODE_TABLE` dict | `0xB0`/`0xB1` → `('call_import'/'jmp_import', 2, 'imm')` |
| `daedalus/shuffle_opcodes.py` | `CANONICAL_OPCODES` OrderedDict | Same `(0xB?, 2, 'imm')` triple; `NUM_REAL` bumps to 68 |
| `daedalus/daedalus_opcodes_shuffled.py` | Full regenerate | Same checked-in seed `a8088df2...`; shuffled wire bytes rotate deterministically because `NUM_REAL` grew |
| `stub/src/daedalus_vm.h` | `VvmOpcode` enum | `DVM_CALL_IMPORT = 0xB0`, `DVM_JMP_IMPORT = 0xB1`; comment explains the opcode-range choice; no `.c` dispatch case added |

**Python-side dispatch and descriptor module.**

| Where | What |
|---|---|
| `lifter/import_dispatch.py:IMPORT_OPCODES` | Spec-row-ordered tuple of `(mnemonic, opcode, spec_row)` |
| `lifter/import_dispatch.py:IMPORT_OPCODE_BYTES` | Flat `{mnemonic: opcode}` dict for lookups/assertions |
| `lifter/import_dispatch.py:_make_stub` | Factory for `NotImplementedError`-raising dispatch stubs |
| `lifter/import_dispatch.py:IMPORT_DISPATCH` | `{mnemonic: stub_callable}` — a later agent replaces each entry's target with the real P1 handler; nothing in this pass calls into this table from a live code path |
| `lifter/import_dispatch.py:ImportDescriptor` | Dataclass mirror of §3.3's C struct (`<IIHH` = 12 bytes), with `pack()`/`from_bytes()` and field-range validation; `IMPORT_DESCRIPTOR_SIZE` is `assert`-pinned at 12 |
| `lifter/import_dispatch.py:IMPORT_FLAG_IS_FORWARDED` / `IMPORT_FLAG_IS_ORDINAL` | Bit flags for the `flags: u16` field per §3.3; additional bits reserved for future (e.g. API_SET) |

**Oracle mock scaffolding.**

| Where | What |
|---|---|
| `lifter/oracle.py:_mock_iat_resolve(descriptor_idx=0)` | Placeholder for the §5.1 Unicorn-side mock IAT resolver; returns `{"target_addr": 0, "symbol_name": ""}`. Signature matches intended real P1 call site. |
| `lifter/oracle.py:_mock_switch_table_hit(table_rva=0, index=0)` | Placeholder for the §1.3 switch-table bounded-target resolver (P2); returns `{"target_addr": 0}`. Signature matches the intended real P2 call site. |

Neither mock is called from `check`, `check_function`, or `check_fault`
in this pass — asserted by `tests/test_lifter_imports.py::test_oracle_mocks_not_wired_into_live_check_paths`
via `inspect.getsource` grep over each live entry point.

**Scaffolding test coverage.** `tests/test_lifter_imports.py` pins:
- Opcode presence and `(opcode, 2, 'imm')` shape in all four tables
  (asm, disasm, shuffle_opcodes canonical, regenerated shuffled)
- Opcode non-collision with existing opcodes, with the Tier-2 exception
  block (`0xA0-0xA9`), and with the decoy canonical-ID band (`0x80-0x90`)
- Dispatch table completeness, stubs raise `NotImplementedError` with
  mnemonic in the message, stubs accept arbitrary `*args/**kwargs`
- `ImportDescriptor` default state, 12-byte pack size, pack/from_bytes
  round-trip, instance isolation, u32/u16 overflow rejection, negative
  rejection, flag bit distinctness
- Oracle mock existence, placeholder shape, documented signature
  acceptance, non-wiring into live `check*` entry points

**Not landed in this P0 pass (deferred to P1/P2):**
- `lifter/x64_lifter.py:_try_lift_indirect_call` — §3.1 RIP-disp recognizer
- `packer/virtualize.py` — `ImportDescriptor` emission into the function
  descriptor data section
- `stub/src/daedalus_x64_thunk.asm:daedalus_call_import` — §3.4 Win64 ABI
  shim
- `stub/src/daedalus_vm.c` — `OP_CALL_IMPORT` / `OP_JMP_IMPORT` dispatch
  cases (the enum constants are reserved but have no `case:` yet)
- Oracle real-mode mock IAT installation (`install_mock_imports`) and
  call-sequence diff (SS5.2)
- Test corpus under `lifter/tests/corpus/indirect/` (P1 fixtures per §6.1)

---

## §11.1 P1 landed (2026-11-16) — different mechanism than §3

Status: **`call rel32` out of the extent and `call qword ptr [rip+disp32]`
are lifted** (lane/virt-coverage). The §3 plan (pack-time IAT resolution, an
`ImportDescriptor` table, a `daedalus_call_import` shim that sets up only the
four register arguments) was not implemented, for three reasons found while
building it:

1. **Resolving the slot at pack time is unnecessary.** A `call [rip+disp]`
   reads its slot when it executes; the VM does the same load at the same
   moment (`image_base + slot_rva`, `load64`). The semantics are identical
   for IAT entries, `__guard_dispatch_icall_fptr` / XFG dispatch pointers and
   ordinary function-pointer globals, so no IAT model and no forwarding /
   delay-load special case is needed. CFG and XFG checks are preserved because
   dispatch-pointer calls still go through the dispatch routine with the
   guest's RAX (target) and R10 (XFG hash).
2. **The §3.4 shim was not ABI-complete**: Win64 callees also read stack
   arguments, home space, XMM0-XMM3 and may write their home space; they also
   must be unwindable when they throw.
3. **The guest stack overlapped the bridge.** See `lifter/README.md` Cut 12.

What landed instead:

| Piece | Location |
|---|---|
| Lifter: external CALL classification + window size per call site | `lifter/x64_lifter.py:_external_call_kind`, `_analyze_internal_calls`, `ExternalCallSite` |
| Lifter: emission (`[target, return VA] call_import <window_qwords>`) | `lifter/x64_lifter.py:_Lifter._external_call` |
| Opcode | reserved `0xB0 call_import` (u16 operand = argument window in qwords, 4..256); `0xB1 jmp_import` stays unused |
| Reference VM | `daedalus/daedalus_ref.py` (`callout=` hook) |
| Oracle | `lifter/oracle.py:check_native_calls`, `UnicornCallout` |
| C interpreter | `stub/src/daedalus_vm.c:dvm_x64_callout_service`, `case DVM_CALL_IMPORT` |
| Native call-out | `stub/src/daedalus_x64_callout.asm` (machine-frame unwind, argument window copy + changed-byte write-back, XMM0-XMM5) |
| Bridge | `stub/src/daedalus_x64_thunk.asm` (guest reservation, machine frame, XMM carry) |
| Plan | source RUNTIME_FUNCTION retained for functions with call-outs |
| Packed images | `stub/src/stub_main.c:stub_register_runtime_unwind` |
| Tests | `tests/test_lifter_native_calls.py`, `tests/test_lifter_native_callout_runtime.py`, `tests/test_native_virtualization_callouts.py` (opt-in) |

`lifter/import_dispatch.py` (`ImportDescriptor`, `IMPORT_DISPATCH`) is still
unused scaffolding. Remaining from this document: §1.2 tail calls (`jmp
[rip+disp]`, `jmp rel32` out of the extent), §1.3 switch tables inside lifted
functions, and §8 (`call reg` / `call [reg+disp]`).

---

## §12 Cross-references

- `lifter/x64_lifter.py` — current bail site (line ~1843)
- `lifter/BAIL_INVENTORY.md` — bucketed bails
- `lifter/BAIL_HEATMAP.md` — real-binary distribution (507 + 527 bails)
- `lifter/EXTENSION_PLAN.md` — four-track plan
- `lifter/EXCEPTION_FRAME_DESIGN.md` — companion (highest-ROI track)
- `lifter/import_dispatch.py` — P0 scaffolding (this track)
- `daedalus/daedalus_asm.py` — opcodes (`0xB0`/`0xB1` reserved; `0x2B`/`0x2C` already occupied)
- `stub/src/daedalus_x64_thunk.asm` — existing asm shims
- `stub/src/daedalus_vm.c` — stub-side VM interpreter (no `0xB?` dispatch yet)
- `packer/pe_analyze.py` — IAT parsing for pack-time resolution
- `packer/virtualize.py` — selected-function pipeline
- `tests/test_lifter_internal_calls.py` — existing lifter call-handling tests
- `tests/test_lifter_imports.py` — P0 scaffolding tests (this track)
