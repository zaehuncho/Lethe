"""Differential oracle for the x64 lifter.

Ground truth = Unicorn executing the original x64. Candidate = the Daedalus
reference interpreter executing the lifted bytecode. The 16 GPRs (and the
requested flags) must match exactly, or the lift is wrong. This is the ONLY thing
that makes the lifter trustworthy -- a mis-lift that changes behaviour would brick
a packed app, so nothing lands without an oracle pass.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "lifter"))

import daedalus_asm  # noqa: E402
from daedalus_ref import RefVM  # noqa: E402
import x64_lifter as L  # noqa: E402

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64  # noqa: E402
from unicorn.x86_const import (  # noqa: E402
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_EFLAGS)

MASK64 = (1 << 64) - 1
BASE = 0x1000
STACK = 0x200000
MEM_BASE = 0x400000       # writable region backing lifted memory operands
MEM_SIZE = 0x1000

_UC_REGS = [UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
            UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
            UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
            UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15]
FLAG_BIT = {"CF": 0, "PF": 2, "ZF": 6, "SF": 7, "OF": 11}
_FLAG_LOCAL = {"CF": L.CF, "PF": L.PF, "ZF": L.ZF, "SF": L.SF, "OF": L.OF}


def _default_init():
    return [0] * 16


def run_unicorn(code: bytes, init, mem=None, mem_base=MEM_BASE, code_base=BASE):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    code_page = code_base & ~0xFFF
    code_size = ((code_base - code_page + max(len(code), 1) + 0xFFF) & ~0xFFF)
    mu.mem_map(code_page, code_size)
    mu.mem_map(STACK - 0x1000, 0x2000)
    if mem is not None:
        stack_lo = STACK - 0x1000
        stack_hi = STACK + 0x1000
        if not (stack_lo <= mem_base and mem_base + len(mem) <= stack_hi):
            map_base = mem_base & ~0xFFF
            map_end = (mem_base + max(len(mem), 1) + 0xFFF) & ~0xFFF
            mu.mem_map(map_base, map_end - map_base)
        mu.mem_write(mem_base, bytes(mem))
    mu.mem_write(code_base, code)
    mu.reg_write(UC_X86_REG_EFLAGS, 0x2)   # minimal: modeled arithmetic flags = 0
    for reg, val in zip(_UC_REGS, init):
        mu.reg_write(reg, val & MASK64)
    mu.emu_start(code_base, code_base + len(code))
    regs = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    flags = {f: (ef >> b) & 1 for f, b in FLAG_BIT.items()}
    out_mem = bytes(mu.mem_read(mem_base, len(mem))) if mem is not None else None
    return regs, flags, out_mem


def run_daedalus(code: bytes, init, mem=None, mem_base=MEM_BASE,
                  lift_base=BASE, image_base=0, *, optimize_flags=True):
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=lift_base, optimize_flags=optimize_flags))
    ds = struct.unpack_from("<H", blob, 0)[0]
    data, prog = blob[2:2 + ds], blob[2 + ds:]
    vm = RefVM(prog, data, args=[],
               mem=(bytes(mem) if mem is not None else None), mem_base=mem_base)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        image_base & MASK64
    ).to_bytes(8, "little")
    vm.run()
    regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    flags = {f: int.from_bytes(vm.locals[off:off + 8], "little")
             for f, off in _FLAG_LOCAL.items()}
    out_mem = bytes(vm.mem) if mem is not None else None
    return regs, flags, out_mem


def check(code: bytes, init=None, flags=("CF", "PF", "ZF", "SF", "OF"), mem=None,
          mem_base=MEM_BASE, *, code_rva=BASE, runtime_image_base=0,
          optimize_flags=True):
    """Assert the lifted bytecode matches Unicorn on regs, the given flags, and
    (when `mem` initial bytes are given) the final memory region. Raises
    AssertionError on any mismatch.

    `code_rva` / `runtime_image_base` place the code at a specific RVA under a
    specific (possibly ASLR-relocated) image base: Unicorn executes at
    `runtime_image_base + code_rva` while the VM lifts at `code_rva` with the
    IMAGE_BASE local set to `runtime_image_base`. The defaults reproduce the
    original preferred-base behaviour exactly."""
    init = list(init) if init is not None else _default_init()
    code_base = (runtime_image_base + code_rva) & MASK64
    ur, uf, um = run_unicorn(code, init, mem, mem_base, code_base=code_base)
    dr, df, dm = run_daedalus(code, init, mem, mem_base,
                              lift_base=code_rva, image_base=runtime_image_base,
                              optimize_flags=optimize_flags)
    for i in range(16):
        assert ur[i] == dr[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{ur[i]:016X} "
            f"daedalus=0x{dr[i]:016X}")
    for f in flags:
        assert uf[f] == df[f], f"flag {f} mismatch: unicorn={uf[f]} daedalus={df[f]}"
    if mem is not None:
        assert um == dm, (f"memory mismatch:\n  unicorn ={um.hex()}\n"
                          f"  daedalus={dm.hex()}")
    return (ur, uf), (dr, df)


def check_function(code: bytes, init=None,
                   flags=("CF", "PF", "ZF", "SF", "OF"), *,
                   code_rva=BASE, runtime_image_base=0):
    """Differential-check a complete ABI-balanced function ending in RET.

    Unicorn executes the outer RET into a synthetic sentinel just beyond the
    function. The VM deliberately leaves that outer return for its native thunk,
    so the oracle normalizes Unicorn's final RSP by that single boundary pop.
    Internal CALL/RET stack traffic and the entire backing stack image still
    compare byte-for-byte.
    """
    init = list(init) if init is not None else _default_init()
    entry_rsp = init[L.GPR_NAMES.index("rsp")] & MASK64
    stack_base = STACK - 0x1000
    stack = bytearray(0x2000)
    if not stack_base <= entry_rsp <= stack_base + len(stack) - 8:
        raise ValueError("function oracle requires RSP inside its mapped stack")
    code_va = runtime_image_base + code_rva
    struct.pack_into("<Q", stack, entry_rsp - stack_base, code_va + len(code))

    ur, uf, um = run_unicorn(
        code, init, stack, stack_base, code_base=code_va
    )
    if ur[L.GPR_NAMES.index("rsp")] != entry_rsp + 8:
        raise AssertionError(
            "x64 function did not return with one balanced outer RET pop: "
            f"entry=0x{entry_rsp:016X} final=0x{ur[L.GPR_NAMES.index('rsp')]:016X}"
        )
    ur[L.GPR_NAMES.index("rsp")] = entry_rsp
    dr, df, dm = run_daedalus(
        code, init, stack, stack_base,
        lift_base=code_rva, image_base=runtime_image_base,
    )
    for i in range(16):
        assert ur[i] == dr[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{ur[i]:016X} "
            f"daedalus=0x{dr[i]:016X}")
    for flag in flags:
        assert uf[flag] == df[flag], (
            f"flag {flag} mismatch: unicorn={uf[flag]} daedalus={df[flag]}"
        )
    assert um == dm, f"stack mismatch:\n  unicorn ={um.hex()}\n  daedalus={dm.hex()}"
    return (ur, uf), (dr, df)


def run_daedalus_capture(code: bytes, init, mem=None, mem_base=MEM_BASE,
                         lift_base=BASE, image_base=0):
    """Like run_daedalus but returns (halt_value, regs). Used to assert the fault
    contract: a faulting lift HALTs nonzero and commits no register."""
    blob = daedalus_asm.assemble(L.lift_function(code, base=lift_base))
    ds = struct.unpack_from("<H", blob, 0)[0]
    data, prog = blob[2:2 + ds], blob[2 + ds:]
    vm = RefVM(prog, data, args=[],
               mem=(bytes(mem) if mem is not None else None), mem_base=mem_base)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        image_base & MASK64
    ).to_bytes(8, "little")
    halt = vm.run()
    regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    return halt, regs


def check_fault(code: bytes, init=None, mem=None, mem_base=MEM_BASE, *,
                code_rva=BASE, runtime_image_base=0):
    """Assert BOTH engines fault on `code`: Unicorn raises a CPU exception (a #DE)
    and the RefVM returns a nonzero HALT while committing NO register (every GPR
    equals its initial value). Returns the RefVM HALT value."""
    from unicorn import UcError

    init = list(init) if init is not None else _default_init()
    code_base = (runtime_image_base + code_rva) & MASK64
    try:
        run_unicorn(code, init, mem, mem_base, code_base=code_base)
    except UcError:
        pass
    else:
        raise AssertionError("unicorn did not fault as expected")

    halt, regs = run_daedalus_capture(
        code, init, mem, mem_base,
        lift_base=code_rva, image_base=runtime_image_base,
    )
    assert halt != 0, f"RefVM did not fault: HALT returned {halt}"
    for i in range(16):
        assert regs[i] == (init[i] & MASK64), (
            f"faulting lift committed reg {L.GPR_NAMES[i]}: "
            f"init=0x{init[i] & MASK64:016X} final=0x{regs[i]:016X}")
    return halt


# ---------------------------------------------------------------------------
# Tier-2 exception-frame oracle scaffolding (P0 only).
#
# Per lifter/EXCEPTION_FRAME_DESIGN.md SS5 ("Oracle extension"), the Tier-2
# oracle needs a mock Unicorn-side exception dispatcher (SS5.1) and a
# cleanup-order diff assertion (SS5.2). This pass adds only the scaffolding:
# deterministic placeholder helpers, not wired into check()/check_function()/
# check_fault() or any other live path. A later agent wires these into a
# real SS5.1/5.2 implementation once Tier 2 lands.
# ---------------------------------------------------------------------------

def _check_exception_dispatch_matches_native(native_result, vm_state):
    """SS5 exception-dispatch oracle: diff a native-side exception-handling
    outcome against the VM-side `VmFaultState` reached by the Tier-2 opcodes.

    Both arguments are dicts with the same shape (also accept
    `VmFaultState` or any object exposing the listed attributes):

      {
        "handler_rva": int,           # VM entry (or RVA) the handler reached
        "cleanup_order": list[int],   # ordered scope_ids the cleanup chain fired
        "pending_fault_code": int,    # 0 == fault was continued; non-zero == rethrown
        "pending_fault_record_offset": int,  # 0 == synthesized, non-zero == record-carrying
        "active_scope_id": int,       # scope visible to the handler (after rethrow pops)
      }

    Returns an empty list `[]` when every field matches. Returns a list of
    `(field_name, native_value, vm_value)` tuples naming each divergence.
    Cleanup-order divergence delegates to
    `_check_cleanup_order_matches_native` and is prefixed with "cleanup[k]"
    so the index of first divergence is retained for inspection.

    Called by the Tier-2 handler-dispatch assertion in the EH-corpus harness
    (lands with the full oracle v1 implementation per SS5.1). Isolation
    tests exercise this helper directly.
    """
    native = _coerce_dispatch_view(native_result, "native")
    vm = _coerce_dispatch_view(vm_state, "vm")

    diffs = []
    for key in (
        "handler_rva",
        "pending_fault_code",
        "pending_fault_record_offset",
        "active_scope_id",
    ):
        if native[key] != vm[key]:
            diffs.append((key, native[key], vm[key]))

    cleanup_diff = _check_cleanup_order_matches_native(
        native["cleanup_order"], vm["cleanup_order"],
    )
    for entry in cleanup_diff:
        if isinstance(entry, tuple) and len(entry) == 3 and entry[0] == "length":
            diffs.append(("cleanup_length", entry[1], entry[2]))
        elif isinstance(entry, tuple) and len(entry) == 3:
            idx, nval, vval = entry
            diffs.append((f"cleanup[{idx}]", nval, vval))
        else:  # pragma: no cover - defensive; cleanup helper does not emit this shape
            diffs.append(("cleanup", None, entry))
    return diffs


def _coerce_dispatch_view(obj, which):
    """Normalize a native-side or VM-side dispatch outcome to a dict.

    Accepts: a dict (any extra keys ignored); a `VmFaultState` (attributes
    read directly, `cleanup_order`/`handler_rva` default to empty/0); any
    object exposing the listed attribute names.
    """
    required = (
        "handler_rva",
        "cleanup_order",
        "pending_fault_code",
        "pending_fault_record_offset",
        "active_scope_id",
    )
    if isinstance(obj, dict):
        missing = [k for k in required if k not in obj]
        if missing:
            raise ValueError(
                f"_coerce_dispatch_view: {which} dict missing keys {missing}"
            )
        return {k: obj[k] for k in required}
    return {
        "handler_rva": getattr(obj, "handler_rva", 0),
        "cleanup_order": list(getattr(obj, "cleanup_order", []) or []),
        "pending_fault_code": getattr(obj, "pending_fault_code", 0),
        "pending_fault_record_offset": getattr(obj, "pending_fault_record_offset", 0),
        "active_scope_id": getattr(obj, "active_scope_id", 0),
    }


def _mock_exception_dispatch(fault_code=0, scope_id=0):
    """Thin backward-compat alias retained for isolation tests written against
    the SS5.1 scaffolding shape. The real comparison lives in
    `_check_exception_dispatch_matches_native` above; prefer that name in new
    code. The scaffolding signature (fault_code, scope_id -> placeholder dict)
    is preserved so pre-Tier-2 callers do not need to change.
    """
    return {"handler_rva": 0, "cleanup_order": []}


def _check_cleanup_order_matches_native(native_order, vm_order):
    """SS5.2 cleanup-order verification: diff the first divergence between
    native-side destructor/cleanup ordering and VM-side ordering.

    Returns an empty list `[]` when the two orders match completely.
    Returns a single-entry list `[(i, native_val, vm_val)]` naming the
    first index where they diverge; or `[("length", nlen, vlen)]` when the
    prefixes match but one order is longer. First-divergence (rather than
    full divergence set) is what the oracle wants: once ordering diverges
    at index k, every subsequent element is undefined and reporting those
    adds noise.

    Called by the Tier-1 cleanup-order assertion in the EH-corpus harness
    (lands with the full oracle v1 implementation per SS5.1). Isolation
    tests exercise this helper directly.
    """
    native_order = list(native_order)
    vm_order = list(vm_order)
    if native_order == vm_order:
        return []
    for i, (n, v) in enumerate(zip(native_order, vm_order)):
        if n != v:
            return [(i, n, v)]
    # Prefixes agreed; one order is a prefix of the other.
    return [("length", len(native_order), len(vm_order))]


def _mock_cleanup_order_diff(native_order, vm_order):
    """Thin alias retained for isolation tests that pre-date the real
    implementation. Delegates straight through to
    `_check_cleanup_order_matches_native`; prefer that name in new code.
    """
    return _check_cleanup_order_matches_native(native_order, vm_order)


# ---------------------------------------------------------------------------
# Indirect-call / IAT oracle scaffolding (P0 only).
#
# Per lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md SS5 ("Oracle extension"), the
# P1 oracle needs a mock Unicorn-side IAT (SS5.1) with side-effect-recording
# stubs plus a bounded-target hit scaffold for the P2 switch-table recognizer
# (SS1.3). This pass adds only the scaffolding: deterministic placeholder
# helpers, not wired into check()/check_function()/check_fault() or any
# other live path. A later agent wires these into a real SS5.1/5.2
# implementation once P1 lands.
# ---------------------------------------------------------------------------

def _mock_iat_resolve(descriptor_idx=0):
    """Placeholder for the SS5.1 mock Unicorn IAT resolver.

    Real version: installs a side-effect-recording stub at every IAT slot in
    emulated memory, hooks UC_HOOK_CODE at those stub addresses, and records
    (symbol, rcx, rdx, r8, r9) tuples per call for the SS5.2 call-sequence
    diff. On resolve it returns the stub address bound to the symbol index.

    This stub takes no CPU state and performs no emulation; it returns the
    documented placeholder shape so test/tooling code can be written against
    the eventual real signature before P1 lands. `descriptor_idx` is
    accepted (and currently ignored) so callers can be written against the
    intended real signature.
    """
    return {"target_addr": 0, "symbol_name": ""}


def _mock_switch_table_hit(table_rva=0, index=0):
    """Placeholder for the SS1.3 switch-table bounded-target resolver.

    Real version: given a jump-table RVA and an index, resolves to the
    bounded target address the P2 `jmp_table` opcode will dispatch to.
    Backed by the lifter's switch-table recognizer (SS1.3 strict pattern
    match: `cmp reg, N` + `ja default` + `movsxd rax, [table + reg*4]` +
    `add rax, table_base` + `jmp rax`).

    This stub takes no CPU state and performs no table lookup; it returns
    the documented placeholder shape so test/tooling code can be written
    against the eventual real signature before P2 lands. `table_rva` and
    `index` are accepted (and currently ignored) so callers can be written
    against the intended real signature.
    """
    return {"target_addr": 0}
