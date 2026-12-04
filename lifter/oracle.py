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
from unicorn import x86_const as _uc_x86  # noqa: E402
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
_UC_XMMS = [getattr(_uc_x86, f"UC_X86_REG_XMM{i}") for i in range(16)]
FLAG_BIT = {"CF": 0, "PF": 2, "ZF": 6, "SF": 7, "OF": 11}
_FLAG_LOCAL = {"CF": L.CF, "PF": L.PF, "ZF": L.ZF, "SF": L.SF, "OF": L.OF}


def _default_init():
    return [0] * 16


def _run_unicorn_state(code: bytes, init, mem=None, mem_base=MEM_BASE,
                       code_base=BASE, xmm_init=None, gs_base=0):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    if gs_base:
        from unicorn.x86_const import UC_X86_REG_GS_BASE
        mu.reg_write(UC_X86_REG_GS_BASE, gs_base)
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
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    if len(initial_xmm) != 16:
        raise ValueError("xmm_init must contain exactly 16 register values")
    for reg, val in zip(_UC_XMMS, initial_xmm):
        mu.reg_write(reg, val & ((1 << 128) - 1))
    mu.emu_start(code_base, code_base + len(code))
    regs = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    xmms = [mu.reg_read(reg) & ((1 << 128) - 1) for reg in _UC_XMMS]
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    flags = {f: (ef >> b) & 1 for f, b in FLAG_BIT.items()}
    out_mem = bytes(mu.mem_read(mem_base, len(mem))) if mem is not None else None
    return regs, flags, out_mem, xmms


def run_unicorn(code: bytes, init, mem=None, mem_base=MEM_BASE, code_base=BASE,
                gs_base=0):
    regs, flags, out_mem, _xmms = _run_unicorn_state(
        code, init, mem, mem_base, code_base, gs_base=gs_base)
    return regs, flags, out_mem


def run_unicorn_xmm(code: bytes, init=None, xmm_init=None, mem=None,
                    mem_base=MEM_BASE, code_base=BASE, gs_base=0):
    return _run_unicorn_state(
        code, list(init) if init is not None else _default_init(), mem,
        mem_base, code_base, xmm_init, gs_base)


def run_daedalus(code: bytes, init, mem=None, mem_base=MEM_BASE,
                  lift_base=BASE, image_base=0, *, optimize_flags=True,
                  gs_base=0, ranges=None):
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=lift_base, optimize_flags=optimize_flags, ranges=ranges))
    ds = struct.unpack_from("<H", blob, 0)[0]
    data, prog = blob[2:2 + ds], blob[2 + ds:]
    vm = RefVM(prog, data, args=[],
               mem=(bytes(mem) if mem is not None else None), mem_base=mem_base)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        image_base & MASK64
    ).to_bytes(8, "little")
    vm.locals[L.GS_BASE:L.GS_BASE + 8] = (gs_base & MASK64).to_bytes(8, "little")
    vm.run()
    regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    flags = {f: int.from_bytes(vm.locals[off:off + 8], "little")
             for f, off in _FLAG_LOCAL.items()}
    out_mem = bytes(vm.mem) if mem is not None else None
    return regs, flags, out_mem


def run_daedalus_xmm(code: bytes, init=None, xmm_init=None, mem=None,
                     mem_base=MEM_BASE, lift_base=BASE, image_base=0, *,
                     optimize_flags=True, gs_base=0):
    init = list(init) if init is not None else _default_init()
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    if len(initial_xmm) != 16:
        raise ValueError("xmm_init must contain exactly 16 register values")
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=lift_base, optimize_flags=optimize_flags))
    ds = struct.unpack_from("<H", blob, 0)[0]
    data, prog = blob[2:2 + ds], blob[2 + ds:]
    vm = RefVM(prog, data, args=[],
               mem=(bytes(mem) if mem is not None else None), mem_base=mem_base)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
        offset = L.XMM_BASE + i * L.XMM_LANE_SIZE
        value = initial_xmm[i] & ((1 << 128) - 1)
        vm.locals[offset:offset + 16] = value.to_bytes(16, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        image_base & MASK64).to_bytes(8, "little")
    vm.locals[L.GS_BASE:L.GS_BASE + 8] = (gs_base & MASK64).to_bytes(8, "little")
    vm.run()
    regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    flags = {name: int.from_bytes(vm.locals[offset:offset + 8], "little")
             for name, offset in _FLAG_LOCAL.items()}
    xmms = [
        int.from_bytes(
            vm.locals[L.XMM_BASE + i * L.XMM_LANE_SIZE:
                      L.XMM_BASE + (i + 1) * L.XMM_LANE_SIZE], "little")
        for i in range(16)
    ]
    out_mem = bytes(vm.mem) if mem is not None else None
    return regs, flags, out_mem, xmms


def check_xmm(code: bytes, init=None, xmm_init=None,
              flags=("CF", "PF", "ZF", "SF", "OF"), *, mem=None,
              mem_base=MEM_BASE, lift_base=BASE, image_base=0,
              code_base=BASE, optimize_flags=True, gs_base=0):
    init = list(init) if init is not None else _default_init()
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    ur, uf, um, ux = run_unicorn_xmm(
        code, init, initial_xmm, mem, mem_base, code_base, gs_base)
    dr, df, dm, dx = run_daedalus_xmm(
        code, init, initial_xmm, mem, mem_base, lift_base, image_base,
        optimize_flags=optimize_flags, gs_base=gs_base)
    if mem is not None:
        assert um == dm, (f"memory mismatch:\n  unicorn ={um.hex()}\n"
                          f"  daedalus={dm.hex()}")
    for index, (native, lifted) in enumerate(zip(ur, dr)):
        assert native == lifted, (
            f"reg {L.GPR_NAMES[index]} mismatch: unicorn=0x{native:016X} "
            f"daedalus=0x{lifted:016X}")
    for index, (native, lifted) in enumerate(zip(ux, dx)):
        assert native == lifted, (
            f"xmm{index} mismatch: unicorn=0x{native:032X} "
            f"daedalus=0x{lifted:032X}")
    for flag in flags:
        assert uf[flag] == df[flag], (
            f"flag {flag} mismatch: unicorn={uf[flag]} daedalus={df[flag]}")
    return (ur, uf, ux), (dr, df, dx)


def check(code: bytes, init=None, flags=("CF", "PF", "ZF", "SF", "OF"), mem=None,
          mem_base=MEM_BASE, *, code_rva=BASE, runtime_image_base=0,
          optimize_flags=True, gs_base=0):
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
    ur, uf, um = run_unicorn(code, init, mem, mem_base, code_base=code_base,
                             gs_base=gs_base)
    dr, df, dm = run_daedalus(code, init, mem, mem_base,
                              lift_base=code_rva, image_base=runtime_image_base,
                              optimize_flags=optimize_flags, gs_base=gs_base)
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


def check_function_fragments(
        fragments, entry_rva: int, init=None,
        flags=("CF", "PF", "ZF", "SF", "OF"), *,
        runtime_image_base=0x140000000):
    """Differential-check one logical function split into disjoint fragments.

    ``fragments`` is a sorted sequence of ``(RVA, bytes)`` pairs. Unicorn maps
    each fragment at its own image RVA, while the lifter receives their bytes
    concatenated in sorted order plus the matching range layout. GPRs, flags,
    and the backing stack must match after one balanced outer RET.
    """
    fragments = tuple(fragments)
    if not fragments or any(len(blob) == 0 for _rva, blob in fragments):
        raise ValueError("fragments must be nonempty")
    ranges = tuple((rva, len(blob)) for rva, blob in fragments)
    if ranges != tuple(sorted(ranges)):
        raise ValueError("fragments must be sorted by RVA")
    for previous, current in zip(ranges, ranges[1:]):
        if current[0] < previous[0] + previous[1]:
            raise ValueError("fragments overlap")
    if entry_rva not in {rva for rva, _size in ranges}:
        raise ValueError("entry_rva must start one fragment")

    init = list(init) if init is not None else _default_init()
    entry_rsp = init[L.GPR_NAMES.index("rsp")] & MASK64
    stack_base = STACK - 0x1000
    stack = bytearray(0x2000)
    if not stack_base <= entry_rsp <= stack_base + len(stack) - 8:
        raise ValueError("function oracle requires RSP inside its mapped stack")
    max_end = max(rva + len(blob) for rva, blob in fragments)
    entry_va = (runtime_image_base + entry_rva) & MASK64
    sentinel = (runtime_image_base + max_end) & MASK64
    struct.pack_into("<Q", stack, entry_rsp - stack_base, sentinel)

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped = set()
    for rva, blob in fragments:
        va = runtime_image_base + rva
        _map_span(mu, va, va + len(blob), mapped)
    _map_span(mu, stack_base, stack_base + len(stack), mapped)
    for rva, blob in fragments:
        mu.mem_write(runtime_image_base + rva, bytes(blob))
    mu.mem_write(stack_base, bytes(stack))
    mu.reg_write(UC_X86_REG_EFLAGS, 0x2)
    for reg, value in zip(_UC_REGS, init):
        mu.reg_write(reg, value & MASK64)
    mu.emu_start(entry_va, sentinel)
    ur = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    if ur[L.GPR_NAMES.index("rsp")] != entry_rsp + 8:
        raise AssertionError("x64 function did not return with one balanced outer RET")
    ur[L.GPR_NAMES.index("rsp")] = entry_rsp
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    uf = {name: (ef >> bit) & 1 for name, bit in FLAG_BIT.items()}
    um = bytes(mu.mem_read(stack_base, len(stack)))

    code = b"".join(bytes(blob) for _rva, blob in fragments)
    dr, df, dm = run_daedalus(
        code, init, stack, stack_base,
        lift_base=entry_rva, image_base=runtime_image_base,
        ranges=ranges,
    )
    for index in range(16):
        assert ur[index] == dr[index], (
            f"reg {L.GPR_NAMES[index]} mismatch: unicorn=0x{ur[index]:016X} "
            f"daedalus=0x{dr[index]:016X}")
    for flag in flags:
        assert uf[flag] == df[flag], (
            f"flag {flag} mismatch: unicorn={uf[flag]} daedalus={df[flag]}")
    assert um == dm, f"stack mismatch:\n  unicorn ={um.hex()}\n  daedalus={dm.hex()}"
    return (ur, uf), (dr, df)


def check_function_exits(code: bytes, init=None,
                         flags=("CF", "PF", "ZF", "SF", "OF"), *,
                         code_rva=BASE, runtime_image_base=0, slots=None):
    """Differential-check a function that leaves by RET or by a tail jump.

    Unicorn runs until control first leaves the function's bytes: the outer
    RET reaches a sentinel just beyond the function, a tail jump reaches its
    target (pointer slots named in `slots` -- {slot RVA: target VA} -- are
    mapped and filled). The VM must HALT with TAIL_TARGET equal to the VA
    Unicorn jumped to (0 for the RET), the same GPRs and flags, the same
    stack image, and RSP equal to the entry RSP for a tail jump (the frame is
    gone, the caller's return address is still on top) or normalized by the
    single boundary pop for a RET. Returns the exit VA (0 for RET)."""
    from unicorn import UC_HOOK_CODE
    from unicorn.x86_const import UC_X86_REG_RIP

    init = list(init) if init is not None else _default_init()
    entry_rsp = init[L.GPR_NAMES.index("rsp")] & MASK64
    stack_base = STACK - 0x1000
    stack = bytearray(0x2000)
    code_va = (runtime_image_base + code_rva) & MASK64
    sentinel = code_va + len(code)
    struct.pack_into("<Q", stack, entry_rsp - stack_base, sentinel)

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped = set()

    def map_page(address):
        page = address & ~0xFFF
        if page not in mapped:
            mu.mem_map(page, 0x1000)
            mapped.add(page)

    for address in range(code_va & ~0xFFF, sentinel + 1, 0x1000):
        map_page(address)
    map_page(sentinel)
    mu.mem_map(stack_base, len(stack))
    mu.mem_write(stack_base, bytes(stack))
    mu.mem_write(code_va, code)
    for slot_rva, target in (slots or {}).items():
        slot_va = runtime_image_base + slot_rva
        map_page(slot_va)
        mu.mem_write(slot_va, struct.pack("<Q", target & MASK64))
    exit_va = []

    def on_code(uc, address, size, _data):
        if not code_va <= address < code_va + len(code):
            exit_va.append(address)
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    # The hook fires only for mapped code, so map every direct tail target.
    for instruction in L._decode_exact(code, code_rva):
        kind = L._tail_exit_kind(instruction, code_rva, code_rva + len(code))
        if kind and kind[0] == "direct":
            map_page(runtime_image_base + kind[1])
    for target in (slots or {}).values():
        map_page(target)
    mu.reg_write(UC_X86_REG_EFLAGS, 0x2)
    for reg, val in zip(_UC_REGS, init):
        mu.reg_write(reg, val & MASK64)
    mu.emu_start(code_va, 0)
    assert exit_va, "unicorn did not leave the function"
    ur = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    uf = {f: (ef >> b) & 1 for f, b in FLAG_BIT.items()}
    um = bytes(mu.mem_read(stack_base, len(stack)))
    rsp_index = L.GPR_NAMES.index("rsp")
    if exit_va[0] == sentinel:
        assert ur[rsp_index] == entry_rsp + 8, "unbalanced outer RET"
        ur[rsp_index] = entry_rsp
        expected_tail = 0
    else:
        assert ur[rsp_index] == entry_rsp, "tail jump with an unbalanced frame"
        expected_tail = exit_va[0]

    blob = daedalus_asm.assemble(L.lift_function(code, base=code_rva))
    ds = struct.unpack_from("<H", blob, 0)[0]
    image = None
    if slots:
        # The VM reads pointer slots from its modeled memory: give it the
        # stack plus one page holding the slots (all slots must share it).
        pages = {(runtime_image_base + rva) & ~0xFFF for rva in slots}
        assert len(pages) == 1, "oracle models pointer slots on one page"
        image = pages.pop()
    regions = []
    if image is not None:
        slot_page = bytearray(0x1000)
        for slot_rva, target in slots.items():
            struct.pack_into("<Q", slot_page, runtime_image_base + slot_rva - image,
                             target & MASK64)
        regions.append((image, bytes(slot_page)))
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[], mem=bytes(stack),
               mem_base=stack_base, regions=regions)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        runtime_image_base & MASK64).to_bytes(8, "little")
    halt = vm.run()
    assert halt == 0, f"lifted function HALTed with {halt}"
    dr = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    df = {f: int.from_bytes(vm.locals[off:off + 8], "little")
          for f, off in _FLAG_LOCAL.items()}
    tail = int.from_bytes(vm.locals[L.TAIL_TARGET:L.TAIL_TARGET + 8], "little")
    assert tail == expected_tail, (
        f"tail target mismatch: unicorn=0x{expected_tail:X} daedalus=0x{tail:X}")
    for i in range(16):
        assert ur[i] == dr[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{ur[i]:016X} "
            f"daedalus=0x{dr[i]:016X}")
    for flag in flags:
        assert uf[flag] == df[flag], (
            f"flag {flag} mismatch: unicorn={uf[flag]} daedalus={df[flag]}")
    assert um == bytes(vm.mem), "stack mismatch"
    return expected_tail


# ---------------------------------------------------------------------------
# Native call-out oracle (`call_import`).
#
# Ground truth: Unicorn runs the selected function AND its native callees on
# one stack, exactly like the original binary. Candidate: the reference VM runs
# the lifted bytecode; each `call_import` is serviced by `UnicornCallout`, which
# reproduces the runtime contract of stub/src/daedalus_x64_callout.asm:
#   * the callee runs on a separate stack whose argument area is a copy of the
#     `window_qwords` qwords at the guest RSP (home space + stack arguments);
#   * every guest GPR except RSP and the arithmetic flags go in; every GPR
#     except RSP and the callee's flags come back;
#   * XMM0-XMM5 (the Win64 volatile vector argument/return registers) are
#     synchronized from the VM-local XMM state into the callee and back;
#     XMM6-XMM15 remain VM-local across the call because the Win64 ABI makes
#     them nonvolatile;
#   * pointer writes into guest memory land directly; a byte the callee changed
#     in its own argument-area copy is written back to the guest window.
# The only state allowed to differ is guest-stack memory below the call-time
# RSP that the native callee (or the CALL's own return-address push) wrote last:
# that memory is dead once the callee returns, and the call-out deliberately
# runs the callee elsewhere.
# ---------------------------------------------------------------------------

CALLOUT_STACK_BASE = 0x600000
CALLOUT_STACK_SIZE = 0x4000
CALLOUT_SENTINEL = 0x7F0000          # mapped, never executed: callee return
_XMM_REGS = None


def _xmm_regs():
    global _XMM_REGS
    if _XMM_REGS is None:
        from unicorn.x86_const import (
            UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2,
            UC_X86_REG_XMM3, UC_X86_REG_XMM4, UC_X86_REG_XMM5)
        _XMM_REGS = [UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2,
                     UC_X86_REG_XMM3, UC_X86_REG_XMM4, UC_X86_REG_XMM5]
    return _XMM_REGS


def _map_span(mu, lo, hi, mapped):
    page = lo & ~0xFFF
    while page < hi:
        if page not in mapped:
            mu.mem_map(page, 0x1000)
            mapped.add(page)
        page += 0x1000


class _NativeImage:
    """Caller + callee code + pointer slots placed at image RVAs."""

    def __init__(self, image_base, code_rva, code, callees, slots):
        self.image_base = image_base
        self.code_rva = code_rva
        self.code = code
        self.callees = dict(callees)
        self.slots = dict(slots)

    def blobs(self):
        out = [(self.image_base + self.code_rva, self.code)]
        out += [(self.image_base + rva, blob) for rva, blob in self.callees.items()]
        out += [
            (self.image_base + rva,
             struct.pack("<Q", (self.image_base + target) & MASK64))
            for rva, target in self.slots.items()
        ]
        return out

    def install(self, mu, mapped):
        for va, blob in self.blobs():
            _map_span(mu, va, va + max(len(blob), 1), mapped)
        for va, blob in self.blobs():
            mu.mem_write(va, bytes(blob))


class UnicornCallout:
    """Reference model of the native call-out used by RefVM `call_import`."""

    def __init__(self, image, stack_base, data_regions, xmm, expected_returns):
        self.image = image
        self.stack_base = stack_base
        self.data_regions = data_regions          # [(base, size)]
        self.xmm = list(xmm)
        self.expected_returns = frozenset(expected_returns)
        self.calls = []

    def __call__(self, vm, target, return_va, window_qwords):
        if return_va not in self.expected_returns:
            raise AssertionError(
                f"call_import published return VA 0x{return_va:X}, which is not "
                "the next instruction of a native CALL in the original code"
            )
        regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little")
                for i in range(16)]
        guest_rsp = regs[4]
        flags = {name: int.from_bytes(vm.locals[off:off + 8], "little") & 1
                 for name, off in _FLAG_LOCAL.items()}
        window = window_qwords * 8
        stack_off = guest_rsp - self.stack_base
        if stack_off < 0 or stack_off + window > len(vm.mem):
            raise AssertionError("call_import window leaves the modeled guest stack")
        snapshot = bytes(vm.mem[stack_off:stack_off + window])

        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        mapped = set()
        self.image.install(mu, mapped)
        _map_span(mu, self.stack_base, self.stack_base + len(vm.mem), mapped)
        mu.mem_write(self.stack_base, bytes(vm.mem))
        for (base, blob) in vm.regions:
            _map_span(mu, base, base + len(blob), mapped)
            mu.mem_write(base, bytes(blob))
        _map_span(mu, CALLOUT_STACK_BASE,
                  CALLOUT_STACK_BASE + CALLOUT_STACK_SIZE, mapped)
        _map_span(mu, CALLOUT_SENTINEL, CALLOUT_SENTINEL + 1, mapped)
        area = (CALLOUT_STACK_BASE + CALLOUT_STACK_SIZE - window - 0x40) & ~0xF
        callee_rsp = area - 8
        mu.mem_write(area, snapshot)
        mu.mem_write(callee_rsp, struct.pack("<Q", CALLOUT_SENTINEL))
        for index, reg in enumerate(_UC_REGS):
            mu.reg_write(reg, callee_rsp if index == 4 else regs[index])
        eflags = 0x2
        for name, bit in FLAG_BIT.items():
            eflags |= flags[name] << bit
        mu.reg_write(UC_X86_REG_EFLAGS, eflags)
        current_xmm = []
        for index in range(6):
            off = L.XMM_BASE + index * L.XMM_LANE_SIZE
            current_xmm.append(int.from_bytes(vm.locals[off:off + 16], "little"))
        for reg, value in zip(_xmm_regs(), current_xmm):
            mu.reg_write(reg, value)
        mu.emu_start(target, CALLOUT_SENTINEL)
        if mu.reg_read(UC_X86_REG_RSP) != callee_rsp + 8:
            raise AssertionError("native callee returned with an unbalanced stack")
        for index, reg in enumerate(_UC_REGS):
            if index != 4:
                vm.locals[index * 8:index * 8 + 8] = (
                    mu.reg_read(reg) & MASK64).to_bytes(8, "little")
        ef = mu.reg_read(UC_X86_REG_EFLAGS)
        for name, bit in FLAG_BIT.items():
            off = _FLAG_LOCAL[name]
            vm.locals[off:off + 8] = ((ef >> bit) & 1).to_bytes(8, "little")
        self.xmm = [mu.reg_read(reg) for reg in _xmm_regs()]
        for index, value in enumerate(self.xmm):
            off = L.XMM_BASE + index * L.XMM_LANE_SIZE
            vm.locals[off:off + 16] = (value & ((1 << 128) - 1)).to_bytes(16, "little")
        # Pointer writes land directly in guest memory ...
        vm.mem[:] = bytes(mu.mem_read(self.stack_base, len(vm.mem)))
        for index, (base, blob) in enumerate(vm.regions):
            vm.regions[index] = (base, bytearray(mu.mem_read(base, len(blob))))
        # ... and argument-area bytes the callee changed are written back.
        after = bytes(mu.mem_read(area, window))
        for index in range(window):
            if after[index] != snapshot[index]:
                vm.mem[stack_off + index] = after[index]
        self.calls.append((target, return_va, window_qwords))


def check_native_calls(code: bytes, init=None,
                       flags=("CF", "PF", "ZF", "SF", "OF"), *,
                       callees, slots=(), data=None, xmm=None,
                       code_rva=BASE, runtime_image_base=0x140000000,
                       strict_frame=True):
    """Differential-check a complete function whose CALLs leave the extent.

    `callees` maps image RVAs to native callee code, `slots` maps pointer-slot
    RVAs to target RVAs (an IAT-like table read by `call [rip+disp]`), `data`
    seeds a writable heap region at MEM_BASE, and `xmm` seeds volatile
    XMM0-XMM5. Unicorn runs everything
    natively; the VM runs the lifted bytecode with `UnicornCallout`. GPRs, the
    requested flags, XMM0-XMM5, the heap, the pointer slots and the guest stack
    must match, except guest-stack bytes below a call-time RSP that a native
    callee (or the CALL's return-address push) wrote last.
    """
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_RIP

    init = list(init) if init is not None else _default_init()
    slots = dict(slots)
    callees = dict(callees)
    xmm = list(xmm) if xmm is not None else [0] * 6
    entry_rsp = init[L.GPR_NAMES.index("rsp")] & MASK64
    stack_base = STACK - 0x1000
    stack = bytearray(0x2000)
    if not stack_base + 0x100 <= entry_rsp <= stack_base + len(stack) - 0x100:
        raise ValueError("native-call oracle requires RSP inside its mapped stack")
    code_va = runtime_image_base + code_rva
    struct.pack_into("<Q", stack, entry_rsp - stack_base, code_va + len(code))
    image = _NativeImage(runtime_image_base, code_rva, code, callees, slots)

    analysis = L._analyze_internal_calls(
        L._decode_exact(code, code_rva), code_rva, code_rva + len(code),
        strict_frame=strict_frame,
    )
    external = {site.rva: site for site in analysis.external_calls}
    if not external:
        raise ValueError("check_native_calls needs at least one native call")
    expected_returns = {runtime_image_base + site.return_rva for site in external.values()}

    # ---- ground truth: everything native on one stack ----------------------
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped = set()
    image.install(mu, mapped)
    _map_span(mu, stack_base, stack_base + len(stack), mapped)
    mu.mem_write(stack_base, bytes(stack))
    if data is not None:
        _map_span(mu, MEM_BASE, MEM_BASE + len(data), mapped)
        mu.mem_write(MEM_BASE, bytes(data))
    mu.reg_write(UC_X86_REG_EFLAGS, 0x2)
    for reg, value in zip(_UC_REGS, init):
        mu.reg_write(reg, value & MASK64)
    for reg, value in zip(_xmm_regs(), xmm):
        mu.reg_write(reg, value)
    floor = [None]
    last_writer = {}

    def on_code(uc, address, size, _user):
        site = external.get(address - runtime_image_base)
        if site is not None:
            floor[0] = uc.reg_read(UC_X86_REG_RSP)

    def on_write(uc, _access, address, size, _value, _user):
        if not stack_base <= address < stack_base + len(stack):
            return
        rip = uc.reg_read(UC_X86_REG_RIP)
        in_caller = code_va <= rip < code_va + len(code)
        is_call = in_caller and (rip - runtime_image_base) in external
        dead = (not in_caller or is_call) and floor[0] is not None and address < floor[0]
        for byte in range(address, address + size):
            last_writer[byte] = "dead" if dead else "live"

    mu.hook_add(UC_HOOK_CODE, on_code, begin=code_va, end=code_va + len(code) - 1)
    mu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    mu.emu_start(code_va, code_va + len(code))
    native_regs = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    if native_regs[4] != entry_rsp + 8:
        raise AssertionError("x64 function did not return with one balanced outer RET")
    native_regs[4] = entry_rsp
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    native_flags = {name: (ef >> bit) & 1 for name, bit in FLAG_BIT.items()}
    native_xmm = [mu.reg_read(reg) for reg in _xmm_regs()]
    native_stack = bytearray(mu.mem_read(stack_base, len(stack)))
    native_data = bytes(mu.mem_read(MEM_BASE, len(data))) if data is not None else None
    native_slots = {rva: bytes(mu.mem_read(runtime_image_base + rva, 8)) for rva in slots}

    # ---- candidate: lifted bytecode + call-out model -----------------------
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=code_rva, strict_frame=strict_frame))
    ds = struct.unpack_from("<H", blob, 0)[0]
    regions = [(runtime_image_base + rva, struct.pack(
        "<Q", (runtime_image_base + target) & MASK64)) for rva, target in slots.items()]
    if data is not None:
        regions.append((MEM_BASE, bytes(data)))
    callout = UnicornCallout(
        image, stack_base, [], xmm, expected_returns
    )
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[], mem=bytes(stack),
               mem_base=stack_base, callout=callout, regions=regions)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    for i in range(6):
        off = L.XMM_BASE + i * L.XMM_LANE_SIZE
        vm.locals[off:off + 16] = (xmm[i] & ((1 << 128) - 1)).to_bytes(16, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        runtime_image_base & MASK64).to_bytes(8, "little")
    halt = vm.run()
    if halt != 0:
        raise AssertionError(f"lifted function HALTed with {halt}")
    vm_regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    vm_flags = {name: int.from_bytes(vm.locals[off:off + 8], "little")
                for name, off in _FLAG_LOCAL.items()}

    for i in range(16):
        assert native_regs[i] == vm_regs[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{native_regs[i]:016X} "
            f"daedalus=0x{vm_regs[i]:016X}")
    for name in flags:
        assert native_flags[name] == vm_flags[name], (
            f"flag {name} mismatch: unicorn={native_flags[name]} daedalus={vm_flags[name]}")
    for index in range(6):
        assert native_xmm[index] == callout.xmm[index], (
            f"xmm{index} mismatch: unicorn=0x{native_xmm[index]:032X} "
            f"daedalus=0x{callout.xmm[index]:032X}")
    vm_stack = bytearray(vm.mem)
    for byte, writer in last_writer.items():
        if writer == "dead":
            native_stack[byte - stack_base] = 0
            vm_stack[byte - stack_base] = 0
    assert native_stack == vm_stack, (
        "stack mismatch:\n  unicorn ="
        f"{native_stack.hex()}\n  daedalus={vm_stack.hex()}")
    vm_regions = {base: bytes(blob) for base, blob in vm.regions}
    for rva, value in native_slots.items():
        assert vm_regions[runtime_image_base + rva] == value, f"slot 0x{rva:X} mismatch"
    if data is not None:
        assert vm_regions[MEM_BASE] == native_data, "heap data mismatch"
    return {
        "calls": list(callout.calls),
        "analysis": analysis,
        "native_regs": native_regs,
    }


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
