"""Differential oracle for the x64 lifter.

Ground truth = Unicorn executing the original x64. Candidate = the Daedalus
reference interpreter executing the lifted bytecode. The 16 GPRs (and the
requested flags) must match exactly, or the lift is wrong. This is the ONLY thing
that makes the lifter trustworthy -- a mis-lift that changes behaviour would brick
a packed app, so nothing lands without an oracle pass.

Every check also requires the lifted program to HALT with 0 where the x64 ran
to completion (`check` additionally compares all sixteen XMM registers), and
`check_fault` requires the same #DE, with the same Windows status, at the same
instruction. `init_flags` seeds CF/PF/ZF/SF/OF identically in both engines;
without it both start with every flag clear, which hides any lift that drops
an incoming flag (tests/test_lifter_random_state.py seeds them at random).

The reference VM serves two synthetic address windows from its own state
(locals at 0x10000, data at 0x20000), so a guest access there would alias
the VM instead of guest memory. The oracle refuses any layout that maps guest
memory there in either engine (ValueError); with nothing mapped, such an
access faults in Unicorn and the comparison fails.
"""
from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
sys.path.insert(0, str(ROOT / "lifter"))

import daedalus_asm  # noqa: E402
import daedalus_fp  # noqa: E402
import daedalus_ref  # noqa: E402
from daedalus_ref import RefVM  # noqa: E402
import x64_lifter as L  # noqa: E402

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64  # noqa: E402
from unicorn import x86_const as _uc_x86  # noqa: E402
from unicorn.x86_const import (  # noqa: E402
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_EFLAGS, UC_X86_REG_MXCSR)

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


def _initial_eflags(init_flags=None) -> int:
    """RFLAGS for a Unicorn run: reserved bit 1 plus the requested CF/PF/ZF/
    SF/OF. `init_flags` maps flag names to 0/1; None clears every flag."""
    eflags = 0x2
    for name, value in (init_flags or {}).items():
        if name not in FLAG_BIT:
            raise ValueError(f"init_flags: unknown flag {name!r}")
        eflags |= (int(value) & 1) << FLAG_BIT[name]
    return eflags


def _seed_vm_flags(vm, init_flags=None) -> None:
    """The reference VM's flag locals, seeded exactly like _initial_eflags."""
    _initial_eflags(init_flags)                       # validates the names
    for name, offset in _FLAG_LOCAL.items():
        value = int((init_flags or {}).get(name, 0)) & 1
        vm.locals[offset:offset + 8] = value.to_bytes(8, "little")


def _refvm_windows(vm):
    """[(lo, hi)) address windows the reference VM serves from its OWN state:
    the locals (guest register file, flags, scratch) handed out by local_addr
    and the program data handed out by data_addr. The reference VM resolves
    these before any guest region, so a guest access there would read or
    write the VM itself instead of guest memory."""
    local_base = getattr(daedalus_ref, "_LOCAL_BASE", 0x10000)
    data_base = getattr(daedalus_ref, "_DATA_BASE", 0x20000)
    local_size = getattr(daedalus_ref, "DVM_LOCAL_SIZE", len(vm.locals))
    return ((local_base, local_base + local_size),
            (data_base, data_base + max(len(vm.data), 1)))


def _guard_guest_regions(vm) -> None:
    """Refuse an oracle layout that places guest memory over the reference
    VM's own address windows (they would alias, not model, that memory).

    Guest accesses to those windows from any other layout are caught by the
    comparison: Unicorn maps nothing there, so the x64 faults, and no check
    passes a run in which the x64 faults on memory."""
    regions = list(vm.regions)
    if vm.mem is not None:
        regions.append((vm.mem_base, vm.mem))
    for base, blob in regions:
        lo, hi = base, base + max(len(blob), 1)
        for window_lo, window_hi in _refvm_windows(vm):
            if lo < window_hi and window_lo < hi:
                raise ValueError(
                    f"guest region 0x{lo:X}..0x{hi:X} overlaps the reference "
                    f"VM's own address window 0x{window_lo:X}..0x{window_hi:X}")


# The data window spans at most a 16-bit data segment.
_DATA_WINDOW_MAX = 0x10000


def _guard_unicorn_layout(mu) -> None:
    """Refuse a Unicorn layout that maps memory inside the reference VM's own
    windows: an x64 access there would succeed natively and alias the VM's
    state in the reference run. With nothing mapped there, such an access
    faults natively and the comparison fails."""
    local_base = getattr(daedalus_ref, "_LOCAL_BASE", 0x10000)
    data_base = getattr(daedalus_ref, "_DATA_BASE", 0x20000)
    local_size = getattr(daedalus_ref, "DVM_LOCAL_SIZE", 1024)
    windows = ((local_base, local_base + local_size),
               (data_base, data_base + _DATA_WINDOW_MAX))
    for begin, end, _perms in mu.mem_regions():          # `end` is inclusive
        for window_lo, window_hi in windows:
            if begin < window_hi and window_lo <= end:
                raise ValueError(
                    f"unicorn maps 0x{begin:X}..0x{end:X}, inside the reference "
                    f"VM's own address window 0x{window_lo:X}..0x{window_hi:X}")


def _new_refvm(blob: bytes, **kwargs) -> RefVM:
    """A reference VM for an assembled [u16 ds][data][code] blob, with the
    oracle's CPUID/XGETBV models and the guest-region guard."""
    ds = struct.unpack_from("<H", blob, 0)[0]
    kwargs.setdefault("cpuid", unicorn_cpuid)
    kwargs.setdefault("xgetbv", unicorn_xgetbv)
    kwargs.setdefault("bsr32", unicorn_bsr32)
    vm = RefVM(blob[2 + ds:], blob[2:2 + ds], args=[], **kwargs)
    _guard_guest_regions(vm)
    return vm


_CPUID_CODE_BASE = 0x1000
_CPUID_CACHE: dict[tuple[int, int], tuple[int, int, int, int]] = {}


def unicorn_cpuid(leaf: int, subleaf: int) -> tuple[int, int, int, int]:
    """CPUID as Unicorn's emulated CPU answers it: the reference VM's model
    for the `cpuid` opcode, so lifted code sees the same CPU as the Unicorn
    side of the oracle. (The native interpreter executes the host's CPUID;
    the native harness tests compare against the host instead.)"""
    key = (leaf & 0xFFFFFFFF, subleaf & 0xFFFFFFFF)
    cached = _CPUID_CACHE.get(key)
    if cached is None:
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        mu.mem_map(_CPUID_CODE_BASE, 0x1000)
        code = b"\x0f\xa2"                         # cpuid
        mu.mem_write(_CPUID_CODE_BASE, code)
        mu.reg_write(UC_X86_REG_RAX, key[0])
        mu.reg_write(UC_X86_REG_RCX, key[1])
        mu.emu_start(_CPUID_CODE_BASE, _CPUID_CODE_BASE + len(code))
        cached = tuple(mu.reg_read(reg) & 0xFFFFFFFF for reg in (
            UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX))
        _CPUID_CACHE[key] = cached
    return cached


def unicorn_xgetbv(xcr: int) -> int:
    """XGETBV as Unicorn's emulated CPU answers it (the reference VM's model
    for the `xgetbv` opcode). An XCR Unicorn faults on is a VM fault."""
    from daedalus_ref import DaedalusError
    from unicorn import UcError

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(_CPUID_CODE_BASE, 0x1000)
    code = b"\x0f\x01\xd0"                         # xgetbv
    mu.mem_write(_CPUID_CODE_BASE, code)
    mu.reg_write(UC_X86_REG_RCX, xcr & 0xFFFFFFFF)
    try:
        mu.emu_start(_CPUID_CODE_BASE, _CPUID_CODE_BASE + len(code))
    except UcError as exc:
        raise DaedalusError(f"xgetbv({xcr:#x}) faults") from exc
    return ((mu.reg_read(UC_X86_REG_RDX) & 0xFFFFFFFF) << 32
            | (mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF))


def unicorn_bsr32(destination: int, source: int) -> int:
    """`bsr eax, ecx` as Unicorn's emulated CPU runs it with RAX = destination
    (the reference VM's model for the `bsr32` opcode, so lifted code agrees
    with the Unicorn side of the oracle; the native harness compares the
    interpreter with the host CPU instead)."""
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(_CPUID_CODE_BASE, 0x1000)
    code = b"\x0f\xbd\xc1"                     # bsr eax, ecx
    mu.mem_write(_CPUID_CODE_BASE, code)
    mu.reg_write(UC_X86_REG_RAX, destination & ((1 << 64) - 1))
    mu.reg_write(UC_X86_REG_RCX, source & 0xFFFFFFFF)
    mu.emu_start(_CPUID_CODE_BASE, _CPUID_CODE_BASE + len(code))
    return mu.reg_read(UC_X86_REG_RAX)


def _run_unicorn_state(code: bytes, init, mem=None, mem_base=MEM_BASE,
                       code_base=BASE, xmm_init=None, gs_base=0, init_flags=None):
    return _run_unicorn_fp_state(
        code, init, mem, mem_base, code_base, xmm_init, gs_base,
        init_flags=init_flags)[:4]


def _new_unicorn(code: bytes, init, mem=None, mem_base=MEM_BASE, code_base=BASE,
                 xmm_init=None, gs_base=0, mxcsr=None, init_flags=None):
    """A Unicorn engine loaded with the code, the stack, the optional memory
    region and the initial GPR/XMM/flag/MXCSR state, ready to run."""
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    if mxcsr is not None:
        mu.reg_write(UC_X86_REG_MXCSR, mxcsr)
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
    _guard_unicorn_layout(mu)
    mu.reg_write(UC_X86_REG_EFLAGS, _initial_eflags(init_flags))
    for reg, val in zip(_UC_REGS, init):
        mu.reg_write(reg, val & MASK64)
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    if len(initial_xmm) != 16:
        raise ValueError("xmm_init must contain exactly 16 register values")
    for reg, val in zip(_UC_XMMS, initial_xmm):
        mu.reg_write(reg, val & ((1 << 128) - 1))
    return mu


def _read_unicorn(mu, mem=None, mem_base=MEM_BASE):
    regs = [mu.reg_read(reg) & MASK64 for reg in _UC_REGS]
    xmms = [mu.reg_read(reg) & ((1 << 128) - 1) for reg in _UC_XMMS]
    ef = mu.reg_read(UC_X86_REG_EFLAGS)
    flags = {f: (ef >> b) & 1 for f, b in FLAG_BIT.items()}
    out_mem = bytes(mu.mem_read(mem_base, len(mem))) if mem is not None else None
    return regs, flags, out_mem, xmms, mu.reg_read(UC_X86_REG_MXCSR)


def _run_unicorn_fp_state(code: bytes, init, mem=None, mem_base=MEM_BASE,
                          code_base=BASE, xmm_init=None, gs_base=0, mxcsr=None,
                          *, init_flags=None):
    """Like _run_unicorn_state, plus MXCSR in (when given) and out. A fresh
    engine otherwise keeps Unicorn's own MXCSR of 0, which it treats as
    round-to-nearest with nothing raised."""
    mu = _new_unicorn(code, init, mem, mem_base, code_base, xmm_init, gs_base,
                      mxcsr, init_flags)
    mu.emu_start(code_base, code_base + len(code))
    return _read_unicorn(mu, mem, mem_base)


def run_unicorn(code: bytes, init, mem=None, mem_base=MEM_BASE, code_base=BASE,
                gs_base=0, *, init_flags=None):
    regs, flags, out_mem, _xmms = _run_unicorn_state(
        code, init, mem, mem_base, code_base, gs_base=gs_base,
        init_flags=init_flags)
    return regs, flags, out_mem


def run_unicorn_xmm(code: bytes, init=None, xmm_init=None, mem=None,
                    mem_base=MEM_BASE, code_base=BASE, gs_base=0, *,
                    init_flags=None):
    return _run_unicorn_state(
        code, list(init) if init is not None else _default_init(), mem,
        mem_base, code_base, xmm_init, gs_base, init_flags=init_flags)


@dataclass
class VmRun:
    """Final state of one reference-VM run of a lifted program."""

    regs: list
    flags: dict
    mem: bytes | None
    xmm: list
    mxcsr: int
    halt: int            # 0, or a nonzero x64_lifter.HALT_* status
    guest_rip: int       # GUEST_RIP local: RVA of the last published instruction


def run_vm(code: bytes, init=None, mem=None, mem_base=MEM_BASE, lift_base=BASE,
           image_base=0, *, optimize_flags=True, gs_base=0, ranges=None,
           xmm_init=None, mxcsr=None, init_flags=None) -> VmRun:
    """Lift `code`, run it on the reference VM from the given state and
    return everything the oracle compares, including the HALT status."""
    init = list(init) if init is not None else _default_init()
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    if len(initial_xmm) != 16:
        raise ValueError("xmm_init must contain exactly 16 register values")
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=lift_base, optimize_flags=optimize_flags, ranges=ranges))
    vm = _new_refvm(blob, mem=(bytes(mem) if mem is not None else None),
                    mem_base=mem_base)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
        offset = L.XMM_BASE + i * L.XMM_LANE_SIZE
        value = initial_xmm[i] & ((1 << 128) - 1)
        vm.locals[offset:offset + 16] = value.to_bytes(16, "little")
    _seed_vm_flags(vm, init_flags)
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        image_base & MASK64).to_bytes(8, "little")
    vm.locals[L.GS_BASE:L.GS_BASE + 8] = (gs_base & MASK64).to_bytes(8, "little")
    if mxcsr is not None:
        vm.mxcsr = mxcsr
    halt = vm.run()
    return VmRun(
        regs=[int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)],
        flags={name: int.from_bytes(vm.locals[offset:offset + 8], "little")
               for name, offset in _FLAG_LOCAL.items()},
        mem=bytes(vm.mem) if mem is not None else None,
        xmm=[int.from_bytes(vm.locals[L.XMM_BASE + i * L.XMM_LANE_SIZE:
                                      L.XMM_BASE + (i + 1) * L.XMM_LANE_SIZE],
                            "little")
             for i in range(16)],
        mxcsr=vm.mxcsr,
        halt=halt,
        guest_rip=int.from_bytes(vm.locals[L.GUEST_RIP:L.GUEST_RIP + 8], "little"),
    )


def _require_clean_halt(run: VmRun) -> None:
    """The x64 ran to completion, so the lifted program must too."""
    assert run.halt == 0, (
        f"lifted code HALTed with status {run.halt} at guest RVA "
        f"0x{run.guest_rip:X}, but the x64 completed without a fault")


def run_daedalus(code: bytes, init, mem=None, mem_base=MEM_BASE,
                  lift_base=BASE, image_base=0, *, optimize_flags=True,
                  gs_base=0, ranges=None, init_flags=None):
    run = run_vm(code, init, mem, mem_base, lift_base, image_base,
                 optimize_flags=optimize_flags, gs_base=gs_base, ranges=ranges,
                 init_flags=init_flags)
    return run.regs, run.flags, run.mem


def run_daedalus_xmm(code: bytes, init=None, xmm_init=None, mem=None,
                     mem_base=MEM_BASE, lift_base=BASE, image_base=0, *,
                     optimize_flags=True, gs_base=0, init_flags=None,
                     require_clean_halt=False):
    return run_daedalus_fp(
        code, init, xmm_init, mem, mem_base, lift_base, image_base,
        optimize_flags=optimize_flags, gs_base=gs_base,
        init_flags=init_flags, require_clean_halt=require_clean_halt)[:4]


def run_daedalus_fp(code: bytes, init=None, xmm_init=None, mem=None,
                    mem_base=MEM_BASE, lift_base=BASE, image_base=0, *,
                    optimize_flags=True, gs_base=0, mxcsr=None, init_flags=None,
                    require_clean_halt=False):
    """run_daedalus_xmm with the reference VM's MXCSR in (when given) and out.
    `require_clean_halt` asserts the program HALTed with 0 (check_fp and
    check_xmm, whose x64 side ran to completion)."""
    run = run_vm(code, init, mem, mem_base, lift_base, image_base,
                 optimize_flags=optimize_flags, gs_base=gs_base,
                 xmm_init=xmm_init, mxcsr=mxcsr, init_flags=init_flags)
    if require_clean_halt:
        _require_clean_halt(run)
    return run.regs, run.flags, run.mem, run.xmm, run.mxcsr


_MXCSR_CONTROL = 0xFFC0          # DAZ, the six masks, RC, FTZ


def check_fp(code: bytes, init=None, xmm_init=None,
             flags=("CF", "PF", "ZF", "SF", "OF"), *, mxcsr=0x1F80,
             expect_mxcsr=None, unicorn_exempt_xmm_low=(), mem=None,
             mem_base=MEM_BASE, lift_base=BASE, image_base=0, code_base=BASE,
             optimize_flags=True, gs_base=0, init_flags=None):
    """check_xmm for code that computes under MXCSR.

    Both engines start with `mxcsr` (all six exceptions masked) and must agree
    on GPRs, XMM registers, flags and memory. Unicorn is only a partial
    witness here, and the oracle treats it as one:

      * it never sets an MXCSR status flag, so status is not compared against
        it. Pass `expect_mxcsr` (hardware truth: tests/vectors/
        fp64_hardware_v1.json, or daedalus_fp, which is held to that file) to
        pin the reference VM's final MXCSR;
      * its values differ from a real CPU in three documented corners
        (daedalus_fp.unicorn_divergence). A caller that hits one names the
        destination register in `unicorn_exempt_xmm_low`; only that register's
        low qword is then left out of the Unicorn comparison.

    The control bits must come back unchanged in both engines. Returns
    ((unicorn regs, flags, xmm), (daedalus regs, flags, xmm), final MXCSR of
    the reference VM)."""
    if mxcsr & ~daedalus_fp.MXCSR_WRITABLE or (
            mxcsr & daedalus_fp.MASKS) != daedalus_fp.MASKS:
        raise ValueError(
            f"check_fp needs a masked MXCSR, got 0x{mxcsr:X}: Unicorn does not "
            "raise SSE exceptions and the reference VM refuses unmasked modes")
    init = list(init) if init is not None else _default_init()
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    ur, uf, um, ux, unicorn_mxcsr = _run_unicorn_fp_state(
        code, init, mem, mem_base, code_base, initial_xmm, gs_base, mxcsr,
        init_flags=init_flags)
    dr, df, dm, dx, final_mxcsr = run_daedalus_fp(
        code, init, initial_xmm, mem, mem_base, lift_base, image_base,
        optimize_flags=optimize_flags, gs_base=gs_base, mxcsr=mxcsr,
        init_flags=init_flags, require_clean_halt=True)
    if mem is not None:
        assert um == dm, (f"memory mismatch:\n  unicorn ={um.hex()}\n"
                          f"  daedalus={dm.hex()}")
    for index, (native, lifted) in enumerate(zip(ur, dr)):
        assert native == lifted, (
            f"reg {L.GPR_NAMES[index]} mismatch: unicorn=0x{native:016X} "
            f"daedalus=0x{lifted:016X}")
    exempt = frozenset(unicorn_exempt_xmm_low)
    for index, (native, lifted) in enumerate(zip(ux, dx)):
        if index in exempt:
            native, lifted = native >> 64, lifted >> 64
        assert native == lifted, (
            f"xmm{index} mismatch: unicorn=0x{native:032X} "
            f"daedalus=0x{lifted:032X}")
    for flag in flags:
        assert uf[flag] == df[flag], (
            f"flag {flag} mismatch: unicorn={uf[flag]} daedalus={df[flag]}")
    assert unicorn_mxcsr & _MXCSR_CONTROL == mxcsr & _MXCSR_CONTROL, (
        f"unicorn changed MXCSR control bits: 0x{mxcsr:04X} -> 0x{unicorn_mxcsr:04X}")
    assert final_mxcsr & _MXCSR_CONTROL == mxcsr & _MXCSR_CONTROL, (
        f"lifted code changed MXCSR control bits: 0x{mxcsr:04X} -> 0x{final_mxcsr:04X}")
    assert final_mxcsr & mxcsr & daedalus_fp.STATUS == mxcsr & daedalus_fp.STATUS, (
        "lifted code cleared a sticky MXCSR status flag")
    if expect_mxcsr is not None:
        assert final_mxcsr == expect_mxcsr, (
            f"final MXCSR mismatch: expected=0x{expect_mxcsr:04X} "
            f"daedalus=0x{final_mxcsr:04X}")
    return (ur, uf, ux), (dr, df, dx), final_mxcsr


def check_xmm(code: bytes, init=None, xmm_init=None,
              flags=("CF", "PF", "ZF", "SF", "OF"), *, mem=None,
              mem_base=MEM_BASE, lift_base=BASE, image_base=0,
              code_base=BASE, optimize_flags=True, gs_base=0, init_flags=None):
    init = list(init) if init is not None else _default_init()
    initial_xmm = list(xmm_init) if xmm_init is not None else [0] * 16
    ur, uf, um, ux = run_unicorn_xmm(
        code, init, initial_xmm, mem, mem_base, code_base, gs_base,
        init_flags=init_flags)
    dr, df, dm, dx = run_daedalus_xmm(
        code, init, initial_xmm, mem, mem_base, lift_base, image_base,
        optimize_flags=optimize_flags, gs_base=gs_base, init_flags=init_flags,
        require_clean_halt=True)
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
          optimize_flags=True, gs_base=0, init_flags=None):
    """Assert the lifted bytecode matches Unicorn on regs, the given flags, all
    sixteen XMM registers and (when `mem` initial bytes are given) the final
    memory region, and that it HALTs with 0 (the x64 ran to completion).
    Raises AssertionError on any mismatch.

    `code_rva` / `runtime_image_base` place the code at a specific RVA under a
    specific (possibly ASLR-relocated) image base: Unicorn executes at
    `runtime_image_base + code_rva` while the VM lifts at `code_rva` with the
    IMAGE_BASE local set to `runtime_image_base`. The defaults reproduce the
    original preferred-base behaviour exactly. `init_flags` ({"CF": 1, ...})
    seeds the arithmetic flags of both engines; unnamed flags start clear."""
    init = list(init) if init is not None else _default_init()
    code_base = (runtime_image_base + code_rva) & MASK64
    ur, uf, um, ux, _mxcsr = _run_unicorn_fp_state(
        code, init, mem, mem_base, code_base, None, gs_base,
        init_flags=init_flags)
    run = run_vm(code, init, mem, mem_base, lift_base=code_rva,
                 image_base=runtime_image_base, optimize_flags=optimize_flags,
                 gs_base=gs_base, init_flags=init_flags)
    _require_clean_halt(run)
    dr, df, dm = run.regs, run.flags, run.mem
    for i in range(16):
        assert ur[i] == dr[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{ur[i]:016X} "
            f"daedalus=0x{dr[i]:016X}")
    for f in flags:
        assert uf[f] == df[f], f"flag {f} mismatch: unicorn={uf[f]} daedalus={df[f]}"
    if mem is not None:
        assert um == dm, (f"memory mismatch:\n  unicorn ={um.hex()}\n"
                          f"  daedalus={dm.hex()}")
    for index, (native, lifted) in enumerate(zip(ux, run.xmm)):
        assert native == lifted, (
            f"xmm{index} mismatch: unicorn=0x{native:032X} "
            f"daedalus=0x{lifted:032X}")
    return (ur, uf), (dr, df)


def check_function(code: bytes, init=None,
                   flags=("CF", "PF", "ZF", "SF", "OF"), *,
                   code_rva=BASE, runtime_image_base=0, init_flags=None):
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
        code, init, stack, stack_base, code_base=code_va, init_flags=init_flags
    )
    if ur[L.GPR_NAMES.index("rsp")] != entry_rsp + 8:
        raise AssertionError(
            "x64 function did not return with one balanced outer RET pop: "
            f"entry=0x{entry_rsp:016X} final=0x{ur[L.GPR_NAMES.index('rsp')]:016X}"
        )
    ur[L.GPR_NAMES.index("rsp")] = entry_rsp
    run = run_vm(code, init, stack, stack_base, lift_base=code_rva,
                 image_base=runtime_image_base, init_flags=init_flags)
    _require_clean_halt(run)
    dr, df, dm = run.regs, run.flags, run.mem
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
        runtime_image_base=0x140000000, init_flags=None):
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
    _guard_unicorn_layout(mu)
    mu.reg_write(UC_X86_REG_EFLAGS, _initial_eflags(init_flags))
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
    run = run_vm(code, init, stack, stack_base, lift_base=entry_rva,
                 image_base=runtime_image_base, ranges=ranges,
                 init_flags=init_flags)
    _require_clean_halt(run)
    dr, df, dm = run.regs, run.flags, run.mem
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
                         code_rva=BASE, runtime_image_base=0, slots=None,
                         init_flags=None):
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
    _guard_unicorn_layout(mu)
    mu.reg_write(UC_X86_REG_EFLAGS, _initial_eflags(init_flags))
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
    vm = _new_refvm(blob, mem=bytes(stack), mem_base=stack_base, regions=regions)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    _seed_vm_flags(vm, init_flags)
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
#     in its own argument-area copy is written back to the guest window;
#   * MXCSR is the thread's: the callee starts with the VM's and whatever it
#     leaves (an fesetround-style callee changes the rounding mode) is what the
#     lifted code computes under afterwards.
# The only state allowed to differ is guest-stack memory below the call-time
# RSP that the native callee (or the CALL's own return-address push) wrote last:
# that memory is dead once the callee returns, and the call-out deliberately
# runs the callee elsewhere.
# ---------------------------------------------------------------------------

CALLOUT_STACK_BASE = 0x600000
CALLOUT_STACK_SIZE = 0x4000
CALLOUT_SENTINEL = 0x7F0000          # mapped, never executed: callee return
_ORACLE_TEB = 0x7E0000               # GS base for a native __chkstk (StackLimit at +0x10)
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
        mu.reg_write(UC_X86_REG_MXCSR, vm.mxcsr)
        mu.emu_start(target, CALLOUT_SENTINEL)
        if mu.reg_read(UC_X86_REG_RSP) != callee_rsp + 8:
            raise AssertionError("native callee returned with an unbalanced stack")
        vm.mxcsr = mu.reg_read(UC_X86_REG_MXCSR) & daedalus_fp.MXCSR_WRITABLE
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
                       strict_frame=True, mxcsr=0x1F80, init_flags=None,
                       stack_probe_rvas=frozenset(), stack_bytes=0x2000,
                       teb_stack_limit=None):
    """Differential-check a complete function whose CALLs leave the extent.

    ``stack_probe_rvas`` names callees proven to be the MSVC ``__chkstk``
    (they must also be in ``callees``): Unicorn runs them natively, the lift
    skips them. ``stack_bytes`` sizes the mapped guest stack (its top stays
    0x1000 above ``STACK``), and ``teb_stack_limit`` is the native TEB
    StackLimit the probe reads at ``gs:[10h]`` (default: the stack's bottom,
    so the probe touches nothing).

    `callees` maps image RVAs to native callee code, `slots` maps pointer-slot
    RVAs to target RVAs (an IAT-like table read by `call [rip+disp]`), `data`
    seeds a writable heap region at MEM_BASE, and `xmm` seeds volatile
    XMM0-XMM5. Unicorn runs everything
    natively; the VM runs the lifted bytecode with `UnicornCallout`. GPRs, the
    requested flags, XMM0-XMM5, the heap, the pointer slots and the guest stack
    must match, except guest-stack bytes below a call-time RSP that a native
    callee (or the CALL's return-address push) wrote last.

    Both engines start with `mxcsr`. Its control bits must agree at the end
    (a callee may change them); the result carries the reference VM's final
    value as "mxcsr". Status flags are not compared: Unicorn never sets one.
    """
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_RIP

    init = list(init) if init is not None else _default_init()
    slots = dict(slots)
    callees = dict(callees)
    xmm = list(xmm) if xmm is not None else [0] * 6
    entry_rsp = init[L.GPR_NAMES.index("rsp")] & MASK64
    stack_probe_rvas = frozenset(stack_probe_rvas)
    if stack_bytes < 0x2000 or stack_bytes % 0x1000:
        raise ValueError("stack_bytes must be a page multiple of at least 0x2000")
    stack_base = STACK + 0x1000 - stack_bytes
    stack = bytearray(stack_bytes)
    if not stack_base + 0x100 <= entry_rsp <= stack_base + len(stack) - 0x100:
        raise ValueError("native-call oracle requires RSP inside its mapped stack")
    code_va = runtime_image_base + code_rva
    struct.pack_into("<Q", stack, entry_rsp - stack_base, code_va + len(code))
    image = _NativeImage(runtime_image_base, code_rva, code, callees, slots)

    analysis = L._analyze_internal_calls(
        L._decode_exact(code, code_rva), code_rva, code_rva + len(code),
        strict_frame=strict_frame, stack_probe_rvas=stack_probe_rvas,
    )
    external = {site.rva: site for site in analysis.external_calls}
    probe_calls = frozenset(analysis.stack_probe_call_rvas)
    if not external and not probe_calls:
        raise ValueError("check_native_calls needs at least one native call")
    # Native writes below a call-time RSP (the CALL's return address, the
    # callee's own frame) are dead in both engines; a probe call counts too.
    call_sites = frozenset(external) | probe_calls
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
    if probe_calls:
        from unicorn.x86_const import UC_X86_REG_GS_BASE
        _map_span(mu, _ORACLE_TEB, _ORACLE_TEB + 0x1000, mapped)
        limit = stack_base if teb_stack_limit is None else teb_stack_limit
        mu.mem_write(_ORACLE_TEB + 0x10, struct.pack("<Q", limit & MASK64))
        mu.reg_write(UC_X86_REG_GS_BASE, _ORACLE_TEB)
    _guard_unicorn_layout(mu)
    mu.reg_write(UC_X86_REG_EFLAGS, _initial_eflags(init_flags))
    for reg, value in zip(_UC_REGS, init):
        mu.reg_write(reg, value & MASK64)
    for reg, value in zip(_xmm_regs(), xmm):
        mu.reg_write(reg, value)
    mu.reg_write(UC_X86_REG_MXCSR, mxcsr)
    floor = [None]
    last_writer = {}

    def on_code(uc, address, size, _user):
        if address - runtime_image_base in call_sites:
            floor[0] = uc.reg_read(UC_X86_REG_RSP)

    def on_write(uc, _access, address, size, _value, _user):
        if not stack_base <= address < stack_base + len(stack):
            return
        rip = uc.reg_read(UC_X86_REG_RIP)
        in_caller = code_va <= rip < code_va + len(code)
        is_call = in_caller and (rip - runtime_image_base) in call_sites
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
    native_mxcsr = mu.reg_read(UC_X86_REG_MXCSR)
    native_stack = bytearray(mu.mem_read(stack_base, len(stack)))
    native_data = bytes(mu.mem_read(MEM_BASE, len(data))) if data is not None else None
    native_slots = {rva: bytes(mu.mem_read(runtime_image_base + rva, 8)) for rva in slots}

    # ---- candidate: lifted bytecode + call-out model -----------------------
    blob = daedalus_asm.assemble(L.lift_function(
        code, base=code_rva, strict_frame=strict_frame,
        stack_probe_rvas=stack_probe_rvas))
    regions = [(runtime_image_base + rva, struct.pack(
        "<Q", (runtime_image_base + target) & MASK64)) for rva, target in slots.items()]
    if data is not None:
        regions.append((MEM_BASE, bytes(data)))
    callout = UnicornCallout(
        image, stack_base, [], xmm, expected_returns
    )
    vm = _new_refvm(blob, mem=bytes(stack), mem_base=stack_base,
                    callout=callout, regions=regions)
    for i in range(16):
        vm.locals[i * 8:i * 8 + 8] = (init[i] & MASK64).to_bytes(8, "little")
    _seed_vm_flags(vm, init_flags)
    for i in range(6):
        off = L.XMM_BASE + i * L.XMM_LANE_SIZE
        vm.locals[off:off + 16] = (xmm[i] & ((1 << 128) - 1)).to_bytes(16, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = (
        runtime_image_base & MASK64).to_bytes(8, "little")
    vm.mxcsr = mxcsr
    halt = vm.run()
    if halt != 0:
        raise AssertionError(f"lifted function HALTed with {halt}")
    vm_regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little") for i in range(16)]
    vm_flags = {name: int.from_bytes(vm.locals[off:off + 8], "little")
                for name, off in _FLAG_LOCAL.items()}
    assert native_mxcsr & _MXCSR_CONTROL == vm.mxcsr & _MXCSR_CONTROL, (
        f"MXCSR control bits mismatch: unicorn=0x{native_mxcsr:04X} "
        f"daedalus=0x{vm.mxcsr:04X}")

    for i in range(16):
        assert native_regs[i] == vm_regs[i], (
            f"reg {L.GPR_NAMES[i]} mismatch: unicorn=0x{native_regs[i]:016X} "
            f"daedalus=0x{vm_regs[i]:016X}")
    for name in flags:
        assert native_flags[name] == vm_flags[name], (
            f"flag {name} mismatch: unicorn={native_flags[name]} daedalus={vm_flags[name]}")
    # The VM's own XMM0-XMM5 at exit: the last callee's results, as updated by
    # any lifted XMM code that ran after the call.
    for index in range(6):
        off = L.XMM_BASE + index * L.XMM_LANE_SIZE
        vm_xmm = int.from_bytes(vm.locals[off:off + 16], "little")
        assert native_xmm[index] == vm_xmm, (
            f"xmm{index} mismatch: unicorn=0x{native_xmm[index]:032X} "
            f"daedalus=0x{vm_xmm:032X}")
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
        "mxcsr": vm.mxcsr,
    }


def run_daedalus_capture(code: bytes, init, mem=None, mem_base=MEM_BASE,
                         lift_base=BASE, image_base=0):
    """Like run_daedalus but returns (halt_value, regs). Used to assert the fault
    contract: a faulting lift HALTs nonzero and commits no register."""
    run = run_vm(code, init, mem, mem_base, lift_base, image_base)
    return run.halt, run.regs


def _register_value(regs, register) -> int:
    """Value of a GPR (any width, high-8 included) from a 16-GPR file."""
    if register in L._HIGH8_OFF:
        return (regs[L._HIGH8_OFF[register] // 8] >> 8) & 0xFF
    for table, width in ((L.REG_OFF, 64), (L.REG32_OFF, 32), (L.REG16_OFF, 16),
                         (L.REG8_OFF, 8)):
        if register in table:
            return regs[table[register] // 8] & ((1 << width) - 1)
    raise AssertionError(f"oracle cannot read register {register!r}")


def _divide_fault_status(mu, instruction, regs, gs_base) -> int:
    """The Windows status of a #DE raised by `instruction` (decoded at its
    runtime address) in Unicorn's state at the fault: a zero divisor is
    STATUS_INTEGER_DIVIDE_BY_ZERO, anything else STATUS_INTEGER_OVERFLOW.
    That is what Windows reports for the canonical register and base-register
    divisor encodings; the lifter leaves the others native (RT-48)."""
    from iced_x86 import MemorySizeExt, OpKind, Register

    if instruction.op_kind(0) == OpKind.REGISTER:
        divisor = _register_value(regs, instruction.op_register(0))
    else:
        base, index = instruction.memory_base, instruction.memory_index
        # iced folds the next IP into a RIP/EIP-relative displacement.
        address = instruction.memory_displacement
        if base == Register.EIP:
            address &= 0xFFFFFFFF
        elif base not in (Register.RIP, Register.NONE):
            assert base in L.REG_OFF, f"oracle cannot read base {base!r}"
            address += regs[L.REG_OFF[base] // 8]
        if index != Register.NONE:
            assert index in L.REG_OFF, f"oracle cannot read index {index!r}"
            address += regs[L.REG_OFF[index] // 8] * instruction.memory_index_scale
        if instruction.segment_prefix == Register.GS:
            address += gs_base
        address &= MASK64
        size = int(MemorySizeExt.size(instruction.memory_size))
        divisor = int.from_bytes(bytes(mu.mem_read(address, size)), "little")
    return L.HALT_DIVIDE_BY_ZERO if divisor == 0 else L.HALT_INTEGER_OVERFLOW


def check_fault(code: bytes, init=None, mem=None, mem_base=MEM_BASE, *,
                code_rva=BASE, runtime_image_base=0,
                flags=("CF", "PF", "ZF", "SF", "OF"), init_flags=None,
                gs_base=0):
    """Assert BOTH engines raise the same divide error at the same instruction.

    Unicorn must raise #DE (vector 0, not a memory fault) at a DIV/IDIV. The
    lifted program must HALT with the status Windows reports for it
    (HALT_DIVIDE_BY_ZERO for a zero divisor, else HALT_INTEGER_OVERFLOW),
    with GUEST_RIP publishing that instruction's RVA, and with every GPR, the
    given flags and the memory region equal to Unicorn's state at the fault:
    nothing past the faulting instruction is committed. Returns the HALT."""
    from iced_x86 import Decoder, Mnemonic
    from unicorn import UC_HOOK_INTR, UcError
    from unicorn.x86_const import UC_X86_REG_RIP

    init = list(init) if init is not None else _default_init()
    code_base = (runtime_image_base + code_rva) & MASK64
    mu = _new_unicorn(code, init, mem, mem_base, code_base, gs_base=gs_base,
                      init_flags=init_flags)
    raised = []

    def on_interrupt(uc, intno, _user):
        raised.append((intno, uc.reg_read(UC_X86_REG_RIP)))
        uc.emu_stop()

    mu.hook_add(UC_HOOK_INTR, on_interrupt)
    try:
        mu.emu_start(code_base, code_base + len(code))
    except UcError as exc:
        raise AssertionError(
            f"unicorn raised {exc} at 0x{mu.reg_read(UC_X86_REG_RIP):X}, "
            "not a divide error") from exc
    if not raised:
        raise AssertionError("unicorn did not fault as expected")
    vector, fault_va = raised[0]
    assert vector == 0, f"unicorn raised vector {vector}, not a divide error (#DE)"
    ur, uf, um, _ux, _mxcsr = _read_unicorn(mu, mem, mem_base)
    instruction = next(
        (ins for ins in Decoder(64, code, ip=code_base) if ins.ip == fault_va), None)
    assert instruction is not None and instruction.mnemonic in (
        Mnemonic.DIV, Mnemonic.IDIV), f"#DE at 0x{fault_va:X} is not a DIV/IDIV"
    expected = _divide_fault_status(mu, instruction, ur, gs_base)
    fault_rva = (fault_va - runtime_image_base) & MASK64

    run = run_vm(code, init, mem, mem_base, lift_base=code_rva,
                 image_base=runtime_image_base, gs_base=gs_base,
                 init_flags=init_flags)
    assert run.halt != 0, f"RefVM did not fault: HALT returned {run.halt}"
    assert run.halt == expected, (
        f"#DE status mismatch: Windows reports {expected} "
        f"({'divide by zero' if expected == L.HALT_DIVIDE_BY_ZERO else 'overflow'}), "
        f"the lifted program HALTed with {run.halt}")
    assert run.guest_rip == fault_rva, (
        f"#DE presented at guest RVA 0x{run.guest_rip:X}, the CPU faulted at "
        f"0x{fault_rva:X}")
    for i in range(16):
        assert run.regs[i] == ur[i], (
            f"faulting lift committed reg {L.GPR_NAMES[i]}: "
            f"at fault unicorn=0x{ur[i]:016X} daedalus=0x{run.regs[i]:016X}")
    for flag in flags:
        assert uf[flag] == run.flags[flag], (
            f"flag {flag} at the fault: unicorn={uf[flag]} daedalus={run.flags[flag]}")
    if mem is not None:
        assert um == run.mem, "memory at the fault differs"
    return run.halt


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
