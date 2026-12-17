"""Pack-time lift verification for selected-function virtualization (1.1).

Every function a pack virtualizes is run twice from the same deterministic
set of generated inputs: the ORIGINAL x64 on a reference x64 engine, and the
lifted Daedalus program on the reference VM (``daedalus_ref.RefVM``). Each
input is a complete machine state: the sixteen GPRs, the arithmetic flags,
the sixteen XMM registers, the caller's stack frame, a pointer-rich data
arena the argument registers point into, a TEB, and the input image itself
mapped at its preferred base. The two runs must end the same way and in the
same state, or the pack is refused with the function and the first diverging
state named (``LiftVerificationError``).

What "the same" means (``_compare``):

* both return (or both leave by the same tail jump, to the same target), with
  equal GPRs (RSP normalized by the outer RET's pop, which the VM leaves to the
  native thunk), CF/PF/ZF/SF/OF, all sixteen XMM registers, MXCSR control
  bits, the same sequence of native call-outs (target VA and return VA), and
  every byte of memory either engine touched (image, stack, arena, TEB);
* or both stop in the same way: a divide error with the same Windows status at
  the same instruction, a memory fault published at the same instruction, a
  trap (INT3 / fail-fast padding after a no-return call, which the lift turns
  into a fail-fast HALT), or a CALL through a null pointer. A stop is not a
  free pass: the native call-outs made before it (target VA, return VA and
  every argument the stub reads) and every byte of memory either engine wrote
  before it must agree as well. Registers and flags are not compared at a
  stop, because a HALT commits no register and the lift elides register
  writes no later instruction reads.

Native callees are not executed. Every CALL that leaves the selected extent
is a deterministic stub in both engines: it returns a value mixed from the
target, RCX/RDX/R8/R9 and the call-out window qwords (RAX, and a finite
double in XMM0), and changes nothing else. Both engines record each call's
target, return VA and those inputs, and the records are compared, so a lift
that passes the wrong target or the wrong arguments diverges even when the
run stops before the result reaches a compared register. The x64 side never executes
the CALL itself, so the return-address push the VM does not reproduce never
happens on either side. A proven ``__chkstk`` call is skipped on both sides,
as the lift and the bridge do.

The x64 side is pluggable (``X64Reference``). ``UnicornReference`` is the one
implementation today. Unicorn's engine is GPL-2.0 and is a development
dependency of Lethe (Apache-2.0): it is imported only here, only when
verification runs, and is never in ``[project.dependencies]`` or in a shipped
bundle. Without it ``load_reference`` raises ``LiftVerificationUnavailable``;
packing does not depend on it: by default (``lift_verification="auto"``) such
a pack warns and records that nothing was verified, and only
``--require-lift-verification`` or a ``--v1-release`` build refuses it. Unicorn is
a partial witness in documented corners (lifter/README.md, Cut 14 and Cut
15) and in three more that compiled code reaches; the backend applies the
hardware rule in each:

* a successful 32-bit CMPXCHG keeps RAX's upper half (Unicorn zero-extends);
* a legacy SSE instruction whose 128-bit memory operand is not 16-byte
  aligned raises #GP (Unicorn performs the access);
* an explicit memory operand at a non-canonical or kernel-half address
  faults (Unicorn truncates the address to 48 bits, also in what its memory
  hooks report, and can hit a mapped page);
* a CALL through a null pointer faults (the stub would otherwise "return").

The input generator never produces NaN operands, so the two-NaN corner of
Cut 14 is not reached.

Verification proves agreement on the states it ran, not equivalence on every
state. The coverage report (``FunctionVerification``) says exactly what the
inputs exercised: instructions and basic blocks covered, and which
instruction forms the lifter accepted that no input reached.
"""
from __future__ import annotations

import hashlib
import random
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional, Protocol, Sequence

from iced_x86 import (
    EncodingKind, FlowControl, MemorySizeExt, Mnemonic, OpKind, Register,
    RegisterExt,
)

from . import virtualization_plan as plan
from . import x64_lifter as L

try:
    from daedalus import daedalus_asm, daedalus_ref
except ImportError:  # standalone: daedalus/ on sys.path
    import daedalus_asm  # type: ignore
    import daedalus_ref  # type: ignore


SCHEMA = "lethe.lift-verification/1"
DEFAULT_STATES = 14
DEFAULT_X64_BUDGET = 50_000          # x64 instructions per state
MAX_STATES = 256

MASK64 = (1 << 64) - 1
MASK128 = (1 << 128) - 1
PAGE = 0x1000
MXCSR_DEFAULT = 0x1F80
_MXCSR_CONTROL = 0xFFC0
FLAG_BIT = {"CF": 0, "PF": 2, "ZF": 6, "SF": 7, "OF": 11}
_ICED_FLAG = {"CF": 0x10, "PF": 0x20, "ZF": 0x04, "SF": 0x02, "OF": 0x01}   # iced_x86.RflagsBits
_FLAG_LOCAL = {"CF": L.CF, "PF": L.PF, "ZF": L.ZF, "SF": L.SF, "OF": L.OF}
_RSP = 4

# Synthetic machine layout, relative to a base chosen clear of the image.
_STACK_OFFSET = 0x000000
_STACK_SIZE = 0x40000                  # > GUEST_STACK_BYTES_LARGE + window
_CALLER_FRAME = 0x1000                 # caller frame above the entry RSP
_ARENA_OFFSET = 0x100000
_ARENA_SIZE = 0x10000
_TEB_OFFSET = 0x200000
_TEB_SIZE = 0x2000
_SENTINEL_OFFSET = 0x300000
_SYNTHETIC_SPAN = 0x301000
_SYNTHETIC_CANDIDATES = (0x7FF0_0000_0000, 0x0000_0200_0000_0000,
                         0x0000_0001_0000_0000, 0x0000_0000_7000_0000)
# The reference VM serves its locals and data from 0x10000 / 0x20000; guest
# memory there would alias the VM (lifter/oracle.py, _guard_guest_regions).
# Nothing is modeled below _VM_WINDOW_END, so a guest access there faults in
# the x64 engine; one that lands inside a window does not fault in the VM, and
# such a state proves nothing either way (it is counted as inconclusive).
_VM_WINDOW_END = 0x40000
_ADDRESS_SPACE = 1 << 47               # user-mode canonical addresses
_VM_WINDOWS = (
    (getattr(daedalus_ref, "_LOCAL_BASE", 0x10000),
     getattr(daedalus_ref, "_LOCAL_BASE", 0x10000) + daedalus_ref.DVM_LOCAL_SIZE),
    (getattr(daedalus_ref, "_DATA_BASE", 0x20000),
     getattr(daedalus_ref, "_DATA_BASE", 0x20000) + 0x10000),
)


def _aliases_vm_window(address: Optional[int], size: int = 16) -> bool:
    if address is None:
        return False
    return any(address < hi and lo < address + size for lo, hi in _VM_WINDOWS)


class LiftVerificationUnavailable(ValueError):
    """No x64 reference engine is available for pack-time verification."""

    lethe_error_code = "lift_verification_unavailable"


class LiftVerificationError(ValueError):
    """A lifted function diverged from its original x64 (pack refused)."""

    lethe_error_code = "lift_verification_failed"

    def __init__(self, message: str, report: "LiftVerificationReport") -> None:
        super().__init__(message)
        self.report = report


class LiftVerificationInconclusive(LiftVerificationError):
    """No generated state of a selected function could be compared, so
    nothing about its lift was verified (pack refused)."""

    lethe_error_code = "lift_verification_inconclusive"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _mix64(*values: int) -> int:
    """SplitMix64 over a sequence of integers (deterministic, engine-free)."""
    state = 0x9E3779B97F4A7C15
    for value in values:
        state = (state ^ (value & MASK64)) & MASK64
        state = (state + 0x9E3779B97F4A7C15) & MASK64
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        state = z ^ (z >> 31)
    return state


def _double_bits(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


_FINITE_DOUBLES = tuple(_double_bits(value) for value in (
    0.0, -0.0, 1.0, -1.0, 0.5, 2.0, 3.0, -2.5, 10.0, 100.0, 1e-3, 1e9,
    -1e9, 1e300, -1e300, 1e-300, 5e-324, 2.2250738585072014e-308,
    1.7976931348623157e308, 4294967296.0, 9.223372036854775e18, 0.1,
))

_BOUNDARY_INTS = (
    0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 0x7F, 0x80, 0xFF, 0x100,
    0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASK64, MASK64 - 1,
)


def _stub_result(index: int, target: int, regs: Sequence[int],
                 window: Sequence[int]) -> tuple[int, int]:
    """(RAX, XMM0) a stubbed native callee returns, in both engines."""
    mixed = _mix64(index, target, regs[1], regs[2], regs[8], regs[9], *window)
    xmm0 = _double_bits(float((mixed >> 16) & 0xFFFFF) / 64.0)
    return mixed, xmm0


def _call_record(target: int, return_va: int, regs: Sequence[int],
                 window: Sequence[int]) -> tuple:
    """What a native call-out is compared by, in both engines: the target VA,
    the return VA, and every input the stub reads (RCX, RDX, R8, R9 and the
    call-out window qwords). Comparing the inputs, not only the stub's
    result, catches a wrong argument even when the run later stops before
    the result reaches a compared register."""
    return (target & MASK64, return_va & MASK64,
            tuple(value & MASK64 for value in
                  (regs[1], regs[2], regs[8], regs[9], *window)))


_CALL_INPUTS = ("RCX", "RDX", "R8", "R9")


_MNEMONIC_NAMES = {
    getattr(Mnemonic, name): name.lower()
    for name in dir(Mnemonic) if name.isupper()
}


_NO_ACCESS = frozenset({
    Mnemonic.LEA, Mnemonic.NOP, Mnemonic.PREFETCHNTA, Mnemonic.PREFETCHT0,
    Mnemonic.PREFETCHT1, Mnemonic.PREFETCHT2, Mnemonic.PREFETCHW,
})

_UNALIGNED_SSE = frozenset({
    Mnemonic.MOVUPS, Mnemonic.MOVUPD, Mnemonic.MOVDQU, Mnemonic.LDDQU,
})


def _requires_sse_alignment(instruction) -> bool:
    """A legacy-encoded SSE instruction with a 16-byte memory operand: the
    CPU raises #GP unless the address is 16-byte aligned, except for the
    explicitly unaligned moves (Intel SDM, per-instruction exceptions)."""
    if instruction.encoding != EncodingKind.LEGACY:
        return False
    if instruction.mnemonic in _UNALIGNED_SSE:
        return False
    if not any(instruction.op_kind(index) == OpKind.MEMORY
               for index in range(instruction.op_count)):
        return False
    if int(MemorySizeExt.size(instruction.memory_size)) != 16:
        return False
    return any(instruction.op_kind(index) == OpKind.REGISTER
               and RegisterExt.is_xmm(instruction.op_register(index))
               for index in range(instruction.op_count))


def _effective_address(instruction, regs: Sequence[int], image_base: int,
                       gs_base: int) -> int:
    """The memory operand's address (instructions are decoded at their RVA,
    so a RIP-relative displacement is an RVA)."""
    address = instruction.memory_displacement
    base = instruction.memory_base
    if base == Register.RIP:
        address += image_base
    elif base != Register.NONE:
        address += regs[L.REG_OFF[base] // 8]
    if instruction.memory_index != Register.NONE:
        address += (regs[L.REG_OFF[instruction.memory_index] // 8]
                    * instruction.memory_index_scale)
    if instruction.segment_prefix == Register.GS:
        address += gs_base
    return address & MASK64


def _register_class(register) -> str:
    if RegisterExt.is_xmm(register):
        return "xmm"
    if RegisterExt.is_segment_register(register):
        return "sreg"
    return f"r{RegisterExt.size(register) * 8}"


def instruction_class(instruction) -> str:
    """Instruction form, e.g. ``add r64,m64`` or ``jcc rel`` (``jne`` etc. are
    kept apart: each condition is its own lifted form)."""
    operands = []
    for index in range(instruction.op_count):
        kind = instruction.op_kind(index)
        if kind == OpKind.REGISTER:
            operands.append(_register_class(instruction.op_register(index)))
        elif kind == OpKind.MEMORY:
            size = int(MemorySizeExt.size(instruction.memory_size))
            operands.append(f"m{size * 8}" if size else "m")
        elif kind in (OpKind.NEAR_BRANCH16, OpKind.NEAR_BRANCH32,
                      OpKind.NEAR_BRANCH64):
            operands.append("rel")
        elif kind in (OpKind.MEMORY_SEG_RDI, OpKind.MEMORY_ESRDI,
                      OpKind.MEMORY_ESEDI, OpKind.MEMORY_SEG_RSI):
            operands.append("str")
        else:
            operands.append("imm")
    prefix = ""
    if instruction.has_rep_prefix:
        prefix = "rep "
    elif instruction.has_lock_prefix:
        prefix = "lock "
    name = _MNEMONIC_NAMES.get(instruction.mnemonic, str(instruction.mnemonic))
    return f"{prefix}{name} {','.join(operands)}".strip()


# ---------------------------------------------------------------------------
# the machine both engines start from
# ---------------------------------------------------------------------------

class ImageView:
    """The input image mapped at its preferred base (no relocation needed)."""

    def __init__(self, image_base: int, size_of_image: int,
                 sections: Iterable[Any], headers: bytes = b"") -> None:
        self.image_base = int(image_base)
        self.size_of_image = int(size_of_image)
        if self.image_base < _VM_WINDOW_END or self.image_base % PAGE:
            raise LiftVerificationUnavailable(
                f"image base 0x{self.image_base:X} overlaps the reference VM's "
                "own address windows; lift verification cannot model it")
        self._sections = []
        for section in sections:
            raw = bytes(section.raw)
            vsize = int(section.virtual_size)
            mapped = max(vsize, len(raw))
            data = raw[:vsize] if 0 < vsize < len(raw) else raw
            self._sections.append((int(section.rva), mapped, data))
        self._sections.sort()
        self._headers = bytes(headers)
        self.reader = plan.SectionImage.from_parsed_sections(sections)

    @classmethod
    def from_parsed(cls, parsed: Any) -> "ImageView":
        headers = b""
        path = getattr(parsed, "path", None)
        if path:
            try:
                with open(path, "rb") as stream:
                    headers = stream.read(PAGE)
            except OSError:
                headers = b""
        return cls(parsed.image_base, parsed.size_of_image, parsed.sections,
                   headers)

    def page(self, rva: int) -> Optional[bytes]:
        if not 0 <= rva < self.size_of_image:
            return None
        out = bytearray(PAGE)
        if rva == 0 and self._headers:
            out[:len(self._headers[:PAGE])] = self._headers[:PAGE]
        for section_rva, mapped, data in self._sections:
            lo, hi = max(rva, section_rva), min(rva + PAGE, section_rva + mapped)
            if lo >= hi:
                continue
            chunk = data[lo - section_rva:hi - section_rva]
            out[lo - rva:lo - rva + len(chunk)] = chunk
        return bytes(out)


def _choose_synthetic_base(image: ImageView) -> int:
    image_lo = image.image_base
    image_hi = image.image_base + image.size_of_image
    for base in _SYNTHETIC_CANDIDATES:
        if base + _SYNTHETIC_SPAN <= image_lo or base >= image_hi:
            return base
    raise LiftVerificationUnavailable(
        "no free address range for the verification stack and arena")


@dataclass(frozen=True)
class InputState:
    """One generated machine state (deterministic from ``seed``)."""

    index: int
    profile: str
    seed: int
    regs: tuple[int, ...]
    flags: dict
    xmm: tuple[int, ...]

    def describe(self) -> dict:
        return {
            "index": self.index,
            "profile": self.profile,
            "seed": f"0x{self.seed:016X}",
            "regs": {name: f"0x{value:016X}"
                     for name, value in zip(L.GPR_NAMES, self.regs)},
            "flags": dict(self.flags),
            "xmm": [f"0x{value:032X}" for value in self.xmm],
        }


class Machine:
    """Initial memory of one state, served by page to both engines.

    Unmodeled addresses fault in both engines: the image (preferred base),
    the stack, the arena, the TEB and the return sentinel are all there is.
    """

    def __init__(self, image: ImageView, synthetic_base: int,
                 rng_seed: int, arena_mode: str) -> None:
        self.image = image
        self.base = synthetic_base
        self.stack_lo = synthetic_base + _STACK_OFFSET
        self.stack_hi = self.stack_lo + _STACK_SIZE
        self.entry_rsp = self.stack_hi - _CALLER_FRAME - 8
        self.arena = synthetic_base + _ARENA_OFFSET
        self.teb = synthetic_base + _TEB_OFFSET
        self.sentinel = synthetic_base + _SENTINEL_OFFSET
        self.seed = rng_seed
        self.arena_mode = arena_mode
        self._cache: dict[int, Optional[bytes]] = {}

    def pointer(self, rng: random.Random) -> int:
        """A 16-byte aligned pointer into the arena (what an x64 allocator
        returns) with room on both sides."""
        return self.arena + 0x100 + rng.randrange(0, _ARENA_SIZE - 0x1200, 16)

    def value(self, rng: random.Random) -> int:
        roll = rng.random()
        if roll < 0.30:
            return self.pointer(rng)
        if roll < 0.55:
            return rng.choice(_BOUNDARY_INTS)
        if roll < 0.70:
            return rng.choice(_FINITE_DOUBLES)
        if roll < 0.85:
            return rng.getrandbits(32)
        return 0

    def _qword_page(self, page: int, salt: int) -> bytes:
        rng = random.Random(_mix64(self.seed, page, salt))
        return b"".join(
            struct.pack("<Q", self.value(rng) & MASK64)
            for _ in range(PAGE // 8))

    def initial_page(self, page: int) -> Optional[bytes]:
        if page in self._cache:
            return self._cache[page]
        content = self._build_page(page)
        self._cache[page] = content
        return content

    def _build_page(self, page: int) -> Optional[bytes]:
        image = self.image
        if image.image_base <= page < image.image_base + image.size_of_image:
            return image.page(page - image.image_base)
        if self.stack_lo <= page < self.stack_hi:
            frame_page = self.entry_rsp & ~(PAGE - 1)
            if page < frame_page:
                # Uninitialized stack below the caller: arbitrary but equal.
                return random.Random(_mix64(self.seed, page, 1)).randbytes(PAGE)
            content = bytearray(self._qword_page(page, 2))
            if page == frame_page:
                offset = self.entry_rsp - page
                content[offset:offset + 8] = struct.pack("<Q", self.sentinel)
            return bytes(content)
        if self.arena <= page < self.arena + _ARENA_SIZE:
            if self.arena_mode == "zero":
                return bytes(PAGE)
            if self.arena_mode == "text":
                rng = random.Random(_mix64(self.seed, page, 3))
                return bytes(
                    0 if rng.random() < 0.08 else rng.randrange(0x20, 0x7F)
                    for _ in range(PAGE))
            return self._qword_page(page, 4)
        if self.teb <= page < self.teb + _TEB_SIZE:
            content = bytearray(PAGE)
            if page == self.teb:
                struct.pack_into("<Q", content, 0x08, self.stack_hi)
                struct.pack_into("<Q", content, 0x10, self.stack_lo)
                struct.pack_into("<Q", content, 0x30, self.teb)
                struct.pack_into("<Q", content, 0x58, self.teb + PAGE)
                struct.pack_into("<Q", content, 0x60, self.arena)
            else:
                for slot in range(0, PAGE, 8):
                    struct.pack_into("<Q", content, slot,
                                     self.arena + 0x100 + slot)
            return bytes(content)
        if page == self.sentinel:
            return b"\xCC" * PAGE
        return None


class LazyMemory(bytearray):
    """The reference VM's view of a :class:`Machine`: one region covering the
    user address space, copied page by page on first access. An access to an
    unmodeled page raises ``DaedalusError`` exactly like the VM's own check.
    (A bytearray subclass only so the VM treats it as writable; it holds no
    bytes of its own.)"""

    def __init__(self, machine: Machine) -> None:
        super().__init__()
        self.machine = machine
        self.pages: dict[int, bytearray] = {}

    def __len__(self) -> int:
        return _ADDRESS_SPACE

    def _page(self, page: int) -> bytearray:
        current = self.pages.get(page)
        if current is None:
            initial = (self.machine.initial_page(page)
                       if page >= _VM_WINDOW_END else None)
            if initial is None:
                raise daedalus_ref.DaedalusError(
                    f"unmodeled memory address 0x{page:X}")
            current = bytearray(initial)
            self.pages[page] = current
        return current

    def _span(self, item: slice) -> tuple[int, int]:
        start, stop, step = item.indices(_ADDRESS_SPACE)
        if step != 1:
            raise daedalus_ref.DaedalusError("strided guest memory access")
        return start, stop

    def __getitem__(self, item):
        if not isinstance(item, slice):
            page = item & ~(PAGE - 1)
            return self._page(page)[item - page]
        start, stop = self._span(item)
        out = bytearray()
        address = start
        while address < stop:
            page = address & ~(PAGE - 1)
            end = min(stop, page + PAGE)
            out += self._page(page)[address - page:end - page]
            address = end
        return bytes(out)

    def __setitem__(self, item, value) -> None:
        if not isinstance(item, slice):
            page = item & ~(PAGE - 1)
            self._page(page)[item - page] = value
            return
        start, stop = self._span(item)
        value = bytes(value)
        if len(value) != stop - start:
            raise daedalus_ref.DaedalusError("guest memory write size mismatch")
        address = start
        while address < stop:
            page = address & ~(PAGE - 1)
            end = min(stop, page + PAGE)
            self._page(page)[address - page:end - page] = \
                value[address - start:end - start]
            address = end

    def read(self, address: int, size: int) -> bytes:
        return self[address:address + size]


# ---------------------------------------------------------------------------
# one function, prepared exactly as the planner lifts it
# ---------------------------------------------------------------------------

@dataclass
class FunctionJob:
    name: str
    rva: int
    ranges: tuple[tuple[int, int], ...]
    code: bytes
    instructions: tuple
    analysis: Any
    assembly: str
    blob: bytes
    image: ImageView
    external: dict = field(default_factory=dict)
    tails: dict = field(default_factory=dict)
    probe_calls: frozenset = frozenset()
    seed: int = 0

    def __post_init__(self) -> None:
        self.bounds = tuple((rva, rva + size) for rva, size in self.ranges)
        self.by_rva = {instruction.ip: instruction
                       for instruction in self.instructions}
        # Explicit memory operands the instruction accesses (LEA and hinting
        # NOPs compute an address without touching it): RVA -> access size.
        self.memory_operands = {
            instruction.ip: max(int(MemorySizeExt.size(instruction.memory_size)), 1)
            for instruction in self.instructions
            if instruction.mnemonic not in _NO_ACCESS
            and any(instruction.op_kind(index) == OpKind.MEMORY
                    for index in range(instruction.op_count))}
        self.aligned_sse = frozenset(
            instruction.ip for instruction in self.instructions
            if _requires_sse_alignment(instruction))
        self.cmpxchg32 = frozenset(
            instruction.ip for instruction in self.instructions
            if instruction.mnemonic == Mnemonic.CMPXCHG
            and instruction.op_count == 2
            and instruction.op_kind(1) == OpKind.REGISTER
            and RegisterExt.size(instruction.op_register(1)) == 4)

    def contains(self, rva: int) -> bool:
        return any(lo <= rva < hi for lo, hi in self.bounds)


def prepare_function(image: ImageView, name: str, rva: int,
                     ranges: Sequence[tuple[int, int]]) -> FunctionJob:
    """Read and lift one selected function the way the planner does
    (virtualization_plan._compile_one with mutation off), assembled with the
    canonical opcode table the reference VM decodes."""
    ranges = tuple(sorted((int(r), int(s)) for r, s in ranges))
    primary = dict(ranges).get(rva)
    if primary is None:
        raise ValueError(f"function {name!r}: entry RVA 0x{rva:X} starts no range")
    spec = plan.FunctionSpec(name, rva, primary, ranges=ranges)
    code = b"".join(
        bytes(image.reader.read_file_backed_executable(range_rva, size))
        for range_rva, size in spec.ranges)
    probes = L.stack_probe_targets(
        code, spec.rva, image.reader.read_file_backed_executable,
        ranges=spec.ranges)
    analysis = L.analyze_internal_calls(
        code, base=spec.rva, ranges=spec.ranges, stack_probe_rvas=probes)
    assembly = L.lift_function(
        code, base=spec.rva, strict_frame=True, ranges=spec.ranges,
        stack_probe_rvas=probes)
    blob = daedalus_asm.assemble(assembly)
    instructions, _normalized = L._decode_exact_ranges(code, spec.rva, spec.ranges)
    seed = int.from_bytes(hashlib.sha256(
        b"lethe-lift-verify/1\0" + struct.pack("<I", spec.rva)
        + b"".join(struct.pack("<II", r, s) for r, s in spec.ranges)
        + code).digest()[:8], "little")
    return FunctionJob(
        name=name, rva=spec.rva, ranges=spec.ranges, code=code,
        instructions=instructions, analysis=analysis, assembly=assembly,
        blob=blob, image=image,
        external={site.rva: site for site in analysis.external_calls},
        tails={ip: (kind, target) for ip, kind, target in analysis.tail_exits},
        probe_calls=frozenset(analysis.stack_probe_call_rvas),
        seed=seed,
    )


_PROFILES = ("pointers", "zeroed", "small", "text", "mixed", "random",
             "zero_args")


def generate_states(job: FunctionJob, machine_base: int,
                    count: int) -> list[tuple[InputState, Machine]]:
    """The deterministic inputs for one function: ``count`` states cycling
    through argument profiles (pointers into a populated arena, pointers into
    a zeroed arena, small and boundary integers, pointers to text, mixed,
    random, all-zero arguments), each with random incoming flags and finite
    XMM values."""
    states = []
    for index in range(count):
        profile = _PROFILES[index % len(_PROFILES)]
        seed = _mix64(job.seed, index)
        rng = random.Random(seed)
        arena_mode = {"zeroed": "zero", "text": "text"}.get(profile, "values")
        machine = Machine(job.image, machine_base, seed, arena_mode)
        regs = []
        for register in range(16):
            argument = register in (1, 2, 8, 9)
            if register == _RSP:
                regs.append(machine.entry_rsp)
            elif profile in ("pointers", "zeroed", "text") and argument:
                regs.append(machine.pointer(rng))
            elif profile == "small" and argument:
                regs.append(rng.choice(_BOUNDARY_INTS))
            elif profile == "zero_args" and argument:
                regs.append(0)
            elif profile == "random":
                regs.append(rng.getrandbits(64))
            else:
                regs.append(machine.value(rng) & MASK64)
        flags = {name: rng.getrandbits(1) for name in FLAG_BIT}
        xmm = tuple(
            (rng.choice(_FINITE_DOUBLES) << 64) | rng.choice(_FINITE_DOUBLES)
            for _ in range(16))
        states.append((InputState(index, profile, seed, tuple(regs), flags,
                                  xmm), machine))
    return states


# ---------------------------------------------------------------------------
# outcomes
# ---------------------------------------------------------------------------

@dataclass
class Outcome:
    """How one engine finished one state."""

    kind: str                     # return tail divide memory trap budget vm_error
    regs: list = field(default_factory=list)
    flags: dict = field(default_factory=dict)
    xmm: list = field(default_factory=list)
    mxcsr: int = MXCSR_DEFAULT
    tail_target: int = 0
    calls: list = field(default_factory=list)
    fault_rva: Optional[int] = None
    fault_address: Optional[int] = None
    status: Optional[int] = None
    detail: str = ""
    pages: dict = field(default_factory=dict)      # page -> final bytes
    # Flags whose last writer on the x64 path left them architecturally
    # undefined (BSR/BSF leave CF, OF, SF, PF; MUL leaves SF, ZF, PF; ...).
    # No correct program reads them, and the engines legitimately differ.
    undefined_flags: set = field(default_factory=set)
    executed: Counter = field(default_factory=Counter)
    steps: int = 0


class X64Reference(Protocol):
    """Ground truth for the original x64 (pluggable)."""

    name: str
    version: str
    license: str

    def run(self, job: FunctionJob, state: InputState, machine: Machine,
            budget: int) -> Outcome: ...

    # Models the reference VM uses for host-executed opcodes, so the lifted
    # code sees the same CPU as the x64 side.
    def cpuid(self, leaf: int, subleaf: int) -> tuple[int, int, int, int]: ...
    def xgetbv(self, xcr: int) -> int: ...
    def bsr32(self, destination: int, source: int) -> int: ...


class UnicornReference:
    """The original x64 on Unicorn (GPL-2.0 engine, development dependency).

    Pages are mapped on first access from the shared :class:`Machine`, so an
    access the model does not cover faults exactly where it faults in the VM.
    """

    name = "unicorn"
    license = "GPL-2.0 (Unicorn engine; Lethe development dependency, never shipped)"

    def __init__(self) -> None:
        import unicorn                                   # noqa: F401 - probe
        from unicorn import x86_const

        self._unicorn = unicorn
        self._x86 = x86_const
        self.version = getattr(unicorn, "__version__", "unknown")
        self._gprs = [getattr(x86_const, f"UC_X86_REG_{name.upper()}")
                      for name in L.GPR_NAMES]
        self._xmms = [getattr(x86_const, f"UC_X86_REG_XMM{index}")
                      for index in range(16)]
        self._cpuid_cache: dict = {}

    # -- host-executed opcode models (same CPU on both sides) --------------
    def _scratch(self, code: bytes, regs: dict):
        uc = self._unicorn
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        mu.mem_map(0x1000, PAGE)
        mu.mem_write(0x1000, code)
        for register, value in regs.items():
            mu.reg_write(register, value)
        mu.emu_start(0x1000, 0x1000 + len(code))
        return mu

    def cpuid(self, leaf: int, subleaf: int) -> tuple[int, int, int, int]:
        key = (leaf & 0xFFFFFFFF, subleaf & 0xFFFFFFFF)
        if key not in self._cpuid_cache:
            x = self._x86
            mu = self._scratch(b"\x0f\xa2", {x.UC_X86_REG_RAX: key[0],
                                             x.UC_X86_REG_RCX: key[1]})
            self._cpuid_cache[key] = tuple(
                mu.reg_read(register) & 0xFFFFFFFF for register in (
                    x.UC_X86_REG_RAX, x.UC_X86_REG_RBX,
                    x.UC_X86_REG_RCX, x.UC_X86_REG_RDX))
        return self._cpuid_cache[key]

    def xgetbv(self, xcr: int) -> int:
        x = self._x86
        try:
            mu = self._scratch(b"\x0f\x01\xd0", {x.UC_X86_REG_RCX: xcr & 0xFFFFFFFF})
        except self._unicorn.UcError as exc:
            raise daedalus_ref.DaedalusError(f"xgetbv({xcr:#x}) faults") from exc
        return ((mu.reg_read(x.UC_X86_REG_RDX) & 0xFFFFFFFF) << 32
                | (mu.reg_read(x.UC_X86_REG_RAX) & 0xFFFFFFFF))

    def bsr32(self, destination: int, source: int) -> int:
        x = self._x86
        mu = self._scratch(b"\x0f\xbd\xc1", {
            x.UC_X86_REG_RAX: destination & MASK64,
            x.UC_X86_REG_RCX: source & 0xFFFFFFFF})
        return mu.reg_read(x.UC_X86_REG_RAX)

    # -- one state ----------------------------------------------------------
    def _map(self, mu, machine: Machine, address: int) -> bool:
        page = address & ~(PAGE - 1)
        content = machine.initial_page(page) if page >= _VM_WINDOW_END else None
        if content is None:
            return False
        mu.mem_map(page, PAGE)
        mu.mem_write(page, content)
        return True

    def _read(self, mu, machine: Machine, mapped: set, address: int,
              size: int) -> bytes:
        for page in range(address & ~(PAGE - 1), address + size, PAGE):
            if page not in mapped:
                if not self._map(mu, machine, page):
                    raise self._unicorn.UcError(self._unicorn.UC_ERR_READ_UNMAPPED)
                mapped.add(page)
        return bytes(mu.mem_read(address, size))

    def run(self, job: FunctionJob, state: InputState, machine: Machine,
            budget: int) -> Outcome:
        uc, x = self._unicorn, self._x86
        image_base = job.image.image_base
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        mapped: set[int] = set()
        unmapped: list[int] = []

        def on_unmapped(engine, _access, address, _size, _value, _user):
            page = address & ~(PAGE - 1)
            if page in mapped or not self._map(engine, machine, page):
                unmapped.append(address)
                return False
            mapped.add(page)
            return True

        mu.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED | uc.UC_HOOK_MEM_WRITE_UNMAPPED
                    | uc.UC_HOOK_MEM_FETCH_UNMAPPED, on_unmapped)

        for lo, hi in job.bounds:
            for page in range((image_base + lo) & ~(PAGE - 1), image_base + hi, PAGE):
                if page not in mapped:
                    self._map(mu, machine, page)
                    mapped.add(page)
        mu.reg_write(x.UC_X86_REG_GS_BASE, machine.teb)
        mu.reg_write(x.UC_X86_REG_MXCSR, MXCSR_DEFAULT)
        eflags = 0x2
        for name, bit in FLAG_BIT.items():
            eflags |= (state.flags[name] & 1) << bit
        mu.reg_write(x.UC_X86_REG_EFLAGS, eflags)
        for register, value in zip(self._gprs, state.regs):
            mu.reg_write(register, value & MASK64)
        for register, value in zip(self._xmms, state.xmm):
            mu.reg_write(register, value & MASK128)

        outcome = Outcome(kind="")
        pending: list = []

        def gprs(engine) -> list:
            return [engine.reg_read(register) & MASK64 for register in self._gprs]

        def settle(engine) -> None:
            # Hardware keeps RAX on a successful 32-bit CMPXCHG (nothing is
            # written); Unicorn 2.1 zero-extends it (lifter/README.md Cut 15).
            while pending:
                rax_before = pending.pop()
                if (engine.reg_read(x.UC_X86_REG_EFLAGS) >> FLAG_BIT["ZF"]) & 1:
                    engine.reg_write(x.UC_X86_REG_RAX, rax_before)

        def finish(engine, kind: str, **values) -> None:
            if not outcome.kind:
                outcome.kind = kind
                for key, value in values.items():
                    setattr(outcome, key, value)
            engine.emu_stop()

        def on_code(engine, address, size, _user):
            if outcome.kind:
                engine.emu_stop()
                return
            settle(engine)
            if address == machine.sentinel:
                finish(engine, "return")
                return
            rva = address - image_base
            if not job.contains(rva):
                finish(engine, "trap", fault_rva=rva,
                       detail=f"control left the function at 0x{rva:X}")
                return
            outcome.executed[rva] += 1
            outcome.steps += 1
            if outcome.steps > budget:
                finish(engine, "budget")
                return
            instruction = job.by_rva.get(rva)
            if instruction is not None:
                undefined = instruction.rflags_undefined
                defined = instruction.rflags_modified & ~undefined
                for name, bit in _ICED_FLAG.items():
                    if undefined & bit:
                        outcome.undefined_flags.add(name)
                    elif defined & bit:
                        outcome.undefined_flags.discard(name)
            operand = job.memory_operands.get(rva)
            if operand is not None:
                # Unicorn truncates a virtual address to 48 bits (its memory
                # hooks see the truncated one); the CPU faults on a
                # non-canonical address, and user mode on the kernel half.
                address = _effective_address(job.by_rva[rva], gprs(engine),
                                             image_base, machine.teb)
                if address + operand > _ADDRESS_SPACE:
                    finish(engine, "memory", fault_rva=rva, fault_address=address,
                           detail=f"non-canonical or kernel address 0x{address:X}")
                    return
            if rva in job.aligned_sse:
                address = _effective_address(job.by_rva[rva], gprs(engine),
                                             image_base, machine.teb)
                if address % 16:
                    finish(engine, "memory", fault_rva=rva, fault_address=address,
                           detail=f"#GP: unaligned 16-byte SSE operand 0x{address:X}")
                    return
            site = job.external.get(rva)
            if site is not None:
                if site.kind == "direct":
                    target = image_base + site.target_rva
                else:
                    target = int.from_bytes(self._read(
                        engine, machine, mapped, image_base + site.target_rva, 8),
                        "little")
                if target == 0:
                    finish(engine, "null_call", fault_rva=rva,
                           detail="CALL through a null pointer")
                    return
                regs = gprs(engine)
                window = [int.from_bytes(self._read(
                    engine, machine, mapped, regs[_RSP] + 8 * slot, 8), "little")
                    for slot in range(min(site.window_qwords, 8))]
                return_va = image_base + site.return_rva
                rax, xmm0 = _stub_result(len(outcome.calls), target, regs, window)
                outcome.calls.append(_call_record(target, return_va, regs, window))
                engine.reg_write(x.UC_X86_REG_RAX, rax)
                engine.reg_write(x.UC_X86_REG_XMM0, xmm0)
                engine.reg_write(x.UC_X86_REG_RIP, return_va)
                return
            if rva in job.probe_calls:
                engine.reg_write(x.UC_X86_REG_RIP, address + size)
                return
            tail = job.tails.get(rva)
            if tail is not None:
                kind, target_rva = tail
                if kind == "direct":
                    target = image_base + target_rva
                else:
                    target = int.from_bytes(self._read(
                        engine, machine, mapped, image_base + target_rva, 8),
                        "little")
                finish(engine, "tail", tail_target=target)
                return
            if rva in job.cmpxchg32:
                pending.append(engine.reg_read(x.UC_X86_REG_RAX))

        def on_interrupt(engine, number, _user):
            rip = engine.reg_read(x.UC_X86_REG_RIP)
            if number == 0:
                finish(engine, "divide", fault_rva=rip - image_base)
            else:
                finish(engine, "trap", fault_rva=rip - image_base,
                       detail=f"interrupt {number}")

        mu.hook_add(uc.UC_HOOK_CODE, on_code)
        mu.hook_add(uc.UC_HOOK_INTR, on_interrupt)
        try:
            mu.emu_start(image_base + job.rva, machine.sentinel, count=budget + 16)
        except uc.UcError as exc:
            if not outcome.kind:
                rip = mu.reg_read(x.UC_X86_REG_RIP)
                memory = exc.errno in (
                    uc.UC_ERR_READ_UNMAPPED, uc.UC_ERR_WRITE_UNMAPPED,
                    uc.UC_ERR_FETCH_UNMAPPED, uc.UC_ERR_READ_PROT,
                    uc.UC_ERR_WRITE_PROT, uc.UC_ERR_FETCH_PROT,
                    uc.UC_ERR_READ_UNALIGNED, uc.UC_ERR_WRITE_UNALIGNED)
                outcome.kind = "memory" if memory else "trap"
                outcome.fault_rva = rip - image_base
                outcome.fault_address = unmapped[-1] if unmapped else None
                outcome.detail = str(exc)
                if memory and _aliases_vm_window(outcome.fault_address):
                    outcome.kind = "alias"
        settle(mu)
        if not outcome.kind:
            rip = mu.reg_read(x.UC_X86_REG_RIP)
            outcome.kind = "return" if rip == machine.sentinel else "budget"
        outcome.regs = gprs(mu)
        eflags = mu.reg_read(x.UC_X86_REG_EFLAGS)
        outcome.flags = {name: (eflags >> bit) & 1 for name, bit in FLAG_BIT.items()}
        outcome.xmm = [mu.reg_read(register) & MASK128 for register in self._xmms]
        outcome.mxcsr = mu.reg_read(x.UC_X86_REG_MXCSR)
        if outcome.kind == "divide":
            outcome.status = self._divide_status(
                mu, machine, mapped, job, outcome.fault_rva, outcome.regs)
        for page in sorted(mapped):
            outcome.pages[page] = bytes(mu.mem_read(page, PAGE))
        return outcome

    def _divide_status(self, mu, machine, mapped, job, fault_rva, regs) -> int:
        """The status Windows reports for this #DE: zero divisor or overflow."""
        instruction = job.by_rva.get(fault_rva)
        if instruction is None:
            return L.HALT_DIVIDE_BY_ZERO
        if instruction.op_kind(0) == OpKind.REGISTER:
            register = instruction.op_register(0)
            if register in L._HIGH8_OFF:
                divisor = (regs[L._HIGH8_OFF[register] // 8] >> 8) & 0xFF
            else:
                full = RegisterExt.full_register(register)
                width = RegisterExt.size(register) * 8
                divisor = regs[L.REG_OFF[full] // 8] & ((1 << width) - 1)
        else:
            address = _effective_address(instruction, regs,
                                         job.image.image_base, machine.teb)
            size = int(MemorySizeExt.size(instruction.memory_size))
            divisor = int.from_bytes(self._read(
                mu, machine, mapped, address, size), "little")
        return L.HALT_DIVIDE_BY_ZERO if divisor == 0 else L.HALT_INTEGER_OVERFLOW


def load_reference(name: Optional[str] = None) -> X64Reference:
    """The x64 reference engine, or LiftVerificationUnavailable."""
    if name not in (None, "unicorn"):
        raise LiftVerificationUnavailable(f"unknown lift-verification engine {name!r}")
    try:
        return UnicornReference()
    except ImportError as exc:
        raise LiftVerificationUnavailable(
            "pack-time lift verification needs an x64 reference engine and none "
            "is installed: the only one today is Unicorn (GPL-2.0, a Lethe "
            "development dependency that Lethe never ships). Install the "
            "development dependency group, or drop --require-lift-verification "
            "(not possible with --v1-release) to pack the selected functions "
            "UNVERIFIED") from exc


# ---------------------------------------------------------------------------
# the lifted side
# ---------------------------------------------------------------------------

class _StubCallout:
    """The VM's model of a native call-out: the same deterministic stub the
    x64 side applies at the CALL (see the module docstring)."""

    def __init__(self, memory: LazyMemory) -> None:
        self.memory = memory
        self.calls: list = []

    def __call__(self, vm, target, return_va, window_qwords) -> None:
        regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little")
                for i in range(16)]
        window = [int.from_bytes(self.memory.read(regs[_RSP] + 8 * slot, 8),
                                 "little")
                  for slot in range(min(window_qwords, 8))]
        rax, xmm0 = _stub_result(len(self.calls), target, regs, window)
        self.calls.append(_call_record(target, return_va, regs, window))
        vm.locals[0:8] = rax.to_bytes(8, "little")
        vm.locals[L.XMM_BASE:L.XMM_BASE + 16] = xmm0.to_bytes(16, "little")


def run_lifted(job: FunctionJob, state: InputState, machine: Machine,
               reference: X64Reference, max_steps: int) -> Outcome:
    """Run the lifted program on the reference VM from ``state``."""
    ds = struct.unpack_from("<H", job.blob, 0)[0]
    memory = LazyMemory(machine)
    callout = _StubCallout(memory)
    vm = daedalus_ref.RefVM(
        job.blob[2 + ds:], job.blob[2:2 + ds], args=[], callout=callout,
        cpuid=reference.cpuid, xgetbv=reference.xgetbv, bsr32=reference.bsr32,
        context=daedalus_ref.CONTEXT_X64)
    vm.regions = [(0, memory)]
    for index, value in enumerate(state.regs):
        vm.locals[index * 8:index * 8 + 8] = (value & MASK64).to_bytes(8, "little")
    for name, offset in _FLAG_LOCAL.items():
        vm.locals[offset:offset + 8] = (state.flags[name] & 1).to_bytes(8, "little")
    for index, value in enumerate(state.xmm):
        offset = L.XMM_BASE + index * L.XMM_LANE_SIZE
        vm.locals[offset:offset + 16] = (value & MASK128).to_bytes(16, "little")
    vm.locals[L.IMAGE_BASE:L.IMAGE_BASE + 8] = job.image.image_base.to_bytes(8, "little")
    vm.locals[L.GS_BASE:L.GS_BASE + 8] = machine.teb.to_bytes(8, "little")
    vm.mxcsr = MXCSR_DEFAULT
    outcome = Outcome(kind="")
    try:
        halt = vm.run(max_steps=max_steps)
    except daedalus_ref.DaedalusError as exc:
        text = str(exc)
        if "step limit" in text:
            outcome.kind = "budget"
        elif ("unmodeled memory" in text or "region OOB" in text
              or "is unaligned" in text):
            outcome.kind = "memory"
        elif "call_import null target" in text:
            outcome.kind = "null_call"
        else:
            outcome.kind = "vm_error"
        outcome.detail = f"{type(exc).__name__}: {text}"
    else:
        if halt == 0:
            outcome.kind = "return"
        elif halt in (L.HALT_DIVIDE_BY_ZERO, L.HALT_INTEGER_OVERFLOW):
            outcome.kind = "divide"
            outcome.status = halt
        else:
            outcome.kind = "trap"
            outcome.status = halt
    outcome.steps = len(vm.trace)
    outcome.regs = [int.from_bytes(vm.locals[i * 8:i * 8 + 8], "little")
                    for i in range(16)]
    outcome.flags = {name: int.from_bytes(vm.locals[offset:offset + 8], "little")
                     for name, offset in _FLAG_LOCAL.items()}
    outcome.xmm = [int.from_bytes(vm.locals[L.XMM_BASE + i * L.XMM_LANE_SIZE:
                                            L.XMM_BASE + i * L.XMM_LANE_SIZE + 16],
                                  "little") for i in range(16)]
    outcome.mxcsr = vm.mxcsr
    outcome.tail_target = int.from_bytes(
        vm.locals[L.TAIL_TARGET:L.TAIL_TARGET + 8], "little")
    if outcome.kind == "return" and outcome.tail_target:
        outcome.kind = "tail"
    guest_rip = int.from_bytes(vm.locals[L.GUEST_RIP:L.GUEST_RIP + 8], "little")
    if outcome.kind in ("divide", "memory"):
        outcome.fault_rva = guest_rip
    outcome.calls = list(callout.calls)
    outcome.pages = {page: bytes(content) for page, content in memory.pages.items()}
    return outcome


# ---------------------------------------------------------------------------
# comparison
# ---------------------------------------------------------------------------

def _first_memory_difference(machine: Machine, native: Outcome,
                             lifted: Outcome) -> Optional[str]:
    for page in sorted(set(native.pages) | set(lifted.pages)):
        initial = machine.initial_page(page)
        left = native.pages.get(page, initial)
        right = lifted.pages.get(page, initial)
        if left == right:
            continue
        for offset in range(PAGE):
            if left[offset] != right[offset]:
                address = page + offset
                where = _describe_address(machine, address)
                return (f"memory at 0x{address:X} ({where}): x64 "
                        f"{left[offset:offset + 8].hex()} vs lifted "
                        f"{right[offset:offset + 8].hex()}")
    return None


def _describe_address(machine: Machine, address: int) -> str:
    image = machine.image
    if image.image_base <= address < image.image_base + image.size_of_image:
        return f"image RVA 0x{address - image.image_base:X}"
    if machine.stack_lo <= address < machine.stack_hi:
        return f"stack, entry RSP{address - machine.entry_rsp:+#x}"
    if machine.arena <= address < machine.arena + _ARENA_SIZE:
        return f"arena+0x{address - machine.arena:X}"
    if machine.teb <= address < machine.teb + _TEB_SIZE:
        return f"TEB+0x{address - machine.teb:X}"
    return "unmodeled"


def _rva(value: Optional[int]) -> str:
    return "?" if value is None else f"0x{value:X}"


def _call_input_name(slot: int) -> str:
    if slot < len(_CALL_INPUTS):
        return _CALL_INPUTS[slot]
    return f"window qword {slot - len(_CALL_INPUTS)} ([RSP+0x{8 * (slot - len(_CALL_INPUTS)):X}])"


def _calls_difference(native: Outcome, lifted: Outcome) -> Optional[str]:
    """The first difference between the two native call-out sequences."""
    if native.calls == lifted.calls:
        return None
    for index, (left, right) in enumerate(zip(native.calls, lifted.calls)):
        if left == right:
            continue
        if left[:2] != right[:2]:
            return (f"native call #{index}: x64 target 0x{left[0]:X} "
                    f"return 0x{left[1]:X}, lifted target 0x{right[0]:X} "
                    f"return 0x{right[1]:X}")
        if len(left[2]) != len(right[2]):
            return (f"native call #{index} to 0x{left[0]:X}: x64 passes "
                    f"{len(left[2])} inputs, lifted {len(right[2])}")
        for slot, (x64_value, lifted_value) in enumerate(zip(left[2], right[2])):
            if x64_value != lifted_value:
                return (f"native call #{index} to 0x{left[0]:X}: argument "
                        f"{_call_input_name(slot)} x64 0x{x64_value:016X}, "
                        f"lifted 0x{lifted_value:016X}")
    return (f"native call count: x64 {len(native.calls)}, lifted "
            f"{len(lifted.calls)}")


def compare(job: FunctionJob, machine: Machine, native: Outcome,
            lifted: Outcome) -> Optional[str]:
    """None when the lifted run agrees with the x64 run, else the first
    difference in words.

    When the x64 run stops (#DE, memory fault, trap, CALL through null), the
    lifted run must stop the same way, and everything that run made visible
    before the stop must agree: the native call-outs (target, return VA and
    arguments) and every byte of memory either engine wrote. Registers and
    flags are not compared at a stop: a HALT commits no register, and the
    lift elides register writes that no later instruction reads
    (``dead_rvas``), so the VM's locals at a stop are not the x64 context."""
    if native.kind in ("divide", "memory", "trap", "null_call"):
        if lifted.kind != native.kind:
            return (f"x64 stopped with a {native.kind} fault at RVA "
                    f"{_rva(native.fault_rva)}"
                    f"{' (' + native.detail + ')' if native.detail else ''}; "
                    f"the lifted program ended with {lifted.kind}"
                    f"{' (' + lifted.detail + ')' if lifted.detail else ''}")
        if native.kind == "divide":
            if lifted.status != native.status:
                return (f"#DE status at RVA {_rva(native.fault_rva)}: Windows "
                        f"reports {native.status}, the lifted program "
                        f"HALTed with {lifted.status}")
            if lifted.fault_rva != native.fault_rva:
                return (f"#DE at RVA {_rva(native.fault_rva)} is presented by "
                        f"the lifted program at RVA {_rva(lifted.fault_rva)}")
        if native.kind == "memory" and lifted.fault_rva != native.fault_rva:
            return (f"memory fault at RVA {_rva(native.fault_rva)} is "
                    f"presented by the lifted program at RVA "
                    f"{_rva(lifted.fault_rva)}")
        if native.kind == "trap" and lifted.status != L.HALT_ABORT:
            return (f"x64 trapped at RVA {_rva(native.fault_rva)}; the lifted "
                    f"program HALTed with status {lifted.status}, not the "
                    f"fail-fast status {L.HALT_ABORT}")
        difference = _calls_difference(native, lifted)
        if difference is None:
            difference = _first_memory_difference(machine, native, lifted)
        if difference is not None:
            return (f"before the {native.kind} stop at RVA "
                    f"{_rva(native.fault_rva)}: {difference}")
        return None
    if native.kind not in ("return", "tail"):
        return f"unexpected x64 outcome {native.kind!r}"
    if lifted.kind != native.kind:
        if lifted.kind == "budget":
            return (f"the lifted program did not finish within its step "
                    f"budget; the x64 {native.kind}ed after "
                    f"{native.steps} instructions")
        return (f"x64 ended with {native.kind}; the lifted program ended with "
                f"{lifted.kind}"
                f"{' at RVA ' + _rva(lifted.fault_rva) if lifted.fault_rva is not None else ''}"
                f"{' (' + lifted.detail + ')' if lifted.detail else ''}"
                f"{' status ' + str(lifted.status) if lifted.status is not None else ''}")
    native_regs = list(native.regs)
    if native.kind == "return":
        if native_regs[_RSP] != machine.entry_rsp + 8:
            return (f"x64 returned with an unbalanced stack: RSP "
                    f"0x{native_regs[_RSP]:X}, expected 0x{machine.entry_rsp + 8:X}")
        native_regs[_RSP] = machine.entry_rsp
    elif native.tail_target != lifted.tail_target:
        return (f"tail jump target: x64 0x{native.tail_target:X}, lifted "
                f"0x{lifted.tail_target:X}")
    difference = _calls_difference(native, lifted)
    if difference is not None:
        return difference
    for index, (left, right) in enumerate(zip(native_regs, lifted.regs)):
        if left != right:
            return (f"register {L.GPR_NAMES[index]}: x64 0x{left:016X}, "
                    f"lifted 0x{right:016X}")
    for name in FLAG_BIT:
        if name in native.undefined_flags:
            continue
        if native.flags[name] != lifted.flags[name]:
            return (f"flag {name}: x64 {native.flags[name]}, lifted "
                    f"{lifted.flags[name]}")
    for index, (left, right) in enumerate(zip(native.xmm, lifted.xmm)):
        if left != right:
            return f"xmm{index}: x64 0x{left:032X}, lifted 0x{right:032X}"
    if native.mxcsr & _MXCSR_CONTROL != lifted.mxcsr & _MXCSR_CONTROL:
        return (f"MXCSR control bits: x64 0x{native.mxcsr:04X}, lifted "
                f"0x{lifted.mxcsr:04X}")
    return _first_memory_difference(machine, native, lifted)


# ---------------------------------------------------------------------------
# coverage
# ---------------------------------------------------------------------------

def _block_leaders(job: FunctionJob) -> list[int]:
    leaders = {job.rva} | {rva for rva, _size in job.ranges}
    for instruction in job.instructions:
        flow = instruction.flow_control
        if flow == FlowControl.NEXT:
            continue
        leaders.add(instruction.ip + instruction.len)
        if (instruction.op_count >= 1
                and instruction.op_kind(0) == OpKind.NEAR_BRANCH64
                and job.contains(instruction.near_branch_target)):
            leaders.add(instruction.near_branch_target)
    rvas = {instruction.ip for instruction in job.instructions}
    return sorted(leader for leader in leaders if leader in rvas)


@dataclass(frozen=True)
class FunctionVerification:
    name: str
    rva: int
    ranges: tuple[tuple[int, int], ...]
    # verified: at least one state was compared and none diverged;
    # diverged: a compared state differed; unverified: every state was
    # inconclusive, so nothing was compared (refused like a divergence).
    verdict: str
    lifted: dict
    states: dict
    coverage: dict
    divergence: Optional[dict] = None

    def to_dict(self) -> dict:
        out = {
            "name": self.name,
            "rva": self.rva,
            "ranges": [{"rva": rva, "size": size} for rva, size in self.ranges],
            "verdict": self.verdict,
            "lifted": dict(self.lifted),
            "states": dict(self.states),
            "coverage": dict(self.coverage),
            "divergence": self.divergence,
        }
        return out


def _lift_summary(job: FunctionJob) -> dict:
    analysis = job.analysis
    return {
        "code_bytes": len(job.code),
        "instructions": len(job.instructions),
        "basic_blocks": len(_block_leaders(job)),
        "vasm_lines": sum(1 for line in job.assembly.splitlines()
                          if line.strip() and not line.strip().startswith(";")),
        "program_bytes": len(job.blob),
        "program_sha256": hashlib.sha256(job.blob).hexdigest(),
        "native_calls": len(analysis.external_calls),
        "internal_calls": len(analysis.internal_call_rvas),
        "tail_exits": len(analysis.tail_exits),
        "stack_probe_calls": len(analysis.stack_probe_call_rvas),
        "published_fault_sites": len(analysis.published_fault_rvas),
        "dead_instructions": len(analysis.dead_rvas),
        "guest_stack_bytes": analysis.guest_stack_bytes,
    }


def _coverage(job: FunctionJob, executed: Counter,
              completed: Optional[Counter] = None) -> dict:
    """``executed``: instructions run by every compared state; ``completed``:
    those run by states that returned or tail-jumped, where the whole final
    state (registers, flags, XMM, memory, calls) was compared. A state that
    stopped at a fault compares only the stop, the calls and memory, so an
    instruction only such states ran had its register effects unchecked."""
    completed = Counter() if completed is None else completed
    live = [instruction for instruction in job.instructions
            if instruction.ip not in set(job.analysis.dead_rvas)]
    covered = [instruction for instruction in live if executed[instruction.ip]]
    covered_completed = [instruction for instruction in live
                         if completed[instruction.ip]]
    leaders = _block_leaders(job)
    covered_blocks = [leader for leader in leaders if executed[leader]]
    classes: dict[str, list[int]] = {}
    for instruction in live:
        entry = classes.setdefault(instruction_class(instruction), [0, 0])
        entry[0] += 1
        if executed[instruction.ip]:
            entry[1] += 1
    unexercised = sorted(name for name, (_count, hit) in classes.items() if not hit)
    uncovered = [instruction.ip for instruction in live
                 if not executed[instruction.ip]]
    return {
        "instructions_total": len(live),
        "instructions_covered": len(covered),
        "instruction_percent": round(100.0 * len(covered) / len(live), 1) if live else 100.0,
        "blocks_total": len(leaders),
        "blocks_covered": len(covered_blocks),
        "block_percent": (round(100.0 * len(covered_blocks) / len(leaders), 1)
                          if leaders else 100.0),
        "instructions_covered_by_completed_states": len(covered_completed),
        "blocks_covered_by_completed_states": sum(
            1 for leader in leaders if completed[leader]),
        "instruction_classes": {
            name: {"instructions": count, "exercised": hit}
            for name, (count, hit) in sorted(classes.items())
        },
        "unexercised_classes": unexercised,
        "uncovered_rvas": uncovered[:64],
        "uncovered_rvas_truncated": len(uncovered) > 64,
    }


def verify_function(job: FunctionJob, reference: X64Reference, *,
                    states: int = DEFAULT_STATES,
                    x64_budget: int = DEFAULT_X64_BUDGET) -> FunctionVerification:
    """Run every generated state on both sides; stop at the first divergence."""
    machine_base = _choose_synthetic_base(job.image)
    executed: Counter = Counter()
    executed_completed: Counter = Counter()
    tally: Counter = Counter()
    compared = 0
    divergence = None
    for state, machine in generate_states(job, machine_base, states):
        native = reference.run(job, state, machine, x64_budget)
        if native.kind in ("budget", "alias"):
            # Too long to finish, or a guest access the reference VM would
            # serve from its own state: this state proves nothing.
            tally[f"inconclusive_{native.kind}"] += 1
            continue
        max_steps = 2_000 * max(native.steps, 1) + 200_000
        lifted = run_lifted(job, state, machine, reference, max_steps)
        difference = compare(job, machine, native, lifted)
        compared += 1
        executed.update(native.executed)
        if difference is not None:
            divergence = {
                "state": state.describe(),
                "x64_outcome": native.kind,
                "lifted_outcome": lifted.kind,
                "difference": difference,
            }
            tally["diverged"] += 1
            break
        if native.kind in ("return", "tail"):
            tally["completed"] += 1
            executed_completed.update(native.executed)
        else:
            tally[f"faulted_{native.kind}"] += 1
    ran = sum(tally.values())
    # A state is evidence only if it was compared; inconclusive states
    # (x64 budget, VM-window alias) are run but prove nothing, so a function
    # none of whose states was compared is "unverified", never "verified".
    if divergence:
        verdict = "diverged"
    elif compared == 0:
        verdict = "unverified"
    else:
        verdict = "verified"
    return FunctionVerification(
        name=job.name, rva=job.rva, ranges=job.ranges,
        verdict=verdict,
        lifted=_lift_summary(job),
        states={"requested": states, "run": ran, "compared": compared,
                **dict(sorted(tally.items()))},
        coverage=_coverage(job, executed, executed_completed),
        divergence=divergence,
    )


# ---------------------------------------------------------------------------
# the pack-level report
# ---------------------------------------------------------------------------

@dataclass
class LiftVerificationReport:
    ran: bool
    reason: str
    engine: Optional[dict] = None
    states_per_function: int = 0
    x64_budget: int = 0
    functions: list = field(default_factory=list)

    @property
    def diverged(self) -> list:
        return [item for item in self.functions if item.verdict == "diverged"]

    @property
    def unverified(self) -> list:
        return [item for item in self.functions if item.verdict == "unverified"]

    def summary(self) -> dict:
        functions = self.functions
        total = sum(item.coverage["instructions_total"] for item in functions)
        covered = sum(item.coverage["instructions_covered"] for item in functions)
        blocks = sum(item.coverage["blocks_total"] for item in functions)
        blocks_hit = sum(item.coverage["blocks_covered"] for item in functions)
        return {
            "functions": len(functions),
            "verified": sum(1 for item in functions if item.verdict == "verified"),
            "diverged": len(self.diverged),
            "unverified": len(self.unverified),
            "no_completing_state": sum(
                1 for item in functions if not item.states.get("completed")),
            "instructions_total": total,
            "instructions_covered": covered,
            "instructions_covered_by_completed_states": sum(
                item.coverage.get("instructions_covered_by_completed_states", 0)
                for item in functions),
            "blocks_total": blocks,
            "blocks_covered": blocks_hit,
            "functions_with_unexercised_classes": sum(
                1 for item in functions if item.coverage["unexercised_classes"]),
        }

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "ran": self.ran,
            "reason": self.reason,
            "engine": self.engine,
            "states_per_function": self.states_per_function,
            "x64_budget": self.x64_budget,
            "summary": self.summary() if self.ran else None,
            "functions": [item.to_dict() for item in self.functions],
        }


def not_run(reason: str) -> LiftVerificationReport:
    return LiftVerificationReport(ran=False, reason=reason)


def render_text(report: LiftVerificationReport | dict) -> str:
    """Human rendering of a report (object or its to_dict())."""
    data = report.to_dict() if isinstance(report, LiftVerificationReport) else report
    lines = []
    if not data["ran"]:
        lines.append(f"lift verification: NOT RUN ({data['reason']})")
        return "\n".join(lines) + "\n"
    summary = data["summary"]
    engine = data.get("engine") or {}
    lines.append(
        f"lift verification: {summary['verified']} of {summary['functions']} "
        f"function(s) verified, {summary['diverged']} diverged, "
        f"{summary.get('unverified', 0)} unverified "
        f"[{engine.get('name', '?')} {engine.get('version', '')}, "
        f"{data['states_per_function']} states/function]")
    lines.append(
        f"  coverage: {summary['instructions_covered']}/"
        f"{summary['instructions_total']} instructions "
        f"({summary.get('instructions_covered_by_completed_states', 0)} by "
        f"states compared in full), "
        f"{summary['blocks_covered']}/{summary['blocks_total']} blocks")
    for item in data["functions"]:
        coverage = item["coverage"]
        states = item["states"]
        state_text = ", ".join(f"{key} {value}" for key, value in states.items()
                               if key not in ("requested",))
        lines.append(
            f"  {item['verdict'].upper():8} {item['name']} @0x{item['rva']:X}: "
            f"{coverage['instructions_covered']}/{coverage['instructions_total']} "
            f"instr ({coverage['instruction_percent']}%), "
            f"{coverage['blocks_covered']}/{coverage['blocks_total']} blocks; "
            f"states: {state_text}")
        lifted = item["lifted"]
        lines.append(
            f"           lifted {lifted['instructions']} instr / "
            f"{lifted['code_bytes']} B -> {lifted['program_bytes']} B bytecode, "
            f"{lifted['native_calls']} native call(s), "
            f"{lifted['tail_exits']} tail exit(s)")
        if coverage["unexercised_classes"]:
            lines.append("           accepted but not exercised: "
                         + ", ".join(coverage["unexercised_classes"]))
        if item["verdict"] == "unverified":
            lines.append("           UNVERIFIED: no generated state could be "
                         "compared (every state was inconclusive)")
        if item["divergence"]:
            divergence = item["divergence"]
            lines.append(
                f"           DIVERGED in state {divergence['state']['index']} "
                f"({divergence['state']['profile']}): {divergence['difference']}")
    return "\n".join(lines) + "\n"


def verify_selected_functions(
        parsed: Any, specs: Sequence[Any], *,
        reference: Optional[X64Reference] = None,
        states: int = DEFAULT_STATES,
        x64_budget: int = DEFAULT_X64_BUDGET,
        progress: Optional[Callable[[str], None]] = None,
) -> LiftVerificationReport:
    """Verify every selected function (``specs``: objects with name, rva,
    ranges). Returns the report; ``require_verified`` turns a divergence into
    the pack refusal. Raises LiftVerificationUnavailable without an engine."""
    if type(states) is not int or not 1 <= states <= MAX_STATES:
        raise ValueError(f"lift verification states must be 1..{MAX_STATES}")
    if type(x64_budget) is not int or x64_budget < 1:
        raise ValueError("lift verification budget must be a positive integer")
    if reference is None:
        reference = load_reference()
    image = ImageView.from_parsed(parsed)
    report = LiftVerificationReport(
        ran=True, reason="verified at pack time",
        engine={"name": reference.name, "version": reference.version,
                "license": reference.license},
        states_per_function=states, x64_budget=x64_budget)
    for spec in specs:
        ranges = tuple(getattr(spec, "ranges", ()) or ((spec.rva, spec.size),))
        try:
            job = prepare_function(image, spec.name, spec.rva, ranges)
        except (L.LiftUnsupported, plan.VirtualizationPlanError, SyntaxError) as exc:
            raise ValueError(
                f"function {spec.name!r} at RVA 0x{spec.rva:X} cannot be lifted "
                f"for verification: {exc}") from exc
        result = verify_function(job, reference, states=states,
                                 x64_budget=x64_budget)
        report.functions.append(result)
        if progress is not None:
            coverage = result.coverage
            progress(
                f"lift verification: {result.verdict} {result.name} "
                f"({coverage['instructions_covered']}/"
                f"{coverage['instructions_total']} instructions covered)")
    return report


def require_verified(report: LiftVerificationReport) -> None:
    """Raise LiftVerificationError naming the first diverging function, or
    LiftVerificationInconclusive naming the first function no state could be
    compared for: a pack goes ahead only when every selected function was
    compared on at least one state and agreed on all of them."""
    diverged = report.diverged
    if not diverged:
        unverified = report.unverified
        if not unverified:
            return
        first = unverified[0]
        reasons = ", ".join(
            f"{key.split('_', 1)[1]} {value}" for key, value in first.states.items()
            if key.startswith("inconclusive_"))
        others = ""
        if len(unverified) > 1:
            others = (" (also unverified: "
                      + ", ".join(item.name for item in unverified[1:]) + ")")
        raise LiftVerificationInconclusive(
            f"lift verification refused the pack: no generated state of "
            f"virtualized function {first.name!r} at RVA 0x{first.rva:X} could "
            f"be compared ({reasons or 'none ran'}; 'budget' means the original "
            f"x64 ran more than {report.x64_budget} instructions, 'alias' that "
            f"it touched the reference VM's own address windows), so nothing "
            f"about its lift was verified. Leave it native (drop it from the "
            f"selection){others}",
            report)
    first = diverged[0]
    state = first.divergence["state"]
    others = ""
    if len(diverged) > 1:
        others = (" (also diverged: "
                  + ", ".join(item.name for item in diverged[1:]) + ")")
    raise LiftVerificationError(
        f"lift verification refused the pack: virtualized function "
        f"{first.name!r} at RVA 0x{first.rva:X} diverges from its original "
        f"x64 in generated state {state['index']} ({state['profile']}, seed "
        f"{state['seed']}): {first.divergence['difference']}. Leave it native "
        f"(drop it from the selection) and report the lift{others}",
        report)


__all__ = [
    "DEFAULT_STATES",
    "DEFAULT_X64_BUDGET",
    "FunctionVerification",
    "ImageView",
    "LiftVerificationError",
    "LiftVerificationInconclusive",
    "LiftVerificationReport",
    "LiftVerificationUnavailable",
    "SCHEMA",
    "UnicornReference",
    "X64Reference",
    "compare",
    "generate_states",
    "instruction_class",
    "load_reference",
    "not_run",
    "prepare_function",
    "render_text",
    "require_verified",
    "run_lifted",
    "verify_function",
    "verify_selected_functions",
]
