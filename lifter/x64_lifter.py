"""x64 -> Daedalus lifter for a fail-closed scalar integer subset.

Lifts a straight-line-or-branching x64 function into Daedalus VM assembly, so the
packer can virtualize selected functions of a target binary instead of only the
stub's own hand-authored programs. This is the single hardest component of a
virtualizing protector, so it is built the safe way:

  * a fixed register + FLAGS model (16 GPRs -> VM locals; CF/PF/ZF/SF/OF),
  * per-instruction lifters for a SUPPORTED subset only, and
  * a hard BAIL-OUT (`LiftUnsupported`) on anything not faithfully reproducible.
    The packer leaves a bailed function native. Correctness over coverage; a
    mis-lift that changes behaviour would brick the app.

Every lift is validated by `oracle.py` (Unicorn runs the x64; the Daedalus
reference interpreter runs the lifted bytecode; register files + flags must match).

The current scalar surface includes 8/16/32/64-bit low GPR reads and writes,
common arithmetic/logical operations, strict scalar memory sources, address
arithmetic, shifts/rotates at 32/64 bits, one-/two-/three-operand IMUL, one-
operand MUL, MOVZX/MOVSX/
MOVSXD, SETcc/CMOVcc, register XCHG, BSWAP, ADC, and SBB. High-8 aliases,
scalar memory destinations, immediate stores, parity conditions, and balanced
PUSH/POP/LEAVE stack frames are covered. 8/16/32-bit DIV and IDIV produce exact
quotient/remainder pairs and deliver an architectural #DE (a nonzero VM HALT that
commits no register) on divide-by-zero or quotient overflow; SHLD/SHRD cover the
32/64-bit register-destination double shifts; RIP-relative lea/load/store are
ASLR-corrected through the live image-base local. Direct non-recursive calls to
proven instruction boundaries inside the same selected extent preserve
architectural stack effects and use shadow-validated VM returns. LOCK-prefixed
memory forms of ADD/SUB/INC/DEC and XADD lift through the bus-locked xadd{w} VM
op (committing the sum atomically and recovering the old value for flags and
register writeback), and memory XCHG -- implicitly locked on x86 -- lifts
through the xchg{w} VM op. Legacy XMM data movement is modeled as sixteen
128-bit VM-local registers: register moves, bitwise XOR, MOVD/MOVQ GPR and
scalar-memory transfers, MOVSD register copies, and aligned MOVAPS/MOVDQA or
unaligned MOVUPS/MOVDQU 128-bit memory transfers. LOCK-prefixed
logical/unary/adc/sbb memory forms, 64-bit DIV/IDIV, SHLD/SHRD memory or
16-bit forms, FP/SIMD arithmetic, VEX/EVEX encodings,
external/indirect/recursive calls,
and unmodeled widths remain explicit whole-function bailouts.
"""
from __future__ import annotations

from dataclasses import dataclass

from iced_x86 import (
    Decoder, EncodingKind, FlowControl, InstructionInfoFactory, MemorySize,
    MemorySizeExt, Mnemonic, OpAccess, OpKind, Register, RegisterExt,
)

# --- VM local layout (byte offsets into RefVM.locals) ----------------------
# 16 GPRs at 0..127, flags at 128.., scratch at 160..
_R64 = [Register.RAX, Register.RCX, Register.RDX, Register.RBX, Register.RSP,
        Register.RBP, Register.RSI, Register.RDI, Register.R8, Register.R9,
        Register.R10, Register.R11, Register.R12, Register.R13, Register.R14,
        Register.R15]
# 32-bit sub-registers, SAME ORDER as _R64 -> they share their parent's local
# offset (eax and rax both at offset 0, r8d and r8 both at 64, ...). x64 writes
# to a 32-bit register zero-extend into the full 64-bit parent.
_R32 = [Register.EAX, Register.ECX, Register.EDX, Register.EBX, Register.ESP,
        Register.EBP, Register.ESI, Register.EDI, Register.R8D, Register.R9D,
        Register.R10D, Register.R11D, Register.R12D, Register.R13D, Register.R14D,
        Register.R15D]
_R16 = [Register.AX, Register.CX, Register.DX, Register.BX, Register.SP,
        Register.BP, Register.SI, Register.DI, Register.R8W, Register.R9W,
        Register.R10W, Register.R11W, Register.R12W, Register.R13W, Register.R14W,
        Register.R15W]
_R8 = [Register.AL, Register.CL, Register.DL, Register.BL, Register.SPL,
       Register.BPL, Register.SIL, Register.DIL, Register.R8L, Register.R9L,
       Register.R10L, Register.R11L, Register.R12L, Register.R13L, Register.R14L,
       Register.R15L]
_HIGH8 = {Register.AH, Register.CH, Register.DH, Register.BH}
_HIGH8_OFF = {Register.AH: 0, Register.CH: 8, Register.DH: 16, Register.BH: 24}
REG_OFF = {r: i * 8 for i, r in enumerate(_R64)}
REG32_OFF = {r: i * 8 for i, r in enumerate(_R32)}   # 32-bit reg -> parent offset
REG16_OFF = {r: i * 8 for i, r in enumerate(_R16)}
REG8_OFF = {r: i * 8 for i, r in enumerate(_R8)}
GPR_NAMES = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
_XMM = [
    Register.XMM0, Register.XMM1, Register.XMM2, Register.XMM3,
    Register.XMM4, Register.XMM5, Register.XMM6, Register.XMM7,
    Register.XMM8, Register.XMM9, Register.XMM10, Register.XMM11,
    Register.XMM12, Register.XMM13, Register.XMM14, Register.XMM15,
]
XMM_NAMES = [f"xmm{i}" for i in range(16)]

CF, ZF, SF, OF = 128, 136, 144, 152          # legacy flag locals
SA, SB, SR = 160, 168, 176                   # scratch: operand a, b, result
# extra scratch for the wide (64x64->128) multiply used by imul overflow synthesis
T0, T1, T2, T3, T4, T5 = 184, 192, 200, 208, 216, 224
PF = 232                                      # parity flag (even low-byte parity)
ALL_FLAGS = frozenset({"CF", "PF", "ZF", "SF", "OF"})
CALL_DEPTH = 240                              # active internal CALL frames
CALL_RET_BASE = 248                           # 32 x architectural return RIP
CALL_STACK_CAPACITY = 32
IMAGE_BASE = CALL_RET_BASE + CALL_STACK_CAPACITY * 8
# RVA of the guest instruction whose memory access may fault, published before
# that access. On a fault inside the interpreter the bridge's exception handler
# presents the original function's frame at exactly this IP to the unwinder
# (stub/src/daedalus_vm.c dvm_x64_bridge_handler). Zero = no guest access yet.
GUEST_RIP = IMAGE_BASE + 8
# The GS segment base (the thread's TEB); imported by the runtime at entry so
# `gs:[disp]` operands (TLS pointer, thread-safe statics) address exactly what
# the CPU would.
GS_BASE = GUEST_RIP + 8
# VA a top-level tail jump leaves to (0 = ordinary return). The bridge hands it
# to the entry shim, which performs the real `jmp` after the frame is gone.
TAIL_TARGET = GS_BASE + 8
# Sixteen legacy XMM registers, each as two little-endian 64-bit VM lanes.
# Placed after the native-frame locals (GUEST_RIP 512, GS_BASE 520,
# TAIL_TARGET 528) so none of the Cut 12/13 internal-call/shadow slots move.
XMM_BASE = TAIL_TARGET + 8
XMM_LANE_SIZE = 16
XMM_OFF = {register: XMM_BASE + i * XMM_LANE_SIZE for i, register in enumerate(_XMM)}
LOCALS_NEEDED = XMM_BASE + len(_XMM) * XMM_LANE_SIZE
_XMM_MOVES = {
    Mnemonic.MOVAPS: "movaps",
    Mnemonic.MOVUPS: "movups",
    Mnemonic.MOVDQA: "movdqa",
    Mnemonic.MOVDQU: "movdqu",
}
_XMM_XORS = {
    Mnemonic.PXOR: "pxor",
    Mnemonic.XORPS: "xorps",
    Mnemonic.XORPD: "xorpd",
}

MASK64 = (1 << 64) - 1
SIGN64 = 63
MASK32 = (1 << 32) - 1
SIGN32 = 31
MASK16 = (1 << 16) - 1
SIGN16 = 15
MASK8 = (1 << 8) - 1
SIGN8 = 7


def _width_mask(width: int) -> int:
    try:
        return {8: MASK8, 16: MASK16, 32: MASK32, 64: MASK64}[width]
    except KeyError as exc:
        raise LiftUnsupported(f"unsupported integer width {width}") from exc


def _width_signbit(width: int) -> int:
    try:
        return {8: SIGN8, 16: SIGN16, 32: SIGN32, 64: SIGN64}[width]
    except KeyError as exc:
        raise LiftUnsupported(f"unsupported integer width {width}") from exc


class LiftUnsupported(Exception):
    """Raised when an instruction/operand cannot be faithfully lifted; the packer
    then leaves the whole function native."""


#: Guest stack bytes below the selected function's entry RSP that the native
#: bridge keeps free of its own state (stub/src/daedalus_x64_thunk.asm
#: DVM_X64_GUEST_STACK_BYTES, stub/src/daedalus_vm.h). The first 48 bytes are
#: the generated shim's own slots (saved RFLAGS, shadow space, return address);
#: the common bridge reserves the rest and keeps its frame, its unwind machine
#: frame and the interpreter strictly below. A function whose proven stack use
#: exceeds this bound is rejected whole.
GUEST_STACK_BYTES = 0x1000
#: Upper bound for one native call-out's copied argument window (qwords).
CALLOUT_WINDOW_MAX_QWORDS = GUEST_STACK_BYTES // 8
#: Minimum call-out window: the callee's 32-byte Win64 home space.
CALLOUT_WINDOW_MIN_QWORDS = 4


@dataclass(frozen=True)
class ExternalCallSite:
    """One CALL whose target is native code outside the selected extent.

    ``kind`` is ``"direct"`` (``target_rva`` is the callee) or ``"rip_memory"``
    (``target_rva`` is the RVA of the 64-bit pointer slot the CALL reads at
    execution time, e.g. an IAT entry or a CFG dispatch pointer).
    ``window_qwords`` is the statically proven guest frame size at the call
    site (at least the 32-byte home space); the runtime copies exactly that many
    qwords from the guest RSP into the callee's argument area.
    """

    rva: int
    return_rva: int
    kind: str
    target_rva: int
    window_qwords: int


@dataclass(frozen=True)
class InternalCallAnalysis:
    """Context-sensitive return classification for one selected extent.

    Daedalus has a separate return stack, while the lifted x64 register model
    must still reproduce CALL's physical stack write and RET's RSP movement.
    A RET therefore needs one static role: either an internal return or the
    selected function's outer return (which the native entry thunk performs).

    ``external_calls`` lists native call-outs. ``max_stack_bytes`` is the
    deepest proven guest stack use below the entry RSP (``None`` when the stack
    pointer was not tracked, which only the non-strict snippet mode allows).
    ``fault_padding_rvas`` are INT3 bytes that directly follow a CALL (the MSVC
    no-return padding); they lift to a fail-fast HALT.
    """

    internal_call_rvas: tuple[int, ...]
    internal_return_rvas: tuple[int, ...]
    top_level_return_rvas: tuple[int, ...]
    max_call_depth: int
    external_calls: tuple[ExternalCallSite, ...] = ()
    max_stack_bytes: int | None = 0
    fault_padding_rvas: tuple[int, ...] = ()
    # Instructions whose memory access may fault (`_may_fault`); the lift
    # publishes each one's RVA so a fault presents the original frame there.
    published_fault_rvas: tuple[int, ...] = ()
    # Instructions unreachable from the entry; lifted as a fail-fast HALT.
    dead_rvas: tuple[int, ...] = ()
    # Top-level tail jumps leaving the extent: (jmp RVA, kind, target RVA) with
    # kind "direct" (target is the callee) or "rip_memory" (target is the
    # 64-bit pointer slot read at execution time, e.g. an IAT entry).
    tail_exits: tuple[tuple[int, str, int], ...] = ()


class _Asm:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, s: str) -> None:
        self.lines.append("  " + s)

    def label(self, name: str) -> None:
        self.lines.append(name + ":")

    def text(self) -> str:
        return ".code\n" + "\n".join(self.lines) + "\n"


def _lbl(addr: int) -> str:
    return f"L_{addr:X}"


class _Lifter:
    def __init__(self, code: bytes, base: int, optimize_flags: bool = True,
                 strict_frame: bool = False,
                 ranges: tuple[tuple[int, int], ...] | None = None) -> None:
        self.code = code
        self.base = base
        self.ranges = _normalize_range_layout(len(code), base, ranges)
        self.range_bounds = _range_bounds(self.ranges)
        self.end = max(end for _begin, end in self.range_bounds)
        self.optimize_flags = optimize_flags
        self.strict_frame = strict_frame
        self.a = _Asm()
        self._lblctr = 0
        self.live_flags_by_ip: dict[int, set[str]] = {}

    def _owns_rva(self, rva: int) -> bool:
        return _in_ranges(self.range_bounds, rva)

    def _get_live_flags(self, ip: int) -> set[str]:
        # With flag optimization off, every flag is live. Returning None here
        # made some paths (NEG, shifts, rotates) treat it as "no flags live"
        # and silently drop their flag writes, while the add/sub emitters read
        # None as "all live". One representation keeps every path consistent.
        if not self.optimize_flags:
            return ALL_FLAGS
        return self.live_flags_by_ip.get(ip, ALL_FLAGS)

    def _new_label(self) -> str:
        """A unique intra-instruction label (for CL-shift zero-count guards).
        Prefixed so it never collides with the `L_<ip>` instruction labels."""
        self._lblctr += 1
        return f"g{self._lblctr}"

    # -- primitive emit helpers ------------------------------------------
    def _reg_info(self, reg):
        """Return (local_offset, width_bits) for a supported GPR, else bail.

        Every low sub-register shares its parent's 64-bit local. High-8 aliases
        (AH, CH, DH, BH) map to bits 8..15 of RAX, RCX, RDX, RBX."""
        if reg in REG_OFF:
            return REG_OFF[reg], 64
        if reg in REG32_OFF:
            return REG32_OFF[reg], 32
        if reg in REG16_OFF:
            return REG16_OFF[reg], 16
        if reg in REG8_OFF:
            return REG8_OFF[reg], 8
        if reg in _HIGH8_OFF:
            return _HIGH8_OFF[reg], 8
        raise LiftUnsupported(f"unsupported register {reg!r}")

    def rd_reg(self, reg) -> None:
        if reg in _HIGH8_OFF:
            off = _HIGH8_OFF[reg]
            self.a(f"local_addr {off}")
            self.a("load64")
            self.push_imm(8); self.a("shr")
            self.push_imm(0xFF); self.a("and")
            return
        off, width = self._reg_info(reg)
        self.a(f"local_addr {off}")
        self.a("load64")
        if width < 64:
            self.push_imm(_width_mask(width))
            self.a("and")

    def wr_reg(self, reg) -> None:
        # value on top of stack -> reg local. store64 pops [addr, val].
        if reg in _HIGH8_OFF:
            off = _HIGH8_OFF[reg]
            self.push_imm(0xFF); self.a("and")
            self.push_imm(8); self.a("shl")
            self.a(f"local_addr {off}"); self.a("load64")
            self.push_imm((~(0xFF << 8)) & MASK64); self.a("and")
            self.a("or")
            self.a(f"local_addr {off}")
            self.a("swap")
            self.a("store64")
            return
        off, width = self._reg_info(reg)
        mask = _width_mask(width)
        if width == 32:                       # 32-bit writes zero-extend
            self.push_imm(mask)
            self.a("and")
        elif width < 32:                      # 8/16-bit writes preserve parent
            self.push_imm(mask); self.a("and")
            self.a(f"local_addr {off}"); self.a("load64")
            self.push_imm((~mask) & MASK64); self.a("and")
            self.a("or")
        self.a(f"local_addr {off}")
        self.a("swap")
        self.a("store64")

    def rd_local(self, off: int) -> None:
        self.a(f"local_addr {off}")
        self.a("load64")

    def wr_local(self, off: int) -> None:
        self.a(f"local_addr {off}")
        self.a("swap")
        self.a("store64")

    def push_imm(self, v: int) -> None:
        self.a(f"push_imm64 0x{v & MASK64:016X}")

    def _memory_width(self, instr) -> int:
        try:
            size = int(MemorySizeExt.size(instr.memory_size))
        except (TypeError, ValueError) as exc:
            raise LiftUnsupported("memory operand has no scalar width") from exc
        width = size * 8
        if width not in (8, 16, 32, 64):
            raise LiftUnsupported(f"unsupported memory width {width}")
        return width

    def push_operand(self, instr, i: int, width: int = 64) -> None:
        """Push operand i (register or immediate) at the given operation width.

        A register source must match the operation width exactly (no mixed-width
        forms); an immediate is masked to the width. Bails on anything else."""
        k = instr.op_kind(i)
        if k == OpKind.REGISTER:
            reg = instr.op_register(i)
            _, rw = self._reg_info(reg)       # bails on unsupported sub-register
            if rw != width:
                raise LiftUnsupported("mixed-width register operand")
            self.rd_reg(reg)
        elif k in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE16, OpKind.IMMEDIATE32,
                   OpKind.IMMEDIATE64, OpKind.IMMEDIATE8TO16,
                   OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64,
                   OpKind.IMMEDIATE32TO64):
            v = instr.immediate(i)
            if width < 64:
                v &= _width_mask(width)
            self.push_imm(v)
        elif k == OpKind.MEMORY:
            # memory source: effective address -> load at the operation width.
            if self._memory_width(instr) != width:
                raise LiftUnsupported("memory operand width mismatch")
            self._emit_effective_address(instr)
            self.a(f"load{width}")
        else:
            raise LiftUnsupported(f"operand kind {k!r}")

    def require_reg(self, instr, i: int):
        """Destination operand must be a supported GPR; return (reg, width)."""
        if instr.op_kind(i) != OpKind.REGISTER:
            raise LiftUnsupported("expected a register operand")
        reg = instr.op_register(i)
        off, width = self._reg_info(reg)      # bails on unsupported sub-register
        return reg, width

    # -- legacy XMM data movement ------------------------------------------
    def _require_legacy_registers(self, instr, mnemonic: str):
        if instr.encoding != EncodingKind.LEGACY:
            raise LiftUnsupported(f"{mnemonic} VEX/EVEX encoding is not supported")
        if instr.op_count != 2 or any(
                instr.op_kind(index) != OpKind.REGISTER for index in (0, 1)):
            raise LiftUnsupported(f"{mnemonic} requires register-only operands")
        return instr.op_register(0), instr.op_register(1)

    def _require_legacy_binary(self, instr, mnemonic: str) -> None:
        if instr.encoding != EncodingKind.LEGACY:
            raise LiftUnsupported(f"{mnemonic} VEX/EVEX encoding is not supported")
        if instr.op_count != 2:
            raise LiftUnsupported(f"{mnemonic} requires exactly two operands")

    def _xmm_offset(self, register) -> int:
        try:
            return XMM_OFF[register]
        except KeyError as exc:
            raise LiftUnsupported(
                f"expected an XMM0-XMM15 register, got {register!r}") from exc

    def _read_xmm(self, register) -> None:
        """Load XMM low/high qwords into T0/T1."""
        offset = self._xmm_offset(register)
        self.rd_local(offset); self.wr_local(T0)
        self.rd_local(offset + 8); self.wr_local(T1)

    def _write_xmm_from_temps(self, register) -> None:
        """Store T0/T1 as an XMM register's low/high qwords."""
        offset = self._xmm_offset(register)
        self.rd_local(T0); self.wr_local(offset)
        self.rd_local(T1); self.wr_local(offset + 8)

    def _require_xmm_memory_size(self, instr, mnemonic: str) -> None:
        try:
            size = int(MemorySizeExt.size(instr.memory_size))
        except (TypeError, ValueError) as exc:
            raise LiftUnsupported(f"{mnemonic} memory operand has no width") from exc
        if size != 16:
            raise LiftUnsupported(f"{mnemonic} memory operand must be 128 bits")

    def _xmm_move(self, instr, mnemonic: str) -> None:
        self._require_legacy_binary(instr, mnemonic)
        destination_kind = instr.op_kind(0)
        source_kind = instr.op_kind(1)
        if destination_kind == OpKind.REGISTER and source_kind == OpKind.REGISTER:
            destination = instr.op_register(0)
            source = instr.op_register(1)
            self._xmm_offset(destination)
            self._xmm_offset(source)
            self._read_xmm(source)
            self._write_xmm_from_temps(destination)
            return
        # Aligned forms use one hardware-aligned VM boundary so the #GP fault
        # contract is exact; unaligned forms use MOVdqu's no-alignment boundary
        # for stores and two ordinary loads for reads (no destination commit
        # until both lanes are available).
        aligned = mnemonic in ("movaps", "movdqa")
        if destination_kind == OpKind.REGISTER and source_kind == OpKind.MEMORY:
            destination = instr.op_register(0)
            self._xmm_offset(destination)
            self._require_xmm_memory_size(instr, mnemonic)
            self._emit_effective_address(instr); self.wr_local(T5)
            if aligned:
                # load128a replaces the address with the low lane and pushes
                # the high lane. Move high into T1 first, then low into T0.
                self.rd_local(T5); self.a("load128a")
                self.wr_local(T1); self.wr_local(T0)
            else:
                self.rd_local(T5); self.a("load64"); self.wr_local(T0)
                self.rd_local(T5); self.push_imm(8); self.a("add")
                self.a("load64"); self.wr_local(T1)
            self._write_xmm_from_temps(destination)
            return
        if destination_kind == OpKind.MEMORY and source_kind == OpKind.REGISTER:
            source = instr.op_register(1)
            self._xmm_offset(source)
            self._require_xmm_memory_size(instr, mnemonic)
            self._emit_effective_address(instr); self.wr_local(T5)
            self._read_xmm(source)
            # store128/store128a pop high, low, then address. Each calls one
            # hardware 128-bit store boundary, so a cross-page or alignment
            # fault cannot commit only the first lane.
            self.rd_local(T5); self.rd_local(T0); self.rd_local(T1)
            self.a("store128a" if aligned else "store128")
            return
        raise LiftUnsupported(
            f"{mnemonic} requires XMM/XMM or one XMM and one memory operand")

    def _xmm_logical(self, instr, mnemonic: str) -> None:
        destination, source = self._require_legacy_registers(instr, mnemonic)
        destination_offset = self._xmm_offset(destination)
        source_offset = self._xmm_offset(source)
        self.rd_local(destination_offset); self.rd_local(source_offset); self.a("xor")
        self.wr_local(T0)
        self.rd_local(destination_offset + 8); self.rd_local(source_offset + 8)
        self.a("xor"); self.wr_local(T1)
        self._write_xmm_from_temps(destination)

    def _movsd_xmm(self, instr) -> None:
        """Legacy MOVSD xmm,xmm: copy the low qword, preserve dest bits 64..127."""
        destination, source = self._require_legacy_registers(instr, "movsd")
        destination_offset = self._xmm_offset(destination)
        source_offset = self._xmm_offset(source)
        self.rd_local(destination_offset + 8); self.wr_local(T1)
        self.rd_local(source_offset); self.wr_local(T0)
        self._write_xmm_from_temps(destination)

    def _movd_movq(self, instr, *, width: int) -> None:
        mnemonic = "movd" if width == 32 else "movq"
        self._require_legacy_binary(instr, mnemonic)
        destination_kind = instr.op_kind(0)
        source_kind = instr.op_kind(1)
        destination = (
            instr.op_register(0) if destination_kind == OpKind.REGISTER else None)
        source = instr.op_register(1) if source_kind == OpKind.REGISTER else None
        destination_is_xmm = destination in XMM_OFF if destination is not None else False
        source_is_xmm = source in XMM_OFF if source is not None else False
        if destination_is_xmm:
            if source_kind == OpKind.MEMORY:
                if self._memory_width(instr) != width:
                    raise LiftUnsupported(f"{mnemonic} memory source width mismatch")
                self._emit_effective_address(instr); self.a(f"load{width}")
                self.wr_local(T0)
            elif source_is_xmm:
                if width != 64:
                    raise LiftUnsupported("movd does not support an XMM register source")
                self.rd_local(self._xmm_offset(source)); self.wr_local(T0)
            elif source_kind == OpKind.REGISTER:
                _source_offset, source_width = self._reg_info(source)
                if source_width != width:
                    raise LiftUnsupported(f"{mnemonic} GPR source width mismatch")
                self.rd_reg(source); self.wr_local(T0)
            else:
                raise LiftUnsupported(f"{mnemonic} source must be GPR, XMM, or memory")
            # Both MOVD and MOVQ zero the destination's upper qword.
            self.push_imm(0); self.wr_local(T1)
            self._write_xmm_from_temps(destination)
            return
        if destination_kind == OpKind.MEMORY:
            if not source_is_xmm:
                raise LiftUnsupported(f"{mnemonic} memory store requires an XMM source")
            if self._memory_width(instr) != width:
                raise LiftUnsupported(f"{mnemonic} memory destination width mismatch")
            self._emit_effective_address(instr)
            self.rd_local(self._xmm_offset(source))
            self.a(f"store{width}")
            return
        if not source_is_xmm:
            raise LiftUnsupported(f"{mnemonic} requires one XMM register operand")
        if destination_kind != OpKind.REGISTER:
            raise LiftUnsupported(f"{mnemonic} destination must be a GPR or memory")
        _destination_offset, destination_width = self._reg_info(destination)
        if destination_width != width:
            raise LiftUnsupported(f"{mnemonic} GPR destination width mismatch")
        self.rd_local(self._xmm_offset(source)); self.wr_reg(destination)

    def _read_rmw_destination(self, instr, *, atomic: bool = False):
        """Read operand zero into SA and preserve its destination geometry.

        Returns ``(register_or_none, width)``. For a memory destination the
        effective address is captured in T5 before any source evaluation, so a
        later store uses the exact address selected by the source instruction.

        LOCK-prefixed memory forms are only accepted with ``atomic=True`` (the
        add/sub/inc/dec paths, which commit through the bus-locked xadd{w} VM
        op). In that case SA is NOT populated here -- the atomic op itself
        returns the old memory value, and the caller stores it into SA after
        evaluating the source. Other LOCK-prefixed forms (logical RMW, unary,
        shifts, adc/sbb) remain rejected: the VM has no atomic xor/and/or
        primitive. LOCK on a register-only form is architecturally invalid and
        iced decodes it as a bad instruction, so it never reaches this path.
        """
        kind = instr.op_kind(0)
        if kind == OpKind.REGISTER:
            dst, width = self.require_reg(instr, 0)
            self.rd_reg(dst); self.wr_local(SA)
            return dst, width
        if kind == OpKind.MEMORY:
            locked = instr.has_lock_prefix
            if locked and not atomic:
                raise LiftUnsupported(
                    "LOCK-prefixed memory RMW is only supported for add/sub/inc/dec")
            width = self._memory_width(instr)
            self._emit_effective_address(instr); self.wr_local(T5)
            if not locked:
                self.rd_local(T5); self.a(f"load{width}"); self.wr_local(SA)
            return None, width
        raise LiftUnsupported("expected a register or memory destination")

    def _write_rmw_destination(self, dst, width: int) -> None:
        """Write SR to the destination captured by _read_rmw_destination."""
        if dst is not None:
            self.rd_local(SR); self.wr_reg(dst)
            return
        self.rd_local(T5); self.rd_local(SR); self.a(f"store{width}")

    # -- flag emit -------------------------------------------------------
    # These are parameterized by `signbit` so 32- and 64-bit results share one
    # implementation. The default (SIGN64) makes the 64-bit path byte-identical
    # to cut 1. At 32-bit width the scratch SA/SB/SR are already masked to 32
    # bits by the caller, so an unsigned/sign-bit test at bit 31 is exact.
    def _pf_from_sr(self) -> None:
        # PF is one for even parity in the low result byte. XOR-fold to one bit.
        self.rd_local(SR); self.push_imm(0xFF); self.a("and"); self.wr_local(T5)
        for shift in (4, 2, 1):
            self.rd_local(T5); self.rd_local(T5); self.push_imm(shift); self.a("shr")
            self.a("xor"); self.wr_local(T5)
        self.rd_local(T5); self.push_imm(1); self.a("and")
        self.push_imm(0); self.a("cmp_eq"); self.wr_local(PF)

    def _zf_sf_from_sr(self, signbit: int = SIGN64, live_flags: set[str] | None = None) -> None:
        if live_flags is None or "ZF" in live_flags:
            self.rd_local(SR); self.push_imm(0); self.a("cmp_eq"); self.wr_local(ZF)
        if live_flags is None or "SF" in live_flags:
            self.rd_local(SR); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and"); self.wr_local(SF)
        if live_flags is None or "PF" in live_flags:
            self._pf_from_sr()

    def flags_logical(self, signbit: int = SIGN64, live_flags: set[str] | None = None) -> None:
        if live_flags is not None and not live_flags:
            return
        self._zf_sf_from_sr(signbit, live_flags)
        if live_flags is None or "CF" in live_flags:
            self.push_imm(0); self.wr_local(CF)
        if live_flags is None or "OF" in live_flags:
            self.push_imm(0); self.wr_local(OF)

    def flags_add(self, set_cf: bool = True, signbit: int = SIGN64, live_flags: set[str] | None = None) -> None:
        if live_flags is not None and not live_flags:
            return
        self._zf_sf_from_sr(signbit, live_flags)
        if set_cf and (live_flags is None or "CF" in live_flags):
            self.rd_local(SR); self.rd_local(SA); self.a("cmp_lt"); self.wr_local(CF)
        if live_flags is None or "OF" in live_flags:
            self.rd_local(SA); self.rd_local(SR); self.a("xor")
            self.rd_local(SB); self.rd_local(SR); self.a("xor")
            self.a("and"); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and"); self.wr_local(OF)

    def flags_sub(self, set_cf: bool = True, signbit: int = SIGN64, live_flags: set[str] | None = None) -> None:
        if live_flags is not None and not live_flags:
            return
        self._zf_sf_from_sr(signbit, live_flags)
        if set_cf and (live_flags is None or "CF" in live_flags):
            self.rd_local(SA); self.rd_local(SB); self.a("cmp_lt"); self.wr_local(CF)
        if live_flags is None or "OF" in live_flags:
            self.rd_local(SA); self.rd_local(SB); self.a("xor")
            self.rd_local(SA); self.rd_local(SR); self.a("xor")
            self.a("and"); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and"); self.wr_local(OF)

    # -- instruction lifters --------------------------------------------
    def _mask_sr(self, width: int) -> None:
        """After a raw VM op, mask the result to the operation width so the
        stored SR (and the flag math over it) reflects the wrapped value. A
        no-op for 64-bit (keeps the cut-1 emission byte-identical)."""
        if width < 64:
            self.push_imm(_width_mask(width)); self.a("and")

    def _locked_atomic_addend(self, instr, vmop: str) -> bool:
        """True when this instruction is a LOCK-prefixed memory add/sub that
        commits through the bus-locked xadd{w} VM op."""
        return (instr.has_lock_prefix
                and instr.op_kind(0) == OpKind.MEMORY
                and vmop in ("add", "sub"))

    def _emit_locked_xadd(self, vmop: str, width: int) -> None:
        """Commit ``lock add/sub [mem], SB`` atomically and leave SA = old value.

        Emits rd_local(T5) then the width-truncated addend (the two's-complement
        negation of SB for sub) then xadd{w}: the VM op pops val then addr,
        performs *addr += val as one bus-locked operation and pushes the OLD
        zero-extended memory value, which lands in SA -- exactly what the
        non-atomic path's load{width} produced, so result/flag computation
        below is shared verbatim. The trailing store is skipped: the atomic op
        already committed the updated memory."""
        self.rd_local(T5)
        self.rd_local(SB)
        if vmop == "sub":
            self.a("neg")
        self.a(f"xadd{width}")
        self.wr_local(SA)

    def _binop(self, instr, vmop: str, kind: str, writeback: bool = True,
               set_cf: bool = True) -> None:
        """dst = dst OP src, computing flags. kind in {add,sub,logical}."""
        atomic = writeback and self._locked_atomic_addend(instr, vmop)
        dst, width = self._read_rmw_destination(instr, atomic=atomic)
        signbit = _width_signbit(width)
        # SB = src (same width as dst; immediate masked to width)
        self.push_operand(instr, 1, width); self.wr_local(SB)
        if atomic:
            self._emit_locked_xadd(vmop, width)
        # SR = (SA OP SB) masked to width
        self.rd_local(SA); self.rd_local(SB); self.a(vmop)
        self._mask_sr(width); self.wr_local(SR)
        if writeback and not atomic:
            self._write_rmw_destination(dst, width)
        live = self._get_live_flags(instr.ip)
        if kind == "add":
            self.flags_add(set_cf=set_cf, signbit=signbit, live_flags=live)
        elif kind == "sub":
            self.flags_sub(set_cf=set_cf, signbit=signbit, live_flags=live)
        else:
            self.flags_logical(signbit=signbit, live_flags=live)

    def _mov(self, instr) -> None:
        if instr.op_kind(0) == OpKind.MEMORY:
            # store{w} pops [addr, val]. The decoded memory width makes register
            # and immediate stores unambiguous; push_operand validates both.
            width = self._memory_width(instr)
            self._emit_effective_address(instr)      # -> [addr]
            self.push_operand(instr, 1, width)        # -> [addr, val]
            self.a(f"store{width}")
            return
        dst, width = self.require_reg(instr, 0)
        self.push_operand(instr, 1, width)            # reg / imm / memory source
        self.wr_reg(dst)

    def _push(self, instr) -> None:
        if instr.op_count != 1:
            raise LiftUnsupported("push requires one operand")
        # x64 PUSH evaluates its source using the pre-decrement RSP. Operand
        # immediates are decoded by iced as sign-extended-to-64 forms.
        self.push_operand(instr, 0, 64); self.wr_local(SA)
        self.rd_reg(Register.RSP); self.push_imm(8); self.a("sub")
        self.wr_reg(Register.RSP)
        self.rd_reg(Register.RSP); self.rd_local(SA); self.a("store64")

    def _pop(self, instr) -> None:
        if instr.op_count != 1:
            raise LiftUnsupported("pop requires one operand")
        kind = instr.op_kind(0)
        if kind == OpKind.REGISTER:
            dst, width = self.require_reg(instr, 0)
            if width != 64:
                raise LiftUnsupported("only 64-bit pop registers are modeled")
        elif kind == OpKind.MEMORY:
            dst = None
            if self._memory_width(instr) != 64:
                raise LiftUnsupported("only 64-bit pop memory is modeled")
        else:
            raise LiftUnsupported("pop destination must be a register or memory")

        self.rd_reg(Register.RSP); self.a("load64"); self.wr_local(SA)
        self.rd_reg(Register.RSP); self.push_imm(8); self.a("add")
        self.wr_reg(Register.RSP)
        if dst is not None:
            # POP RSP writes the popped value after the architectural increment.
            self.rd_local(SA); self.wr_reg(dst)
        else:
            # Intel computes a POP memory effective address after incrementing RSP.
            self._emit_effective_address(instr)
            self.rd_local(SA); self.a("store64")

    def _leave(self, instr) -> None:
        if instr.op_count:
            raise LiftUnsupported("leave with explicit operands is not modeled")
        self.rd_reg(Register.RBP); self.wr_reg(Register.RSP)
        self.rd_reg(Register.RSP); self.a("load64"); self.wr_local(SA)
        self.rd_reg(Register.RSP); self.push_imm(8); self.a("add")
        self.wr_reg(Register.RSP)
        self.rd_local(SA); self.wr_reg(Register.RBP)

    def _extension_source_width(self, instr) -> int:
        kind = instr.op_kind(1)
        if kind == OpKind.REGISTER:
            _off, width = self._reg_info(instr.op_register(1))
            return width
        if kind == OpKind.MEMORY:
            return self._memory_width(instr)
        raise LiftUnsupported("extension source must be a register or memory")

    def _push_sign_extended(self, source_width: int) -> None:
        """Sign-extend the stack top from source_width to 64 bits."""
        source_mask = _width_mask(source_width)
        self.push_imm(source_mask); self.a("and"); self.wr_local(T0)
        self.rd_local(T0)
        self.rd_local(T0); self.push_imm(source_width - 1); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")
        self.push_imm((~source_mask) & MASK64); self.a("and")
        self.a("or")

    def _extend_move(self, instr, *, signed: bool, movsxd: bool = False) -> None:
        dst, dst_width = self.require_reg(instr, 0)
        source_width = self._extension_source_width(instr)
        if movsxd:
            if dst_width != 64 or source_width != 32:
                raise LiftUnsupported("movsxd requires a 64-bit destination and 32-bit source")
        elif source_width not in (8, 16) or dst_width <= source_width:
            raise LiftUnsupported("invalid movzx/movsx operand widths")
        self.push_operand(instr, 1, source_width)
        if signed:
            self._push_sign_extended(source_width)
        self.wr_reg(dst)

    def _setcc(self, instr, mnemonic) -> None:
        if instr.op_count != 1:
            raise LiftUnsupported("setcc requires one destination")
        kind = instr.op_kind(0)
        if kind == OpKind.REGISTER:
            dst, width = self.require_reg(instr, 0)
            if width != 8:
                raise LiftUnsupported("setcc register destination must be low-8")
            self._cc(mnemonic)
            self.wr_reg(dst)
            return
        if kind == OpKind.MEMORY:
            if self._memory_width(instr) != 8:
                raise LiftUnsupported("setcc memory destination must be one byte")
            self._emit_effective_address(instr)
            self._cc(mnemonic)
            self.a("store8")
            return
        raise LiftUnsupported("setcc destination must be low-8 register or memory")

    def _cmovcc(self, instr, mnemonic) -> None:
        dst, width = self.require_reg(instr, 0)
        if width not in (16, 32, 64):
            raise LiftUnsupported("cmovcc destination must be 16, 32, or 64 bits")
        self.rd_reg(dst); self.wr_local(SA)
        # Intel loads a memory source before testing the condition, so faults
        # and accesses are not hidden by a false predicate.
        self.push_operand(instr, 1, width); self.wr_local(SB)
        use_old = self._new_label()
        write = self._new_label()
        self._cc(mnemonic); self.a(f"jz {use_old}")
        self.rd_local(SB); self.a(f"jmp {write}")
        self.a.label(use_old); self.rd_local(SA)
        self.a.label(write); self.wr_reg(dst)

    def _xchg(self, instr) -> None:
        if instr.op_kind(0) == OpKind.REGISTER and instr.op_kind(1) == OpKind.REGISTER:
            left, width = self.require_reg(instr, 0)
            right, right_width = self.require_reg(instr, 1)
            if right_width != width:
                raise LiftUnsupported("xchg operands have different widths")
            self.rd_reg(left); self.wr_local(SA)
            self.rd_reg(right); self.wr_local(SB)
            self.rd_local(SB); self.wr_reg(left)
            self.rd_local(SA); self.wr_reg(right)
            return
        # Memory form: exactly one memory operand, exactly one register. XCHG
        # with memory is implicitly bus-locked on x86 (no LOCK prefix needed),
        # and the xchg{w} VM op is the matching atomic swap. No flags.
        kinds = (instr.op_kind(0), instr.op_kind(1))
        if kinds.count(OpKind.MEMORY) != 1 or kinds.count(OpKind.REGISTER) != 1:
            raise LiftUnsupported("xchg requires a register pair or one memory operand")
        reg_index = 0 if kinds[0] == OpKind.REGISTER else 1
        reg, reg_width = self.require_reg(instr, reg_index)
        width = self._memory_width(instr)
        if reg_width != width:
            raise LiftUnsupported("xchg operands have different widths")
        self._emit_effective_address(instr); self.wr_local(T5)
        # xchg{w} pops val then addr, swaps atomically, pushes the OLD memory
        # value -- which is exactly what the architecture writes back into the
        # register operand.
        self.rd_local(T5); self.rd_reg(reg); self.a(f"xchg{width}")
        self.wr_reg(reg)

    def _xadd(self, instr) -> None:
        if instr.op_count != 2 or instr.op_kind(1) != OpKind.REGISTER:
            raise LiftUnsupported("xadd requires a register source operand")
        src, src_width = self.require_reg(instr, 1)
        kind0 = instr.op_kind(0)
        memory_form = kind0 == OpKind.MEMORY
        if memory_form:
            width = self._memory_width(instr)
            dst = None
        elif kind0 == OpKind.REGISTER:
            dst, width = self.require_reg(instr, 0)
        else:
            raise LiftUnsupported("xadd destination must be a register or memory")
        if src_width != width:
            raise LiftUnsupported("xadd operands have different widths")
        if memory_form:
            # xadd [mem], reg: temp = *mem; *mem += reg; reg = temp. The memory
            # half commits through the bus-locked xadd{w} VM op (faithful with
            # or without a LOCK prefix: the interpreter is single-threaded);
            # the op's pushed OLD value is the architectural writeback into
            # the source register. Flags are exactly ADD's.
            self._emit_effective_address(instr); self.wr_local(T5)
            self.rd_reg(src); self.wr_local(SB)
            self.rd_local(T5); self.rd_local(SB); self.a(f"xadd{width}")
            self.wr_local(SA)
        else:
            self.rd_reg(dst); self.wr_local(SA)
            self.rd_reg(src); self.wr_local(SB)
        # SA = original destination value and SB = original source value for
        # both forms. SR = (SA + SB) masked to width -- the sum xadd produces.
        self.rd_local(SA); self.rd_local(SB); self.a("add")
        self._mask_sr(width); self.wr_local(SR)
        if memory_form:
            # The atomic op already committed the sum to memory; the source
            # register receives the OLD memory value.
            self.rd_local(SA); self.wr_reg(src)
        else:
            # SRC receives the old destination value and DEST the sum. Writing
            # SRC first and DEST last reproduces real hardware when both operands
            # name the same register (xadd eax,eax doubles: the DEST write is the
            # one that survives, proven against both Unicorn and physical x64 --
            # the Intel pseudocode's sequential reading is misleading there).
            self.rd_local(SA); self.wr_reg(src)
            self.rd_local(SR); self.wr_reg(dst)
        live = self._get_live_flags(instr.ip)
        self.flags_add(signbit=_width_signbit(width), live_flags=live)

    def _bswap(self, instr) -> None:
        dst, width = self.require_reg(instr, 0)
        if width not in (32, 64):
            raise LiftUnsupported("bswap supports only 32-bit or 64-bit registers")
        self.rd_reg(dst); self.wr_local(SA)
        self.push_imm(0)
        byte_count = width // 8
        for source_byte in range(byte_count):
            self.rd_local(SA)
            if source_byte:
                self.push_imm(source_byte * 8); self.a("shr")
            self.push_imm(0xFF); self.a("and")
            destination_shift = (byte_count - 1 - source_byte) * 8
            if destination_shift:
                self.push_imm(destination_shift); self.a("shl")
            self.a("or")
        self.wr_reg(dst)

    def _adc_sbb(self, instr, *, subtract: bool) -> None:
        dst, width = self._read_rmw_destination(instr)
        signbit = _width_signbit(width)
        self.push_operand(instr, 1, width); self.wr_local(SB)
        self.rd_local(CF); self.push_imm(1); self.a("and"); self.wr_local(T0)

        self.rd_local(SA); self.rd_local(SB)
        self.a("sub" if subtract else "add")
        self._mask_sr(width); self.wr_local(T1)
        self.rd_local(T1); self.rd_local(T0)
        self.a("sub" if subtract else "add")
        self._mask_sr(width); self.wr_local(SR)
        self._write_rmw_destination(dst, width)

        if subtract:
            self.flags_sub(set_cf=False, signbit=signbit, live_flags=self._get_live_flags(instr.ip))
            self.rd_local(SA); self.rd_local(SB); self.a("cmp_lt"); self.wr_local(T2)
            self.rd_local(T1); self.rd_local(T0); self.a("cmp_lt")
        else:
            self.flags_add(set_cf=False, signbit=signbit, live_flags=self._get_live_flags(instr.ip))
            self.rd_local(T1); self.rd_local(SA); self.a("cmp_lt"); self.wr_local(T2)
            self.rd_local(SR); self.rd_local(T1); self.a("cmp_lt")
        self.rd_local(T2); self.a("or"); self.wr_local(CF)

    def _unary(self, instr, vmop: str) -> None:
        # neg / not: dst = OP dst
        dst, width = self._read_rmw_destination(instr)
        signbit = _width_signbit(width)
        if vmop == "neg":
            self.rd_local(SA); self.a("neg"); self._mask_sr(width); self.wr_local(SR)
            self._write_rmw_destination(dst, width)
            live = self._get_live_flags(instr.ip)
            if live:
                self._zf_sf_from_sr(signbit, live)
                if "CF" in live:
                    self.rd_local(SA); self.push_imm(0); self.a("cmp_ne"); self.wr_local(CF)
                if "OF" in live:
                    self.push_imm(0); self.wr_local(SB)  # SB=0 (subtrahend a=0 form)
                    self.rd_local(SB); self.rd_local(SA); self.a("xor")   # 0 ^ SA
                    self.rd_local(SB); self.rd_local(SR); self.a("xor")   # 0 ^ SR
                    self.a("and"); self.push_imm(signbit); self.a("shr")
                    self.push_imm(1); self.a("and"); self.wr_local(OF)
        else:  # not: no flags affected
            self.rd_local(SA); self.a("not"); self._mask_sr(width); self.wr_local(SR)
            self._write_rmw_destination(dst, width)

    def _incdec(self, instr, add: bool) -> None:
        # inc/dec: like add/sub of 1 but PRESERVE CF (x64 semantics).
        vmop = "add" if add else "sub"
        atomic = self._locked_atomic_addend(instr, vmop)
        dst, width = self._read_rmw_destination(instr, atomic=atomic)
        signbit = _width_signbit(width)
        self.push_imm(1); self.wr_local(SB)
        if atomic:
            self._emit_locked_xadd(vmop, width)
        self.rd_local(SA); self.rd_local(SB)
        self.a(vmop); self._mask_sr(width); self.wr_local(SR)
        if not atomic:
            self._write_rmw_destination(dst, width)
        live = self._get_live_flags(instr.ip)
        (self.flags_add if add else self.flags_sub)(set_cf=False, signbit=signbit, live_flags=live)

    def _shl_shr_of_count1(self, vmop: str, width: int) -> None:
        """OF for a 1-bit shl/shr, from the ORIGINAL operand in SA (x86 defines
        OF only for count == 1).

          * SHL/SAL: OF = (result sign changed) = bit[w-1](src) XOR bit[w-2](src).
          * SHR:     OF = bit[w-1](src) (the MSB of the original operand)."""
        signbit = _width_signbit(width)
        if vmop == "shl":
            self.rd_local(SA); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and")
            self.rd_local(SA); self.push_imm(signbit - 1); self.a("shr")
            self.push_imm(1); self.a("and")
            self.a("xor"); self.wr_local(OF)
        else:  # shr
            self.rd_local(SA); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and"); self.wr_local(OF)

    def _rotate_of_count1(self, direction: str, width: int) -> None:
        """OF for a 1-bit rol/ror, from the result in SR (x86 defines OF only for
        a 1-bit rotate).

          * ROL: OF = CF(after) XOR MSB(result) = bit0(result) XOR bit[w-1](result).
          * ROR: OF = XOR of the two most-significant result bits."""
        signbit = _width_signbit(width)
        if direction == "rol":
            self.rd_local(SR); self.push_imm(1); self.a("and")
            self.rd_local(SR); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and")
            self.a("xor"); self.wr_local(OF)
        else:  # ror
            self.rd_local(SR); self.push_imm(signbit); self.a("shr")
            self.push_imm(1); self.a("and")
            self.rd_local(SR); self.push_imm(signbit - 1); self.a("shr")
            self.push_imm(1); self.a("and")
            self.a("xor"); self.wr_local(OF)

    def _shift(self, instr, vmop: str) -> None:
        # shl/shr reg|mem, imm|cl.
        dst, width = self._read_rmw_destination(instr)
        if (instr.op_kind(1) == OpKind.REGISTER
                and instr.op_register(1) == Register.CL):
            self._shift_cl(dst, width, vmop, instr)
            return
        if instr.op_kind(1) not in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                                    OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64):
            raise LiftUnsupported("shift by non-immediate/CL not supported")
        signbit = _width_signbit(width)
        cnt_mask = 63 if width == 64 else 31
        cnt = instr.immediate(1) & cnt_mask
        if cnt == 0:
            if dst is not None and width == 32:
                # A zero-count 32-bit shift still zero-extends the destination.
                # The write-back stores SR, which holds nothing for this path
                # yet, so load the source value (masked to 32 bits) into SR first.
                self.rd_local(SA); self._mask_sr(width); self.wr_local(SR)
                self._write_rmw_destination(dst, width)
            return
        self.rd_local(SA); self.push_imm(cnt); self.a(vmop)
        self._mask_sr(width); self.wr_local(SR)
        self._write_rmw_destination(dst, width)
        live = self._get_live_flags(instr.ip)
        if live:
            self._zf_sf_from_sr(signbit, live)
            if "CF" in live:
                if cnt <= width:
                    bit = (width - cnt) if vmop == "shl" else (cnt - 1)
                    self.rd_local(SA); self.push_imm(bit); self.a("shr")
                    self.push_imm(1); self.a("and"); self.wr_local(CF)
                else:
                    self.push_imm(0); self.wr_local(CF)
            if "OF" in live:
                if cnt == 1:
                    self._shl_shr_of_count1(vmop, width)
                else:
                    # OF is architecturally undefined for count != 1.
                    self.push_imm(0); self.wr_local(OF)

    def _read_cl_count(self, width: int) -> None:
        """SB = CL & (63 if 64-bit else 31)."""
        self.rd_local(REG_OFF[Register.RCX])
        self.push_imm(63 if width == 64 else 31)
        self.a("and"); self.wr_local(SB)

    def _shift_cl(self, dst, width: int, vmop: str, instr) -> None:
        signbit = _width_signbit(width)
        self._read_cl_count(width)                 # SB = cnt
        self.rd_local(SA); self.rd_local(SB); self.a(vmop)
        self._mask_sr(width); self.wr_local(SR)
        if dst is not None and width == 32:
            self._write_rmw_destination(dst, width)
        else:
            skip_wr = self._new_label()
            self.rd_local(SB); self.a(f"jz {skip_wr}")
            self._write_rmw_destination(dst, width)
            self.a.label(skip_wr)
        skip = self._new_label()
        self.rd_local(SB); self.a(f"jz {skip}")
        live = self._get_live_flags(instr.ip)
        if live:
            self._zf_sf_from_sr(signbit, live)
            if "CF" in live:
                self.rd_local(SA)
                if vmop == "shl":
                    self.push_imm(width); self.rd_local(SB); self.a("sub")
                else:
                    self.rd_local(SB); self.push_imm(1); self.a("sub")
                self.a("shr"); self.push_imm(1); self.a("and"); self.wr_local(CF)
            if "OF" in live:
                # OF is defined only when the masked count is exactly 1.
                of_one = self._new_label()
                of_done = self._new_label()
                self.rd_local(SB); self.push_imm(1); self.a("cmp_eq")
                self.a(f"jnz {of_one}")
                self.push_imm(0); self.wr_local(OF); self.a(f"jmp {of_done}")
                self.a.label(of_one)
                self._shl_shr_of_count1(vmop, width)
                self.a.label(of_done)
        self.a.label(skip)

    def _shift_count(self, instr):
        """Classify a shift/rotate count operand: return ('imm', masked_cnt) or
        ('cl', None), or bail. `width` masking is applied by the caller."""
        k1 = instr.op_kind(1)
        if k1 == OpKind.REGISTER and instr.op_register(1) == Register.CL:
            return "cl", None
        if k1 in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                  OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64):
            return "imm", instr.immediate(1)
        raise LiftUnsupported("shift/rotate count must be an immediate or CL")

    def _sar(self, instr) -> None:
        # sar reg|mem, imm|cl -- arithmetic shift right.
        dst, width = self._read_rmw_destination(instr)
        signbit = _width_signbit(width)
        mask = 63 if width == 64 else 31
        mask_val = _width_mask(width)
        src, raw = self._shift_count(instr)
        is_imm = src == "imm"
        cnt = (raw & mask) if is_imm else None
        if not is_imm:
            self._read_cl_count(width)              # SB = cnt

        def push_cnt():
            self.push_imm(cnt) if is_imm else self.rd_local(SB)

        # Value:
        self.rd_local(SA); push_cnt(); self.a("shr")
        self.rd_local(SA); self.push_imm(signbit); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")
        self.push_imm(mask_val); push_cnt(); self.a("shr")
        self.a("not"); self.push_imm(mask_val); self.a("and")
        self.a("and")
        self.a("or")
        self._mask_sr(width); self.wr_local(SR)

        if is_imm:
            if cnt == 0:
                if dst is not None and width == 32:
                    self._write_rmw_destination(dst, width)
                return
            self._write_rmw_destination(dst, width)
        else:
            if dst is not None and width == 32:
                self._write_rmw_destination(dst, width)
            else:
                skip_wr = self._new_label()
                self.rd_local(SB); self.a(f"jz {skip_wr}")
                self._write_rmw_destination(dst, width)
                self.a.label(skip_wr)

        live = self._get_live_flags(instr.ip)
        def emit_flags():
            if not live:
                return
            self._zf_sf_from_sr(signbit, live)
            if "CF" in live:
                self.rd_local(SA)
                if is_imm:
                    self.push_imm(min(cnt - 1, signbit))
                else:
                    self.rd_local(SB); self.push_imm(1); self.a("sub"); self.wr_local(T0)
                    clamp = self._new_label()
                    bit_ok = self._new_label()
                    self.push_imm(signbit); self.rd_local(T0); self.a("cmp_lt")
                    self.a(f"jnz {clamp}")
                    self.rd_local(T0); self.a(f"jmp {bit_ok}")
                    self.a.label(clamp)
                    self.push_imm(signbit)
                    self.a.label(bit_ok)
                self.a("shr"); self.push_imm(1); self.a("and"); self.wr_local(CF)
            if "OF" in live:
                self.push_imm(0); self.wr_local(OF)

        if is_imm:
            emit_flags()
        else:
            skip = self._new_label()
            self.rd_local(SB); self.a(f"jz {skip}")
            emit_flags()
            self.a.label(skip)

    def _rotate(self, instr, direction: str) -> None:
        # rol/ror reg|mem, imm|cl.
        dst, width = self._read_rmw_destination(instr)
        cnt_mask = 63 if width == 64 else 31
        src, raw = self._shift_count(instr)
        is_imm = src == "imm"
        cnt = (raw & cnt_mask) if is_imm else None
        if not is_imm:
            self._read_cl_count(width)              # SB = cnt

        rot_mask = width - 1
        if is_imm:
            rot_cnt = cnt & rot_mask
        else:
            self.rd_local(SB); self.push_imm(rot_mask); self.a("and"); self.wr_local(T0)

        def push_rot():
            self.push_imm(rot_cnt) if is_imm else self.rd_local(T0)

        if direction == "rol":
            self.rd_local(SA); push_rot(); self.a("shl")
            self.rd_local(SA); self.push_imm(width); push_rot(); self.a("sub")
            self.a("shr"); self.a("or")
        else:
            self.rd_local(SA); push_rot(); self.a("shr")
            self.rd_local(SA); self.push_imm(width); push_rot(); self.a("sub")
            self.a("shl"); self.a("or")
        self._mask_sr(width); self.wr_local(SR)

        if is_imm:
            if cnt == 0:
                if dst is not None and width == 32:
                    self._write_rmw_destination(dst, width)
                return
            self._write_rmw_destination(dst, width)
        else:
            if dst is not None and width == 32:
                self._write_rmw_destination(dst, width)
            else:
                skip_wr = self._new_label()
                self.rd_local(SB); self.a(f"jz {skip_wr}")
                self._write_rmw_destination(dst, width)
                self.a.label(skip_wr)

        live = self._get_live_flags(instr.ip)
        def emit_cf():
            if not live or "CF" not in live:
                return
            if direction == "rol":
                self.rd_local(SR); self.push_imm(1); self.a("and"); self.wr_local(CF)
            else:
                self.rd_local(SR); self.push_imm(width - 1); self.a("shr")
                self.push_imm(1); self.a("and"); self.wr_local(CF)

        of_live = bool(live) and "OF" in live

        if is_imm:
            emit_cf()
            # OF is defined only for a 1-bit rotate; left unmodeled otherwise.
            if of_live and cnt == 1:
                self._rotate_of_count1(direction, width)
        else:
            skip = self._new_label()
            self.rd_local(SB); self.a(f"jz {skip}")
            emit_cf()
            if of_live:
                of_skip = self._new_label()
                self.rd_local(SB); self.push_imm(1); self.a("cmp_eq")
                self.a(f"jz {of_skip}")
                self._rotate_of_count1(direction, width)
                self.a.label(of_skip)
            self.a.label(skip)

    def _push_ip_relative_address(self, instr) -> None:
        """Push the runtime address of a RIP- or EIP-relative memory operand.

        iced folds the instruction pointer into `memory_displacement` as an
        RVA-based target, so the runtime address is `image_base + that RVA`.
        An address-size override (0x67) makes the operand EIP-relative: the
        CPU truncates the sum to 32 bits and zero-extends it. Truncation
        commutes with the addition, so masking `image_base + RVA` reproduces
        it exactly; without the mask an image mapped above 4 GiB (every ASLR
        x64 image) would yield the untruncated address."""
        if instr.memory_base not in (Register.RIP, Register.EIP):
            raise LiftUnsupported("unrecognized IP-relative memory base")
        if self.strict_frame and self._owns_rva(instr.memory_displacement):
            # The selected range is tombstoned: a code address taken inside it
            # (a `_local_unwind` / RtlUnwindEx target, a self-read) would
            # reach INT3 bytes instead of the original instruction.
            raise LiftUnsupported(
                f"RIP-relative reference to 0x{instr.memory_displacement:X} "
                "points into the lifted (tombstoned) extent"
            )
        self.push_imm(instr.memory_displacement & MASK64)
        self.rd_local(IMAGE_BASE); self.a("add")
        if instr.memory_base == Register.EIP:
            self.push_imm(MASK32); self.a("and")

    def _emit_effective_address(self, instr) -> None:
        """Push the effective address of the instruction's memory operand.
        Used by memory load (push_operand) and store (_mov). Bails on
        segment overrides or a non-64-bit base/index (32-bit addressing computes
        mod 2^32, which our 64-bit arithmetic would not reproduce).

        RIP-relative operands are ASLR-corrected: iced folds RIP into
        `memory_displacement` as an RVA-based target (next_ip + disp) relative to
        the decode base, so the runtime VA is `image_base + that RVA`. Adding the
        live IMAGE_BASE local reproduces the loader-relocated address exactly.

        A GS override (Windows x64 user mode: GS base = the thread's TEB) adds
        the GS_BASE local the runtime imports at entry. Any other segment
        override is rejected."""
        segment = instr.segment_prefix
        if segment not in (Register.NONE, Register.GS):
            raise LiftUnsupported("segment-overridden memory operand")
        if instr.is_ip_rel_memory_operand:
            if segment != Register.NONE:
                raise LiftUnsupported("segment-overridden memory operand")
            self._push_ip_relative_address(instr)
            return
        base = instr.memory_base
        index = instr.memory_index
        scale = instr.memory_index_scale
        disp = instr.memory_displacement & MASK64
        if base != Register.NONE and base not in REG_OFF:
            raise LiftUnsupported("memory base is not a supported 64-bit GPR")
        if index != Register.NONE and index not in REG_OFF:
            raise LiftUnsupported("memory index is not a supported 64-bit GPR")
        self.push_imm(disp)
        if base != Register.NONE:
            self.rd_reg(base); self.a("add")
        if index != Register.NONE:
            self.rd_reg(index); self.push_imm(scale & MASK64)
            self.a("mul"); self.a("add")
        if segment == Register.GS:
            self.rd_local(GS_BASE); self.a("add")

    def _lea(self, instr) -> None:
        # lea reg, [base + index*scale + disp] -- computes the effective address
        # only (NO dereference). No flags.
        dst, width = self.require_reg(instr, 0)
        if instr.op_kind(1) != OpKind.MEMORY:
            raise LiftUnsupported("lea without a memory operand")
        if instr.segment_prefix != Register.NONE:
            raise LiftUnsupported("lea with a segment override")
        if instr.is_ip_rel_memory_operand:
            # RIP-relative: dst = image_base + RVA target (see
            # _emit_effective_address). A 32-bit dst truncates via wr_reg, exactly
            # the x86 zero-extension of the 32-bit effective address.
            self._push_ip_relative_address(instr)
            self.wr_reg(dst)
            return
        base = instr.memory_base
        index = instr.memory_index
        scale = instr.memory_index_scale
        disp = instr.memory_displacement & MASK64
        # Base and index must share one address size. 64-bit addressing computes
        # the address mod 2^64. Address-size-override (0x67) forms name 32-bit
        # base/index registers and compute the address mod 2^32, zero-extended:
        # the sum is formed from the registers' low 32 bits and masked to 32
        # bits before it reaches the destination. LEA never dereferences, so
        # this is the complete semantics. A register-less operand needs no
        # mask (iced already decodes its absolute displacement sign-extended
        # for 64-bit and zero-extended for 32-bit addressing), and mixed or
        # non-GPR registers stay rejected.
        used = [reg for reg in (base, index) if reg != Register.NONE]
        if all(reg in REG_OFF for reg in used):
            address_mask = None
        elif used and all(reg in REG32_OFF for reg in used):
            address_mask = MASK32
        elif base != Register.NONE and base not in REG_OFF and base not in REG32_OFF:
            raise LiftUnsupported("lea base is not a supported 64-bit GPR")
        elif index != Register.NONE and index not in REG_OFF and index not in REG32_OFF:
            raise LiftUnsupported("lea index is not a supported 64-bit GPR")
        else:
            raise LiftUnsupported("lea mixes 32-bit and 64-bit address registers")
        # addr = disp + base + index*scale. For a 32-bit destination wr_reg
        # masks to 32 bits (zero-extending the parent) -- exactly the x86
        # truncation of the effective address.
        self.push_imm(disp)
        if base != Register.NONE:
            self.rd_reg(base); self.a("add")
        if index != Register.NONE:
            self.rd_reg(index); self.push_imm(scale & MASK64)
            self.a("mul"); self.a("add")
        if address_mask is not None:
            self.push_imm(address_mask); self.a("and")
        self.wr_reg(dst)

    def _implicit_mul_registers(self, width: int):
        try:
            return {
                8: (Register.AL, Register.AX, None),
                16: (Register.AX, Register.AX, Register.DX),
                32: (Register.EAX, Register.EAX, Register.EDX),
                64: (Register.RAX, Register.RAX, Register.RDX),
            }[width]
        except KeyError as exc:
            raise LiftUnsupported(
                f"unsupported one-operand multiply width {width}"
            ) from exc

    def _one_operand_width(self, instr) -> int:
        if instr.op_count != 1:
            raise LiftUnsupported("one-operand multiply requires one source")
        if instr.has_lock_prefix:
            raise LiftUnsupported("LOCK-prefixed multiply is not supported")
        kind = instr.op_kind(0)
        if kind == OpKind.REGISTER:
            _off, width = self._reg_info(instr.op_register(0))
            return width
        if kind == OpKind.MEMORY:
            return self._memory_width(instr)
        raise LiftUnsupported("multiply source must be a register or memory")

    def _push_unsigned_high_64(self) -> None:
        """Push the exact high word of the unsigned SA*SB 128-bit product."""
        self.rd_local(SA); self.push_imm(0xFFFFFFFF); self.a("and"); self.wr_local(T0)
        self.rd_local(SA); self.push_imm(32); self.a("shr"); self.wr_local(T1)
        self.rd_local(SB); self.push_imm(0xFFFFFFFF); self.a("and"); self.wr_local(T2)
        self.rd_local(SB); self.push_imm(32); self.a("shr"); self.wr_local(T3)
        # cross = (aL*bL >> 32) + (aH*bL & mask) + (aL*bH & mask)
        self.rd_local(T0); self.rd_local(T2); self.a("mul")
        self.push_imm(32); self.a("shr")
        self.rd_local(T1); self.rd_local(T2); self.a("mul")
        self.push_imm(0xFFFFFFFF); self.a("and"); self.a("add")
        self.rd_local(T0); self.rd_local(T3); self.a("mul")
        self.push_imm(0xFFFFFFFF); self.a("and"); self.a("add")
        self.wr_local(T4)
        # high = aH*bH + (aH*bL >> 32) + (aL*bH >> 32) + (cross >> 32)
        self.rd_local(T1); self.rd_local(T3); self.a("mul")
        self.rd_local(T1); self.rd_local(T2); self.a("mul")
        self.push_imm(32); self.a("shr"); self.a("add")
        self.rd_local(T0); self.rd_local(T3); self.a("mul")
        self.push_imm(32); self.a("shr"); self.a("add")
        self.rd_local(T4); self.push_imm(32); self.a("shr"); self.a("add")

    def _push_signed_high_64(self) -> None:
        """Push the exact high word of the signed SA*SB 128-bit product."""
        self._push_unsigned_high_64(); self.wr_local(T5)
        self.rd_local(T5)
        self.rd_local(SA); self.push_imm(63); self.a("shr"); self.push_imm(1)
        self.a("and"); self.rd_local(SB); self.a("mul"); self.a("sub")
        self.rd_local(SB); self.push_imm(63); self.a("shr"); self.push_imm(1)
        self.a("and"); self.rd_local(SA); self.a("mul"); self.a("sub")

    def _implicit_mul(self, instr, *, signed: bool) -> None:
        """Lift one-operand MUL/IMUL with exact implicit accumulator outputs."""
        width = self._one_operand_width(instr)
        source_acc, low_dst, high_dst = self._implicit_mul_registers(width)
        self.rd_reg(source_acc); self.wr_local(SA)
        self.push_operand(instr, 0, width); self.wr_local(SB)

        self.rd_local(SA); self.rd_local(SB); self.a("mul")
        self._mask_sr(width); self.wr_local(SR)

        if width == 64:
            if signed:
                self._push_signed_high_64()
            else:
                self._push_unsigned_high_64()
            self.wr_local(T5)
        else:
            self.rd_local(SA)
            if signed:
                self._push_sign_extended(width)
            self.rd_local(SB)
            if signed:
                self._push_sign_extended(width)
            self.a("mul"); self.wr_local(T4)
            self.rd_local(T4); self.push_imm(width); self.a("shr")
            self.push_imm(_width_mask(width)); self.a("and"); self.wr_local(T5)

        if high_dst is None:
            self.rd_local(T5); self.push_imm(8); self.a("shl")
            self.rd_local(SR); self.a("or"); self.wr_reg(low_dst)
        else:
            self.rd_local(SR); self.wr_reg(low_dst)
            self.rd_local(T5); self.wr_reg(high_dst)

        if signed:
            if width == 64:
                self.rd_local(SR); self.push_imm(63); self.a("shr")
                self.push_imm(1); self.a("and"); self.a("neg")
                self.rd_local(T5); self.a("cmp_ne")
            else:
                self.rd_local(SR); self._push_sign_extended(width)
                self.rd_local(T4); self.a("cmp_ne")
        else:
            self.rd_local(T5); self.push_imm(0); self.a("cmp_ne")
        self._store_cf_of()

    def _imul(self, instr) -> None:
        # 2-op `imul r, r/imm` and 3-op `imul r, r/imm, imm`. dst = low `width`
        # bits of the signed product (VM mul gives the correct low bits).
        if instr.op_count == 1:
            self._implicit_mul(instr, signed=True)
            return
        dst, width = self.require_reg(instr, 0)
        if width not in (16, 32, 64):
            raise LiftUnsupported(f"unsupported imul width {width}")
        n = instr.op_count
        if n == 2:                          # dst = op0 * op1
            self.push_operand(instr, 0, width); self.wr_local(SA)
            self.push_operand(instr, 1, width); self.wr_local(SB)
        elif n == 3:                        # dst = op1 * op2  (iced normalizes
            self.push_operand(instr, 1, width); self.wr_local(SA)   # `imul r,imm`
            self.push_operand(instr, 2, width); self.wr_local(SB)   # to 3 operands)
        else:
            raise LiftUnsupported("imul requires one, two, or three operands")
        # low result
        self.rd_local(SA); self.rd_local(SB); self.a("mul")
        self._mask_sr(width); self.wr_local(SR)
        self.rd_local(SR); self.wr_reg(dst)
        # CF = OF = 1 iff the full signed product does not fit in `width` bits.
        # SF/ZF/AF/PF are left UNDEFINED by Intel -- not written/checked.
        live = self._get_live_flags(instr.ip)
        if live is None or ("CF" in live or "OF" in live):
            if width == 16:
                self._imul_of_16()
            elif width == 32:
                self._imul_of_32()
            else:
                self._imul_of_64()

    def _push_sext32(self, off: int) -> None:
        """Push the sign-extension to 64 bits of the 32-bit value at local `off`
        (which the caller has already masked to its low 32 bits)."""
        self.rd_local(off)                                  # x (top 32 zero)
        self.rd_local(off); self.push_imm(SIGN32); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")      # 0 or 0xFFFF..FFFF
        self.push_imm(32); self.a("shl")                    # fill high 32 (or 0)
        self.a("or")                                        # x | fill = sext(x)

    def _store_cf_of(self) -> None:
        """Top of stack holds the overflow bit -> CF and OF."""
        self.a("dup"); self.wr_local(CF); self.wr_local(OF)

    def _imul_of_16(self) -> None:
        self.rd_local(SA); self._push_sign_extended(16)
        self.rd_local(SB); self._push_sign_extended(16)
        self.a("mul")
        self.wr_local(T1)
        self.rd_local(SR); self._push_sign_extended(16)
        self.rd_local(T1); self.a("cmp_ne")
        self._store_cf_of()

    def _imul_of_32(self) -> None:
        # Sign-extend both 32-bit factors to 64 bits, take the exact 64-bit
        # product, and compare its sign-extended low 32 bits to the full product.
        self._push_sext32(SA); self._push_sext32(SB); self.a("mul")  # true product
        self.wr_local(T0)
        self._push_sext32(SR); self.rd_local(T0); self.a("cmp_ne")   # overflow?
        self._store_cf_of()

    def _imul_of_64(self) -> None:
        self._push_signed_high_64()
        # overflow iff signed hi != sign-extension of lo  (0 - (lo >> 63))
        self.rd_local(SR); self.push_imm(63); self.a("shr"); self.push_imm(1)
        self.a("and"); self.a("neg")
        self.a("cmp_ne")
        self._store_cf_of()

    # -- DIV / IDIV ------------------------------------------------------
    _DIVIDE_REGISTERS = {
        # width -> (dividend precision bits, quotient reg, remainder reg)
        8: (16, Register.AL, Register.AH),
        16: (32, Register.AX, Register.DX),
        32: (64, Register.EAX, Register.EDX),
    }

    def _emit_fault(self) -> None:
        """Deliver an architectural #DE: return a nonzero HALT so the native VM
        thunk aborts before committing ANY register, exactly as Unicorn raises
        on divide-by-zero or quotient overflow."""
        self.push_imm(1); self.a("halt")

    def _divide(self, instr, *, signed: bool) -> None:
        """Lift DIV/IDIV for 8/16/32-bit operands with exact quotient/remainder.

        Result flags are architecturally undefined and are neither written nor
        checked. Divide-by-zero and quotient overflow both fault (nonzero HALT)
        before any register is written. 64-bit forms are out of scope and bail."""
        width = self._one_operand_width(instr)   # validates LOCK/op_count/operand
        if width == 64:
            raise LiftUnsupported(
                "DIV/IDIV require architectural #DE divide-fault delivery, "
                "which the VM/native thunk contract cannot reproduce"
            )
        precision, quotient_reg, remainder_reg = self._DIVIDE_REGISTERS[width]
        width_mask = _width_mask(width)
        precision_mask = _width_mask(precision)

        # Divisor read ONCE (register or memory source, as MUL/IMUL allow).
        self.push_operand(instr, 0, width); self.wr_local(SB)
        # #DE on a zero divisor.
        nonzero = self._new_label()
        self.rd_local(SB); self.push_imm(0); self.a("cmp_ne"); self.a(f"jnz {nonzero}")
        self._emit_fault()
        self.a.label(nonzero)

        # Dividend = (high:low) as one 2*width-bit word, captured before writeback.
        self.rd_reg(remainder_reg); self.push_imm(width); self.a("shl")
        self.rd_reg(quotient_reg); self.a("or"); self.wr_local(SA)

        if signed:
            self._idiv_core(width, precision, width_mask, precision_mask,
                            quotient_reg, remainder_reg)
        else:
            self._div_core(width, width_mask, quotient_reg, remainder_reg)

    def _div_core(self, width, width_mask, quotient_reg, remainder_reg) -> None:
        # Unsigned: SA / SB. Divisor already proven nonzero.
        self.rd_local(SA); self.rd_local(SB); self.a("div"); self.wr_local(T0)  # quotient
        self.rd_local(SA); self.rd_local(SB); self.a("mod"); self.wr_local(T1)  # remainder
        # #DE if the quotient does not fit in `width` bits.
        ok = self._new_label()
        self.rd_local(T0); self.push_imm(width); self.a("shr")
        self.push_imm(0); self.a("cmp_eq"); self.a(f"jnz {ok}")
        self._emit_fault()
        self.a.label(ok)
        self.rd_local(T0); self.wr_reg(quotient_reg)
        self.rd_local(T1); self.wr_reg(remainder_reg)

    def _idiv_core(self, width, precision, width_mask, precision_mask,
                   quotient_reg, remainder_reg) -> None:
        # Signed division truncated toward zero, synthesized from unsigned div/mod
        # over magnitudes. Divisor already proven nonzero.
        sign_dividend = precision - 1
        sign_divisor = width - 1
        # sd = sign(dividend) -> T4 ; sv = sign(divisor) -> T5
        self.rd_local(SA); self.push_imm(sign_dividend); self.a("shr")
        self.push_imm(1); self.a("and"); self.wr_local(T4)
        self.rd_local(SB); self.push_imm(sign_divisor); self.a("shr")
        self.push_imm(1); self.a("and"); self.wr_local(T5)
        # |dividend| -> T0
        dividend_pos = self._new_label(); dividend_done = self._new_label()
        self.rd_local(T4); self.a(f"jz {dividend_pos}")
        self.rd_local(SA); self.a("neg"); self.push_imm(precision_mask); self.a("and")
        self.wr_local(T0); self.a(f"jmp {dividend_done}")
        self.a.label(dividend_pos); self.rd_local(SA); self.wr_local(T0)
        self.a.label(dividend_done)
        # |divisor| -> T1
        divisor_pos = self._new_label(); divisor_done = self._new_label()
        self.rd_local(T5); self.a(f"jz {divisor_pos}")
        self.rd_local(SB); self.a("neg"); self.push_imm(width_mask); self.a("and")
        self.wr_local(T1); self.a(f"jmp {divisor_done}")
        self.a.label(divisor_pos); self.rd_local(SB); self.wr_local(T1)
        self.a.label(divisor_done)
        # unsigned magnitudes: uq -> T2, ur -> T3
        self.rd_local(T0); self.rd_local(T1); self.a("div"); self.wr_local(T2)
        self.rd_local(T0); self.rd_local(T1); self.a("mod"); self.wr_local(T3)
        # signed quotient (full 64-bit two's complement) -> SR; negate iff signs differ
        quotient_pos = self._new_label(); quotient_done = self._new_label()
        self.rd_local(T4); self.rd_local(T5); self.a("xor"); self.a(f"jz {quotient_pos}")
        self.rd_local(T2); self.a("neg"); self.wr_local(SR); self.a(f"jmp {quotient_done}")
        self.a.label(quotient_pos); self.rd_local(T2); self.wr_local(SR)
        self.a.label(quotient_done)
        # #DE if the signed quotient does not fit signed `width`:
        #   sign_extend(quotient[width-1:0]) != quotient
        ok = self._new_label()
        self.rd_local(SR)
        self._push_sign_extended(width)          # clobbers T0 (no longer needed)
        self.rd_local(SR); self.a("cmp_eq"); self.a(f"jnz {ok}")
        self._emit_fault()
        self.a.label(ok)
        # signed remainder takes the sign of the dividend.
        remainder_pos = self._new_label(); remainder_done = self._new_label()
        self.rd_local(T4); self.a(f"jz {remainder_pos}")
        self.rd_local(T3); self.a("neg"); self.wr_local(T3)
        self.a.label(remainder_pos)
        self.a.label(remainder_done)
        self.rd_local(SR); self.wr_reg(quotient_reg)
        self.rd_local(T3); self.wr_reg(remainder_reg)

    # -- SHLD / SHRD -----------------------------------------------------
    def _shld_shrd_of_count1(self, signbit: int) -> None:
        # OF (defined only for a 1-bit double shift) = sign changed:
        #   MSB(original dst in SA) XOR MSB(result in SR).
        self.rd_local(SA); self.push_imm(signbit); self.a("shr")
        self.push_imm(1); self.a("and")
        self.rd_local(SR); self.push_imm(signbit); self.a("shr")
        self.push_imm(1); self.a("and")
        self.a("xor"); self.wr_local(OF)

    def _shld_shrd(self, instr, *, left: bool) -> None:
        """Lift SHLD/SHRD (double-precision shift), register destination only.

        dst<-op0, src<-op1, count<-op2 (imm8 or CL). 32/64-bit only; memory
        destinations and 16-bit forms bail (matching the shift/RMW conventions)."""
        if instr.op_kind(0) != OpKind.REGISTER:
            raise LiftUnsupported("shld/shrd memory destination is not modeled")
        dst, width = self.require_reg(instr, 0)
        if width not in (32, 64):
            raise LiftUnsupported("shld/shrd only 32/64-bit destinations are modeled")
        if instr.op_kind(1) != OpKind.REGISTER:
            raise LiftUnsupported("shld/shrd source must be a register")
        _src, src_width = self.require_reg(instr, 1)
        if src_width != width:
            raise LiftUnsupported("shld/shrd operands have different widths")
        signbit = _width_signbit(width)
        cnt_mask = 63 if width == 64 else 31

        k2 = instr.op_kind(2)
        if k2 == OpKind.REGISTER and instr.op_register(2) == Register.CL:
            is_imm = False
            cnt = None
        elif k2 in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                    OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64):
            is_imm = True
            cnt = instr.immediate(2) & cnt_mask
        else:
            raise LiftUnsupported("shld/shrd count must be an immediate or CL")

        self.rd_reg(dst); self.wr_local(SA)                 # SA = original dst
        self.push_operand(instr, 1, width); self.wr_local(SB)  # SB = src
        if not is_imm:
            self.rd_local(REG_OFF[Register.RCX]); self.push_imm(cnt_mask)
            self.a("and"); self.wr_local(T0)                # T0 = masked count

        def push_cnt():
            self.push_imm(cnt) if is_imm else self.rd_local(T0)

        def push_width_minus_cnt():
            if is_imm:
                self.push_imm(width - cnt)
            else:
                self.push_imm(width); self.rd_local(T0); self.a("sub")

        # result = (dst<<c)|(src>>(w-c))  [shld]  /  (dst>>c)|(src<<(w-c))  [shrd]
        if left:
            self.rd_local(SA); push_cnt(); self.a("shl")
            self.rd_local(SB); push_width_minus_cnt(); self.a("shr")
        else:
            self.rd_local(SA); push_cnt(); self.a("shr")
            self.rd_local(SB); push_width_minus_cnt(); self.a("shl")
        self.a("or")
        self._mask_sr(width); self.wr_local(SR)

        live = self._get_live_flags(instr.ip)

        def emit_flags():
            if live is not None and not live:
                return
            self._zf_sf_from_sr(signbit, live)
            if live is None or "CF" in live:
                self.rd_local(SA)
                if left:                       # CF = bit[w-c] of original dst
                    push_width_minus_cnt()
                else:                          # CF = bit[c-1] of original dst
                    if is_imm:
                        self.push_imm(cnt - 1)
                    else:
                        self.rd_local(T0); self.push_imm(1); self.a("sub")
                self.a("shr"); self.push_imm(1); self.a("and"); self.wr_local(CF)
            if live is None or "OF" in live:
                if is_imm:
                    if cnt == 1:
                        self._shld_shrd_of_count1(signbit)
                    else:
                        self.push_imm(0); self.wr_local(OF)
                else:
                    of_one = self._new_label(); of_done = self._new_label()
                    self.rd_local(T0); self.push_imm(1); self.a("cmp_eq")
                    self.a(f"jnz {of_one}")
                    self.push_imm(0); self.wr_local(OF); self.a(f"jmp {of_done}")
                    self.a.label(of_one)
                    self._shld_shrd_of_count1(signbit)
                    self.a.label(of_done)

        # Writeback + flags. A masked count of 0 performs no shift and leaves the
        # flags unchanged, but a 32-bit destination is STILL written (its low 32
        # bits are unchanged yet the parent's upper 32 bits are zeroed), exactly
        # like a shift-by-CL of masked count 0. A 64-bit destination is untouched.
        if is_imm:
            if cnt == 0:
                if width == 32:
                    self.rd_local(SR); self.wr_reg(dst)
                return
            self.rd_local(SR); self.wr_reg(dst)
            emit_flags()
        else:
            if width == 32:
                self.rd_local(SR); self.wr_reg(dst)
            else:
                skip_wr = self._new_label()
                self.rd_local(T0); self.a(f"jz {skip_wr}")
                self.rd_local(SR); self.wr_reg(dst)
                self.a.label(skip_wr)
            skip = self._new_label()
            self.rd_local(T0); self.a(f"jz {skip}")
            emit_flags()
            self.a.label(skip)

    def _cbw(self) -> None:
        self.rd_reg(Register.AL)
        self._push_sign_extended(8)
        self.push_imm(MASK16); self.a("and")
        self.wr_reg(Register.AX)

    def _cwde(self) -> None:
        self.rd_reg(Register.AX)
        self._push_sign_extended(16)
        self.push_imm(MASK32); self.a("and")
        self.wr_reg(Register.EAX)

    def _cdqe(self) -> None:
        self.rd_reg(Register.EAX)
        self._push_sign_extended(32)
        self.wr_reg(Register.RAX)

    def _cwd(self) -> None:
        self.rd_reg(Register.AX)
        self.push_imm(SIGN16); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")
        self.push_imm(MASK16); self.a("and")
        self.wr_reg(Register.DX)

    def _cdq(self) -> None:
        self.rd_reg(Register.EAX)
        self.push_imm(SIGN32); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")
        self.push_imm(MASK32); self.a("and")
        self.wr_reg(Register.EDX)

    def _cqo(self) -> None:
        self.rd_reg(Register.RAX)
        self.push_imm(SIGN64); self.a("shr")
        self.push_imm(1); self.a("and"); self.a("neg")
        self.wr_reg(Register.RDX)

    def _bittest(self, instr, mnemonic) -> None:
        dst, width = self._read_rmw_destination(instr)
        if width not in (16, 32, 64):
            raise LiftUnsupported("bit test requires 16/32/64-bit operand width")
        k1 = instr.op_kind(1)
        bit_mask = width - 1
        if k1 in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                  OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64):
            bit_idx = instr.immediate(1) & bit_mask
            is_imm = True
        elif k1 == OpKind.REGISTER:
            if dst is None:
                # A register bit offset on a memory operand addresses a bit
                # string that can extend past the operand; masking it to the
                # operand width (as done for register targets) mis-lifts it.
                # Reject the whole function instead, per the lifter's contract.
                raise LiftUnsupported(
                    "register bit offset on a memory operand is not supported")
            src_reg = instr.op_register(1)
            self.rd_reg(src_reg); self.push_imm(bit_mask); self.a("and"); self.wr_local(T0)
            is_imm = False
        else:
            raise LiftUnsupported("bit test index must be immediate or register")

        def push_bit():
            self.push_imm(bit_idx) if is_imm else self.rd_local(T0)

        # CF = (SA >> bit) & 1
        self.rd_local(SA); push_bit(); self.a("shr")
        self.push_imm(1); self.a("and"); self.wr_local(CF)

        if mnemonic == Mnemonic.BT:
            return

        # Writeback for BTS, BTR, BTC
        self.push_imm(1); push_bit(); self.a("shl"); self.wr_local(T1)
        self.rd_local(SA)
        if mnemonic == Mnemonic.BTS:
            self.rd_local(T1); self.a("or")
        elif mnemonic == Mnemonic.BTR:
            self.rd_local(T1); self.a("not"); self.a("and")
        elif mnemonic == Mnemonic.BTC:
            self.rd_local(T1); self.a("xor")
        else:
            raise LiftUnsupported(f"unsupported bit test mnemonic {mnemonic!r}")

        self._mask_sr(width); self.wr_local(SR)
        self._write_rmw_destination(dst, width)

    # conditional-jump condition emitters: leave a 0/1 on the stack (1 == take).
    def _cc(self, m) -> None:
        condition = _CONDITION.get(m)
        if condition == "e":
            self.rd_local(ZF)
        elif condition == "ne":
            self.rd_local(ZF); self.push_imm(0); self.a("cmp_eq")
        elif condition == "b":
            self.rd_local(CF)
        elif condition == "ae":
            self.rd_local(CF); self.push_imm(0); self.a("cmp_eq")
        elif condition == "s":
            self.rd_local(SF)
        elif condition == "ns":
            self.rd_local(SF); self.push_imm(0); self.a("cmp_eq")
        elif condition == "o":
            self.rd_local(OF)
        elif condition == "no":
            self.rd_local(OF); self.push_imm(0); self.a("cmp_eq")
        elif condition == "p":
            self.rd_local(PF)
        elif condition == "np":
            self.rd_local(PF); self.push_imm(0); self.a("cmp_eq")
        elif condition == "be":               # CF or ZF
            self.rd_local(CF); self.rd_local(ZF); self.a("or")
        elif condition == "a":                # !CF and !ZF
            self.rd_local(CF); self.push_imm(0); self.a("cmp_eq")
            self.rd_local(ZF); self.push_imm(0); self.a("cmp_eq"); self.a("and")
        elif condition == "l":                # SF != OF
            self.rd_local(SF); self.rd_local(OF); self.a("xor")
        elif condition == "ge":               # SF == OF
            self.rd_local(SF); self.rd_local(OF); self.a("cmp_eq")
        elif condition == "le":               # ZF or (SF != OF)
            self.rd_local(ZF); self.rd_local(SF); self.rd_local(OF); self.a("xor")
            self.a("or")
        elif condition == "g":                # !ZF and (SF == OF)
            self.rd_local(ZF); self.push_imm(0); self.a("cmp_eq")
            self.rd_local(SF); self.rd_local(OF); self.a("cmp_eq"); self.a("and")
        else:
            raise LiftUnsupported(f"conditional jump {m!r}")

    def _branch_target(self, instr) -> int:
        if instr.op_kind(0) != OpKind.NEAR_BRANCH64:
            raise LiftUnsupported("indirect / non-near branch")
        tgt = instr.near_branch_target
        if not self._owns_rva(tgt):
            raise LiftUnsupported("branch target outside lifted function")
        return tgt

    def _call(self, instr) -> None:
        """Emit a direct in-extent x64 CALL plus Daedalus control transfer."""
        target = self._branch_target(instr)
        return_ip = instr.ip + instr.len
        depth_ok = self._new_label()

        # The plan decodes at RVAs. The native bridge imports the loader-
        # relocated module base, keeping the physical return slot ASLR-correct.
        self.rd_local(IMAGE_BASE); self.push_imm(return_ip); self.a("add")
        self.wr_local(T5)

        # Keep a VM-local architectural shadow stack. DVM CALL owns bytecode
        # control flow; this stack lets internal RET validate the real x64 slot.
        self.rd_local(CALL_DEPTH); self.push_imm(CALL_STACK_CAPACITY)
        self.a("cmp_lt"); self.a(f"jnz {depth_ok}")
        self.push_imm(1); self.a("halt")
        self.a.label(depth_ok)
        self.a(f"local_addr {CALL_RET_BASE}")
        self.rd_local(CALL_DEPTH); self.push_imm(8); self.a("mul"); self.a("add")
        self.rd_local(T5); self.a("store64")
        self.rd_local(CALL_DEPTH); self.push_imm(1); self.a("add")
        self.wr_local(CALL_DEPTH)

        # Architectural CALL uses the pre-call RSP, writes the absolute next
        # RIP at [RSP-8], and leaves flags untouched.
        self.rd_reg(Register.RSP); self.push_imm(8); self.a("sub")
        self.wr_reg(Register.RSP)
        self.rd_reg(Register.RSP); self.rd_local(T5); self.a("store64")
        self.a(f"call {_lbl(target)}")

    def _internal_ret(self) -> None:
        """Validate/pop one architectural frame, then return in the VM."""
        depth_ok = self._new_label()
        address_ok = self._new_label()

        self.rd_local(CALL_DEPTH); self.push_imm(0); self.a("cmp_ne")
        self.a(f"jnz {depth_ok}")
        self.push_imm(1); self.a("halt")
        self.a.label(depth_ok)
        self.rd_local(CALL_DEPTH); self.push_imm(1); self.a("sub")
        self.wr_local(CALL_DEPTH)
        self.a(f"local_addr {CALL_RET_BASE}")
        self.rd_local(CALL_DEPTH); self.push_imm(8); self.a("mul"); self.a("add")
        self.a("load64"); self.wr_local(T5)

        # A rewritten physical return slot would make native RET branch outside
        # the proven VM graph. Reject it transactionally instead of misrouting.
        self.rd_reg(Register.RSP); self.a("load64")
        self.rd_local(T5); self.a("cmp_eq"); self.a(f"jnz {address_ok}")
        self.push_imm(1); self.a("halt")
        self.a.label(address_ok)
        self.rd_reg(Register.RSP); self.push_imm(8); self.a("add")
        self.wr_reg(Register.RSP)
        self.a("ret")

    def _publish_guest_ip(self, rva: int) -> None:
        """Record the RVA of the guest instruction about to touch memory that
        may fault (`_may_fault`). The bridge's exception handler reads it to
        present the original frame at exactly this IP to the unwinder."""
        self.a(f"local_addr {GUEST_RIP}")
        self.a(f"push_imm32 0x{rva & MASK32:X}")
        self.a("store64")

    def _external_call(self, site: ExternalCallSite) -> None:
        """Emit a native Win64 call-out (Daedalus `call_import`).

        Operand stack before the opcode: [target VA, return VA]. The return VA
        is the original next-instruction VA; the runtime publishes it (with the
        call-time guest RSP) as the unwinder's machine frame, so an exception
        raised by the callee unwinds through the original function's retained
        unwind data exactly as it would natively. The opcode copies
        `window_qwords` qwords from the guest RSP as the callee's home space and
        stack arguments, loads every guest GPR except RSP plus the arithmetic
        flags, calls, then commits every GPR except RSP, the callee's flags,
        and any byte the callee changed in its argument area. The architectural
        return-address push lands below the guest RSP and is not reproduced;
        that slot is dead once the callee returns."""
        self.rd_local(IMAGE_BASE); self.push_imm(site.target_rva); self.a("add")
        if site.kind == "rip_memory":
            self.a("load64")
        elif site.kind != "direct":
            raise LiftUnsupported(f"unknown native call kind {site.kind!r}")
        self.rd_local(IMAGE_BASE); self.push_imm(site.return_rva); self.a("add")
        self.a(f"call_import {site.window_qwords}")

    def _tail_exit(self, kind: str, target_rva: int) -> None:
        """Leave through a top-level tail jump: publish the target VA in
        TAIL_TARGET and HALT like a top-level RET. The analysis proved the
        frame is torn down (guest RSP == entry RSP) and no internal call is
        active; the entry shim performs the `jmp` with every register and the
        stack exactly as the native jump would see them."""
        self.a(f"local_addr {TAIL_TARGET}")
        self.rd_local(IMAGE_BASE); self.push_imm(target_rva); self.a("add")
        if kind == "rip_memory":
            self.a("load64")
        elif kind != "direct":
            raise LiftUnsupported(f"unknown tail-exit kind {kind!r}")
        self.a("store64")
        self._top_level_ret()

    def _top_level_ret(self) -> None:
        """Leave the physical caller return for the generated native thunk."""
        depth_ok = self._new_label()
        self.rd_local(CALL_DEPTH); self.push_imm(0); self.a("cmp_eq")
        self.a(f"jnz {depth_ok}")
        self.push_imm(1); self.a("halt")
        self.a.label(depth_ok)
        self.push_imm(0); self.a("halt")

    # -- top-level -------------------------------------------------------
    def lift(self) -> str:
        instructions, _ranges = _decode_exact_ranges(
            self.code, self.base, self.ranges
        )
        if self.optimize_flags:
            self.live_flags_by_ip = _compute_flag_liveness(
                instructions, self.base, self.end, contains=self._owns_rva
            )
        call_analysis = _analyze_internal_calls(
            instructions, self.base, self.end, strict_frame=self.strict_frame,
            ranges=self.ranges,
        )
        internal_returns = frozenset(call_analysis.internal_return_rvas)
        top_level_returns = frozenset(call_analysis.top_level_return_rvas)
        external_by_ip = {site.rva: site for site in call_analysis.external_calls}
        fault_padding = frozenset(call_analysis.fault_padding_rvas)
        dead = frozenset(call_analysis.dead_rvas)
        tail_exits = {ip: (kind, target) for ip, kind, target in call_analysis.tail_exits}
        for instr in instructions:
            self.a.label(_lbl(instr.ip))
            m = instr.mnemonic
            if instr.ip in dead or instr.ip in fault_padding:
                self._emit_fault()
                continue
            if _may_fault(instr):
                self._publish_guest_ip(instr.ip)
            if m == Mnemonic.NOP:
                self.a("nop")
            elif m == Mnemonic.MOV:
                self._mov(instr)
            elif m == Mnemonic.MOVZX:
                self._extend_move(instr, signed=False)
            elif m == Mnemonic.MOVSX:
                self._extend_move(instr, signed=True)
            elif m == Mnemonic.MOVSXD:
                self._extend_move(instr, signed=True, movsxd=True)
            elif m == Mnemonic.MOVD:
                self._movd_movq(instr, width=32)
            elif m == Mnemonic.MOVQ:
                self._movd_movq(instr, width=64)
            elif m == Mnemonic.MOVSD:
                self._movsd_xmm(instr)
            elif m in _XMM_MOVES:
                self._xmm_move(instr, _XMM_MOVES[m])
            elif m in _XMM_XORS:
                self._xmm_logical(instr, _XMM_XORS[m])
            elif m == Mnemonic.CBW:
                self._cbw()
            elif m == Mnemonic.CWDE:
                self._cwde()
            elif m == Mnemonic.CDQE:
                self._cdqe()
            elif m == Mnemonic.CWD:
                self._cwd()
            elif m == Mnemonic.CDQ:
                self._cdq()
            elif m == Mnemonic.CQO:
                self._cqo()
            elif m in (Mnemonic.BT, Mnemonic.BTS, Mnemonic.BTR, Mnemonic.BTC):
                self._bittest(instr, m)
            elif m == Mnemonic.PUSH:
                self._push(instr)
            elif m == Mnemonic.POP:
                self._pop(instr)
            elif m == Mnemonic.LEAVE:
                self._leave(instr)
            elif m == Mnemonic.ADD:
                self._binop(instr, "add", "add")
            elif m == Mnemonic.ADC:
                self._adc_sbb(instr, subtract=False)
            elif m == Mnemonic.SUB:
                self._binop(instr, "sub", "sub")
            elif m == Mnemonic.SBB:
                self._adc_sbb(instr, subtract=True)
            elif m == Mnemonic.XOR:
                self._binop(instr, "xor", "logical")
            elif m == Mnemonic.AND:
                self._binop(instr, "and", "logical")
            elif m == Mnemonic.OR:
                self._binop(instr, "or", "logical")
            elif m == Mnemonic.CMP:
                self._binop(instr, "sub", "sub", writeback=False)
            elif m == Mnemonic.TEST:
                self._binop(instr, "and", "logical", writeback=False)
            elif m == Mnemonic.INC:
                self._incdec(instr, add=True)
            elif m == Mnemonic.DEC:
                self._incdec(instr, add=False)
            elif m == Mnemonic.NEG:
                self._unary(instr, "neg")
            elif m == Mnemonic.NOT:
                self._unary(instr, "not")
            elif m == Mnemonic.SHL:
                self._shift(instr, "shl")
            elif m == Mnemonic.SHR:
                self._shift(instr, "shr")
            elif m == Mnemonic.SAR:
                self._sar(instr)
            elif m == Mnemonic.ROL:
                self._rotate(instr, "rol")
            elif m == Mnemonic.ROR:
                self._rotate(instr, "ror")
            elif m == Mnemonic.LEA:
                self._lea(instr)
            elif m == Mnemonic.MUL:
                self._implicit_mul(instr, signed=False)
            elif m == Mnemonic.IMUL:
                self._imul(instr)
            elif m == Mnemonic.DIV:
                self._divide(instr, signed=False)
            elif m == Mnemonic.IDIV:
                self._divide(instr, signed=True)
            elif m == Mnemonic.SHLD:
                self._shld_shrd(instr, left=True)
            elif m == Mnemonic.SHRD:
                self._shld_shrd(instr, left=False)
            elif m == Mnemonic.XCHG:
                self._xchg(instr)
            elif m == Mnemonic.XADD:
                self._xadd(instr)
            elif m == Mnemonic.BSWAP:
                self._bswap(instr)
            elif m in _SETCC:
                self._setcc(instr, m)
            elif m in _CMOVCC:
                self._cmovcc(instr, m)
            elif m == Mnemonic.CALL:
                site = external_by_ip.get(instr.ip)
                if site is not None:
                    self._external_call(site)
                else:
                    self._call(instr)
            elif m == Mnemonic.INT3:
                # The analysis rejected every reachable INT3 that is not
                # no-return call padding; the rest are never executed.
                self._emit_fault()
            elif m == Mnemonic.JMP and instr.ip in tail_exits:
                self._tail_exit(*tail_exits[instr.ip])
            elif m == Mnemonic.JMP:
                self.a(f"jmp {_lbl(self._branch_target(instr))}")
            elif m in _CC:
                tgt = self._branch_target(instr)
                self._cc(m)
                self.a(f"jnz {_lbl(tgt)}")   # take branch iff condition != 0
            elif m == Mnemonic.RET:
                if instr.op_count:
                    raise LiftUnsupported("ret imm16 stack cleanup is not modeled")
                if instr.ip in internal_returns:
                    self._internal_ret()
                elif instr.ip in top_level_returns:
                    self._top_level_ret()
                else:
                    raise LiftUnsupported(f"unclassified RET at 0x{instr.ip:X}")
            else:
                raise LiftUnsupported(f"mnemonic {m!r} at 0x{instr.ip:X}")
        # fall-through past the last instruction ends the program
        self.push_imm(0); self.a("halt")
        return self.a.text()


_CONDITION_GROUPS = {
    "e": (Mnemonic.JE, Mnemonic.SETE, Mnemonic.CMOVE),
    "ne": (Mnemonic.JNE, Mnemonic.SETNE, Mnemonic.CMOVNE),
    "b": (Mnemonic.JB, Mnemonic.SETB, Mnemonic.CMOVB),
    "ae": (Mnemonic.JAE, Mnemonic.SETAE, Mnemonic.CMOVAE),
    "s": (Mnemonic.JS, Mnemonic.SETS, Mnemonic.CMOVS),
    "ns": (Mnemonic.JNS, Mnemonic.SETNS, Mnemonic.CMOVNS),
    "o": (Mnemonic.JO, Mnemonic.SETO, Mnemonic.CMOVO),
    "no": (Mnemonic.JNO, Mnemonic.SETNO, Mnemonic.CMOVNO),
    "p": (Mnemonic.JP, Mnemonic.SETP, Mnemonic.CMOVP),
    "np": (Mnemonic.JNP, Mnemonic.SETNP, Mnemonic.CMOVNP),
    "be": (Mnemonic.JBE, Mnemonic.SETBE, Mnemonic.CMOVBE),
    "a": (Mnemonic.JA, Mnemonic.SETA, Mnemonic.CMOVA),
    "l": (Mnemonic.JL, Mnemonic.SETL, Mnemonic.CMOVL),
    "ge": (Mnemonic.JGE, Mnemonic.SETGE, Mnemonic.CMOVGE),
    "le": (Mnemonic.JLE, Mnemonic.SETLE, Mnemonic.CMOVLE),
    "g": (Mnemonic.JG, Mnemonic.SETG, Mnemonic.CMOVG),
}
_CONDITION = {
    mnemonic: condition
    for condition, mnemonics in _CONDITION_GROUPS.items()
    for mnemonic in mnemonics
}
_CC = {mnemonics[0] for mnemonics in _CONDITION_GROUPS.values()}
_SETCC = {mnemonics[1] for mnemonics in _CONDITION_GROUPS.values()}
_CMOVCC = {mnemonics[2] for mnemonics in _CONDITION_GROUPS.values()}

_CONDITION_FLAG_READS = {
    "e": {"ZF"},
    "ne": {"ZF"},
    "b": {"CF"},
    "ae": {"CF"},
    "s": {"SF"},
    "ns": {"SF"},
    "o": {"OF"},
    "no": {"OF"},
    "p": {"PF"},
    "np": {"PF"},
    "be": {"CF", "ZF"},
    "a": {"CF", "ZF"},
    "l": {"SF", "OF"},
    "ge": {"SF", "OF"},
    "le": {"ZF", "SF", "OF"},
    "g": {"ZF", "SF", "OF"},
}


def _compute_flag_liveness(
        instructions, base: int, end: int, *, contains=None) -> dict[int, set[str]]:
    """Backward dataflow analysis: computes live-out flags for each instruction."""
    starts = {instr.ip for instr in instructions}
    if contains is None:
        contains = lambda rva: base <= rva < end
    gen: dict[int, set[str]] = {}
    kill: dict[int, set[str]] = {}
    succs: dict[int, list[int]] = {}

    for instr in instructions:
        ip = instr.ip
        m = instr.mnemonic
        g: set[str] = set()
        k: set[str] = set()

        if m in _CC or m in _SETCC or m in _CMOVCC:
            cond = _CONDITION.get(m)
            if cond in _CONDITION_FLAG_READS:
                g |= _CONDITION_FLAG_READS[cond]
        elif m in (Mnemonic.ADC, Mnemonic.SBB):
            g.add("CF")
            k |= ALL_FLAGS
        elif m in (Mnemonic.ADD, Mnemonic.SUB, Mnemonic.CMP, Mnemonic.NEG,
                   Mnemonic.XADD):
            k |= ALL_FLAGS
        elif m in (Mnemonic.AND, Mnemonic.OR, Mnemonic.XOR, Mnemonic.TEST):
            k |= ALL_FLAGS
        elif m in (Mnemonic.INC, Mnemonic.DEC):
            k |= {"PF", "ZF", "SF", "OF"}
        elif m in (Mnemonic.SHL, Mnemonic.SHR, Mnemonic.SAR, Mnemonic.ROL, Mnemonic.ROR):
            k1 = instr.op_kind(1)
            is_imm = k1 in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                            OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64)
            if is_imm:
                cnt = instr.immediate(1) & 63
                if cnt != 0:
                    if m in (Mnemonic.ROL, Mnemonic.ROR):
                        k.add("CF")
                        if cnt == 1:      # OF defined only for a 1-bit rotate
                            k.add("OF")
                    else:
                        k |= ALL_FLAGS
        elif m in (Mnemonic.SHLD, Mnemonic.SHRD):
            k2 = instr.op_kind(2)
            is_imm = k2 in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO16,
                            OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64)
            if is_imm and (instr.immediate(2) & 63) != 0:
                k |= ALL_FLAGS
        elif m in (Mnemonic.MUL, Mnemonic.IMUL):
            k |= {"CF", "OF"}
        elif m in (Mnemonic.BT, Mnemonic.BTS, Mnemonic.BTR, Mnemonic.BTC):
            k.add("CF")
        elif m == Mnemonic.CALL:
            g |= ALL_FLAGS

        gen[ip] = g
        kill[ip] = k

        next_ip = ip + instr.len
        if m == Mnemonic.JMP:
            if instr.op_kind(0) == OpKind.NEAR_BRANCH64:
                tgt = instr.near_branch_target
                succs[ip] = [tgt] if tgt in starts else []
            else:
                succs[ip] = []
        elif m in _CC:
            s_list = []
            if instr.op_kind(0) == OpKind.NEAR_BRANCH64:
                tgt = instr.near_branch_target
                if tgt in starts:
                    s_list.append(tgt)
            if next_ip in starts:
                s_list.append(next_ip)
            succs[ip] = s_list
        elif m in (Mnemonic.RET, Mnemonic.INT3):
            succs[ip] = []
        else:
            succs[ip] = [next_ip] if next_ip in starts else []

    live_in = {instr.ip: set() for instr in instructions}
    live_out = {instr.ip: set() for instr in instructions}

    def leaves(instr) -> bool:
        # RET, a tail jump out of the owned ranges, or fall-through out of a
        # fragment: the flags are observable afterwards (the oracle compares
        # them). Adjacent fragments are not exits because their first byte is
        # an instruction start in `starts`.
        if instr.mnemonic == Mnemonic.RET or instr.ip + instr.len not in starts:
            return True
        if instr.mnemonic == Mnemonic.JMP:
            if instr.op_kind(0) != OpKind.NEAR_BRANCH64:
                return True
            return not contains(instr.near_branch_target)
        return False

    for instr in instructions:
        if leaves(instr):
            live_out[instr.ip] = set(ALL_FLAGS)

    changed = True
    while changed:
        changed = False
        for instr in reversed(instructions):
            ip = instr.ip
            new_out = set()
            for s in succs[ip]:
                new_out |= live_in[s]
            if leaves(instr):
                new_out |= ALL_FLAGS
            new_in = (new_out - kill[ip]) | gen[ip]
            if new_out != live_out[ip] or new_in != live_in[ip]:
                live_out[ip] = new_out
                live_in[ip] = new_in
                changed = True

    return live_out



def _decode_exact(code: bytes, base: int):
    instructions = tuple(Decoder(64, code, ip=base))
    if not instructions:
        raise LiftUnsupported("lifted function is empty")
    cursor = base
    for instruction in instructions:
        if instruction.ip != cursor or instruction.code == 0 or instruction.len <= 0:
            raise LiftUnsupported(f"undecodable byte at 0x{cursor:X}")
        cursor += instruction.len
    if cursor != base + len(code):
        raise LiftUnsupported(
            f"decoder consumed 0x{cursor - base:X} bytes, expected 0x{len(code):X}"
        )
    return instructions


def _normalize_range_layout(
        code_len: int, base: int,
        ranges: tuple[tuple[int, int], ...] | None) -> tuple[tuple[int, int], ...]:
    """Validate sorted non-overlapping owned ranges for one logical function.

    ``code`` is the concatenation of the ranges in sorted order. ``base`` is
    the logical entry and therefore must be the start of one range. Ranges may
    be adjacent: fall-through from one into the next is then ordinary internal
    control flow even though the unwind records remain distinct.
    """
    if ranges is None:
        return ((base, code_len),)
    if not isinstance(ranges, tuple) or not ranges:
        raise LiftUnsupported("range layout must be a nonempty tuple")
    normalized = []
    for item in ranges:
        if (not isinstance(item, tuple) or len(item) != 2
                or type(item[0]) is not int or type(item[1]) is not int
                or item[0] < 0 or item[1] <= 0
                or item[0] + item[1] > 0x1_0000_0000):
            raise LiftUnsupported("range layout contains an invalid range")
        normalized.append(item)
    if normalized != sorted(normalized):
        raise LiftUnsupported("range layout must be sorted by RVA")
    for previous, current in zip(normalized, normalized[1:]):
        if current[0] < previous[0] + previous[1]:
            raise LiftUnsupported("range layout entries overlap")
    if sum(size for _rva, size in normalized) != code_len:
        raise LiftUnsupported("range layout sizes do not match the code bytes")
    if base not in {rva for rva, _size in normalized}:
        raise LiftUnsupported("range layout does not contain the entry range")
    return tuple(normalized)


def _range_bounds(ranges: tuple[tuple[int, int], ...]) -> tuple[tuple[int, int], ...]:
    return tuple((rva, rva + size) for rva, size in ranges)


def _in_ranges(bounds: tuple[tuple[int, int], ...], rva: int) -> bool:
    return any(begin <= rva < end for begin, end in bounds)


def _decode_exact_ranges(
        code: bytes, base: int,
        ranges: tuple[tuple[int, int], ...] | None = None):
    normalized = _normalize_range_layout(len(code), base, ranges)
    instructions = []
    offset = 0
    for rva, size in normalized:
        instructions.extend(_decode_exact(code[offset:offset + size], rva))
        offset += size
    return tuple(instructions), normalized


def _is_fault_padding(instruction, previous) -> bool:
    """INT3 placed directly after a CALL: MSVC's padding behind a no-return
    callee. It is reachable only if that callee returns, which a no-return
    callee never does; the lift turns it into a fail-fast HALT."""
    return (
        instruction.mnemonic == Mnemonic.INT3
        and previous is not None
        and previous.mnemonic == Mnemonic.CALL
        and previous.ip + previous.len == instruction.ip
    )


def _is_final_nop_padding(instruction, previous) -> bool:
    """A NOP directly after a CALL as the LAST instruction of an extent: MSVC
    ends EH-bearing functions with `call <no-return>; nop` (the NOP keeps the
    return address inside the IP-to-state range). Reaching it means the callee
    returned and execution would run off the extent, so the lift turns it into
    a fail-fast HALT exactly like INT3 call padding. Callers must only apply
    this to the final instruction."""
    return (
        instruction.mnemonic == Mnemonic.NOP
        and previous is not None
        and previous.mnemonic == Mnemonic.CALL
        and previous.ip + previous.len == instruction.ip
    )


def is_closed_terminator(instruction, previous=None) -> bool:
    """True when `instruction`, as the LAST instruction of an extent, cannot
    fall through past the extent's end.

    Accepted: a plain `ret`, an unconditional direct near `jmp`, or an `int3`
    directly after a CALL (`previous`), which the lift turns into a fail-fast
    HALT. The caller must separately prove the jump target is an instruction
    boundary inside the same extent (both extent validators do). Everything
    else -- `ret imm16`, conditional/indirect/far branches, calls, other traps,
    ordinary instructions -- is rejected, so no accepted extent can execute
    bytes beyond itself."""
    if instruction.mnemonic == Mnemonic.RET:
        return instruction.op_count == 0
    if _is_fault_padding(instruction, previous):
        return True
    if _is_final_nop_padding(instruction, previous):
        return True
    if (instruction.mnemonic == Mnemonic.INT3 and previous is not None
            and previous.ip + previous.len == instruction.ip
            and (previous.mnemonic in (Mnemonic.RET, Mnemonic.INT3)
                 or (previous.mnemonic == Mnemonic.JMP
                     and previous.flow_control == FlowControl.UNCONDITIONAL_BRANCH))):
        # Alignment INT3 after a terminator: unreachable by fall-through. The
        # lift rejects it if any branch reaches it.
        return True
    if (instruction.mnemonic == Mnemonic.JMP
            and instruction.op_count == 1
            and instruction.op_kind(0) == OpKind.MEMORY
            and instruction.memory_base == Register.RIP
            and instruction.memory_index == Register.NONE):
        # `jmp qword ptr [rip+slot]`: a tail call through an image pointer
        # slot (IAT); the analysis validates the slot.
        return True
    return (
        instruction.mnemonic == Mnemonic.JMP
        and instruction.flow_control == FlowControl.UNCONDITIONAL_BRANCH
        and instruction.op_count == 1
        and instruction.op_kind(0) == OpKind.NEAR_BRANCH64
    )


_INFO_FACTORY = InstructionInfoFactory()
_WRITE_ACCESS = frozenset({
    OpAccess.WRITE, OpAccess.COND_WRITE, OpAccess.READ_WRITE,
    OpAccess.READ_COND_WRITE,
})
_IMMEDIATE_KINDS = frozenset({
    OpKind.IMMEDIATE8, OpKind.IMMEDIATE16, OpKind.IMMEDIATE32,
    OpKind.IMMEDIATE64, OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8TO32,
    OpKind.IMMEDIATE8TO64, OpKind.IMMEDIATE32TO64,
})


def _signed64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value >> 63 else value


def _written_full_registers(instruction) -> frozenset:
    info = _INFO_FACTORY.info(instruction)
    return frozenset(
        RegisterExt.full_register(used.register)
        for used in info.used_registers()
        if used.access in _WRITE_ACCESS
    )


def _plain_stack_memory(instruction, base_register) -> bool:
    return (
        instruction.memory_base == base_register
        and instruction.memory_index == Register.NONE
        and instruction.segment_prefix == Register.NONE
    )


def _alias_of(aliases, register):
    for name, offset in aliases:
        if name == register:
            return offset
    return None


def _stack_source(instruction, operand: int, rsp, aliases):
    """Offset (relative to the entry RSP) of a register or `lea [reg+disp]`
    source that provably holds a stack address, else None."""
    kind = instruction.op_kind(operand)
    if kind == OpKind.REGISTER:
        register = instruction.op_register(operand)
        if register == Register.RSP:
            return rsp
        return _alias_of(aliases, register)
    if (kind == OpKind.MEMORY and instruction.mnemonic == Mnemonic.LEA
            and instruction.memory_index == Register.NONE
            and instruction.segment_prefix == Register.NONE):
        base = instruction.memory_base
        origin = rsp if base == Register.RSP else _alias_of(aliases, base)
        if origin is None:
            return None
        return origin + _signed64(instruction.memory_displacement)
    return None


def _may_fault(instruction) -> bool:
    """True when the instruction performs a memory access that is not provably
    inside the guest stack window, the image (RIP-relative) or a fixed TEB
    field (`gs:[disp]`). The lifter publishes such an instruction's RVA before
    its access so a fault presents the original frame at exactly that IP."""
    if instruction.mnemonic in (Mnemonic.LEA, Mnemonic.NOP):
        return False
    for index in range(instruction.op_count):
        if instruction.op_kind(index) != OpKind.MEMORY:
            continue
        if instruction.is_ip_rel_memory_operand:
            return False
        segment = instruction.segment_prefix
        base = instruction.memory_base
        has_index = instruction.memory_index != Register.NONE
        disp = _signed64(instruction.memory_displacement)
        if segment == Register.GS and base == Register.NONE and not has_index:
            return not 0 <= disp < 0x2000
        if (segment == Register.NONE and base == Register.RSP and not has_index
                and -GUEST_STACK_BYTES <= disp <= 0x1000):
            return False
        return True
    return False


def _stack_transfer(instruction, rsp, aliases, *, strict: bool, limit: int):
    """Abstract stack offsets (relative to the entry RSP) across one
    non-control-flow instruction.

    ``rsp`` is the stack pointer's offset (``None`` = untracked) and
    ``aliases`` a frozenset of ``(register, offset)`` for other 64-bit GPRs
    proven to hold stack addresses (frame pointers, MSVC's `lea r11,[rsp+N]`
    epilogue base). Strict mode rejects every stack-pointer write it cannot
    prove instead of dropping the tracking."""
    mnemonic = instruction.mnemonic
    writes = _written_full_registers(instruction)
    new_rsp = rsp
    new_aliases = dict(aliases)

    def untracked(reason: str):
        if strict:
            raise LiftUnsupported(
                f"{reason} at 0x{instruction.ip:X} breaks the proven native "
                "stack frame"
            )
        return None

    if Register.RSP in writes:
        if mnemonic == Mnemonic.PUSH and instruction.op_count == 1:
            new_rsp = None if rsp is None else rsp - 8
        elif mnemonic == Mnemonic.POP and instruction.op_count == 1:
            if (instruction.op_kind(0) == OpKind.REGISTER
                    and instruction.op_register(0) == Register.RSP):
                new_rsp = untracked("pop rsp")
            elif (strict and instruction.op_kind(0) == OpKind.MEMORY
                    and _may_fault(instruction)):
                # The VM commits the RSP increment before the store; a fault in
                # the store would present an RSP the CPU never had.
                raise LiftUnsupported(
                    f"pop to faultable memory at 0x{instruction.ip:X} is not modeled"
                )
            else:
                new_rsp = None if rsp is None else rsp + 8
        elif (mnemonic in (Mnemonic.SUB, Mnemonic.ADD)
              and instruction.op_count == 2
              and instruction.op_kind(0) == OpKind.REGISTER
              and instruction.op_register(0) == Register.RSP
              and instruction.op_kind(1) in _IMMEDIATE_KINDS):
            delta = _signed64(instruction.immediate(1))
            if mnemonic == Mnemonic.SUB:
                delta = -delta
            new_rsp = None if rsp is None else rsp + delta
        elif mnemonic == Mnemonic.LEAVE:
            frame = new_aliases.get(Register.RBP)
            new_rsp = None if frame is None else frame + 8
            if new_rsp is None:
                new_rsp = untracked("leave with an untracked frame pointer")
        elif (mnemonic in (Mnemonic.MOV, Mnemonic.LEA)
              and instruction.op_count == 2
              and instruction.op_kind(0) == OpKind.REGISTER
              and instruction.op_register(0) == Register.RSP
              and (mnemonic == Mnemonic.LEA
                   or instruction.op_kind(1) == OpKind.REGISTER)):
            new_rsp = _stack_source(instruction, 1, rsp, aliases)
            if new_rsp is None:
                source_register = (
                    instruction.op_register(1)
                    if instruction.op_kind(1) == OpKind.REGISTER
                    else instruction.memory_base
                )
                new_rsp = untracked(
                    f"{'mov' if mnemonic == Mnemonic.MOV else 'lea'} rsp from an "
                    "untracked frame pointer"
                    if source_register == Register.RBP
                    else "untracked stack-pointer write"
                )
        else:
            new_rsp = untracked("untracked stack-pointer write")

    for register in writes:
        if register == Register.RSP or register not in REG_OFF:
            continue
        source = None
        if (mnemonic in (Mnemonic.MOV, Mnemonic.LEA) and instruction.op_count == 2
                and instruction.op_kind(0) == OpKind.REGISTER
                and instruction.op_register(0) == register
                and (mnemonic == Mnemonic.LEA
                     or instruction.op_kind(1) == OpKind.REGISTER)):
            source = _stack_source(instruction, 1, rsp, aliases)
        if source is None:
            new_aliases.pop(register, None)
        else:
            new_aliases[register] = source

    # Win64 has no red zone; an explicit access below the tracked stack
    # pointer must still stay inside the guest stack reservation.
    deepest = new_rsp
    if mnemonic != Mnemonic.LEA:
        for index in range(instruction.op_count):
            if instruction.op_kind(index) != OpKind.MEMORY:
                continue
            if (instruction.memory_index == Register.NONE
                    and instruction.segment_prefix == Register.NONE):
                base = instruction.memory_base
                frame = rsp if base == Register.RSP else _alias_of(aliases, base)
                if frame is not None:
                    address = frame + _signed64(instruction.memory_displacement)
                    if deepest is None or address < deepest:
                        deepest = address
            break
    if strict and new_rsp is not None and new_rsp > 0:
        raise LiftUnsupported(
            f"stack pointer rises above the entry RSP at 0x{instruction.ip:X}"
        )
    if strict and deepest is not None and -deepest > limit:
        raise LiftUnsupported(
            f"guest stack use of 0x{-deepest:X} bytes at 0x{instruction.ip:X} "
            f"exceeds the 0x{limit:X}-byte native bridge reservation"
        )
    return new_rsp, frozenset(new_aliases.items()), deepest


_VOLATILE_GPRS = frozenset({
    Register.RAX, Register.RCX, Register.RDX, Register.R8, Register.R9,
    Register.R10, Register.R11,
})


def _external_call_kind(instruction, base: int, end: int, *, contains=None):
    """Classify a CALL leaving the owned ranges as (kind, target_rva) or None
    when it stays inside. Raises for call forms the native call-out cannot
    reproduce."""
    if contains is None:
        contains = lambda rva: base <= rva < end
    kind0 = instruction.op_kind(0)
    if kind0 == OpKind.NEAR_BRANCH64:
        target = instruction.near_branch_target
        if contains(target):
            return None
        if not 0 < target < (1 << 32):
            raise LiftUnsupported(
                f"call target 0x{target:X} at 0x{instruction.ip:X} is not an image RVA"
            )
        return "direct", target
    if (kind0 == OpKind.MEMORY
            and instruction.memory_base == Register.RIP
            and instruction.memory_index == Register.NONE
            and instruction.segment_prefix == Register.NONE
            and int(MemorySizeExt.size(instruction.memory_size)) == 8):
        slot = instruction.memory_displacement & MASK64
        if not 0 < slot < (1 << 32):
            raise LiftUnsupported(
                f"call pointer slot 0x{slot:X} at 0x{instruction.ip:X} is not an image RVA"
            )
        return "rip_memory", slot
    raise LiftUnsupported(f"indirect / non-near call at 0x{instruction.ip:X}")


def _tail_exit_kind(instruction, base: int, end: int, *, contains=None):
    """(kind, target_rva) for a JMP that leaves the owned ranges -- a direct
    `jmp rel` to another function ("direct") or `jmp qword ptr [rip+disp]`
    through an image pointer slot ("rip_memory") -- else None (an internal
    jump, or a form the analysis rejects as indirect)."""
    if instruction.mnemonic != Mnemonic.JMP:
        return None
    if contains is None:
        contains = lambda rva: base <= rva < end
    kind0 = instruction.op_kind(0)
    if kind0 == OpKind.NEAR_BRANCH64:
        target = instruction.near_branch_target
        if contains(target):
            return None
        if not 0 < target < (1 << 32):
            raise LiftUnsupported(
                f"jump target 0x{target:X} at 0x{instruction.ip:X} is not an image RVA"
            )
        return "direct", target
    if (kind0 == OpKind.MEMORY
            and instruction.memory_base == Register.RIP
            and instruction.memory_index == Register.NONE
            and instruction.segment_prefix == Register.NONE
            and int(MemorySizeExt.size(instruction.memory_size)) == 8):
        slot = instruction.memory_displacement & MASK64
        if contains(slot) or not 0 < slot < (1 << 32):
            raise LiftUnsupported(
                f"jump pointer slot 0x{slot:X} at 0x{instruction.ip:X} is not an "
                "image RVA outside the extent"
            )
        return "rip_memory", slot
    return None


def _analyze_internal_calls(
    instructions, base: int, end: int, *, strict_frame: bool = False,
    stack_limit: int = GUEST_STACK_BYTES,
    ranges: tuple[tuple[int, int], ...] | None = None,
) -> InternalCallAnalysis:
    """Prove finite CALL/RET contexts, classify every RET, and locate native
    call-outs.

    Every state carries the guest RSP offset (and registers aliasing stack\n    addresses) relative to the entry RSP so
    each native call-out gets an exact argument window. ``strict_frame`` is the
    production contract of the native bridge: every stack-pointer write must
    be proven, the deepest use must fit ``stack_limit``, the stack may never
    rise above the entry RSP, the outer RET must see a balanced frame, and
    every native call-out must keep the Win64 16-byte call alignment.
    """
    code_len = sum(instruction.len for instruction in instructions)
    if ranges is None:
        ranges = ((base, end - base),)
    ranges = _normalize_range_layout(code_len, base, ranges)
    range_bounds = _range_bounds(ranges)
    range_ends = frozenset(end for _begin, end in range_bounds)

    def contains(rva: int) -> bool:
        return _in_ranges(range_bounds, rva)

    instruction_by_ip = {instruction.ip: instruction for instruction in instructions}
    starts = frozenset(instruction_by_ip)

    def fallthrough_target(next_ip: int) -> int | None:
        if next_ip in starts:
            return next_ip
        if next_ip in range_ends:
            return None
        raise LiftUnsupported(
            f"control flow falls through to non-instruction 0x{next_ip:X}"
        )
    previous_by_ip = {
        current.ip: previous
        for previous, current in zip(instructions, instructions[1:])
    }
    calls = []
    external_kinds: dict[int, tuple[str, int]] = {}

    def direct_target(instruction, kind: str) -> int:
        if instruction.op_kind(0) != OpKind.NEAR_BRANCH64:
            raise LiftUnsupported(f"indirect / non-near {kind} at 0x{instruction.ip:X}")
        target = instruction.near_branch_target
        if not contains(target):
            raise LiftUnsupported(f"{kind} target outside lifted function at 0x{instruction.ip:X}")
        if target not in starts:
            raise LiftUnsupported(
                f"{kind} target 0x{target:X} is not an instruction boundary"
            )
        return target

    # Reject unsupported call shapes even when their bytes are unreachable.
    for instruction in instructions:
        if instruction.mnemonic == Mnemonic.CALL:
            external = _external_call_kind(instruction, base, end, contains=contains)
            if external is None:
                direct_target(instruction, "call")
                calls.append(instruction.ip)
            else:
                external_kinds[instruction.ip] = external

    # State includes the exact architectural/VM return context and the guest
    # stack offsets. Loops fold on repeated states; recursion and unbounded
    # stack growth are rejected before they can make this unbounded.
    pending = [(base, (), (base,), 0, frozenset())]
    visited = set()
    return_modes: dict[int, set[str]] = {}
    windows: dict[int, int] = {}
    tails: dict[int, tuple[str, int]] = {}
    fault_padding = set()
    max_depth = 0
    deepest_seen = 0
    while pending:
        ip, return_stack, call_entries, rsp, aliases = state = pending.pop()
        if state in visited:
            continue
        visited.add(state)
        if len(visited) > 100_000:
            raise LiftUnsupported("internal call analysis exceeded its state bound")
        if rsp is None:
            deepest_seen = None
        elif deepest_seen is not None:
            deepest_seen = max(deepest_seen, -rsp)
        if ip is None:
            if return_stack:
                raise LiftUnsupported("internal call can fall through without RET")
            continue
        instruction = instruction_by_ip.get(ip)
        if instruction is None:
            raise LiftUnsupported(f"control flow reaches non-instruction 0x{ip:X}")
        next_ip = instruction.ip + instruction.len
        mnemonic = instruction.mnemonic

        if mnemonic == Mnemonic.CALL:
            external = external_kinds.get(ip)
            if external is not None:
                if rsp is None:
                    raise LiftUnsupported(
                        f"native call at 0x{ip:X} has an untracked stack frame"
                    )
                if rsp > 0:
                    raise LiftUnsupported(
                        f"native call at 0x{ip:X} runs above the entry RSP"
                    )
                if strict_frame and rsp % 16 != 8:
                    raise LiftUnsupported(
                        f"native call at 0x{ip:X} violates Win64 16-byte alignment"
                    )
                window = max(CALLOUT_WINDOW_MIN_QWORDS, (-rsp + 7) // 8)
                if window > CALLOUT_WINDOW_MAX_QWORDS:
                    raise LiftUnsupported(
                        f"native call at 0x{ip:X} needs a {window * 8}-byte "
                        "argument window"
                    )
                windows[ip] = max(windows.get(ip, 0), window)
                # The callee may clobber every volatile register.
                kept = frozenset(
                    item for item in aliases if item[0] not in _VOLATILE_GPRS
                )
                pending.append((
                    fallthrough_target(next_ip), return_stack, call_entries, rsp, kept
                ))
                continue
            target = direct_target(instruction, "call")
            if target in call_entries:
                raise LiftUnsupported(
                    f"recursive internal call to 0x{target:X} is not supported"
                )
            if len(return_stack) >= CALL_STACK_CAPACITY:
                raise LiftUnsupported(
                    f"internal call depth exceeds {CALL_STACK_CAPACITY} frames"
                )
            nested_returns = return_stack + (fallthrough_target(next_ip),)
            max_depth = max(max_depth, len(nested_returns))
            callee_rsp = None if rsp is None else rsp - 8
            if strict_frame and callee_rsp is not None and -callee_rsp > stack_limit:
                raise LiftUnsupported(
                    f"internal call at 0x{ip:X} exceeds the native bridge reservation"
                )
            pending.append(
                (target, nested_returns, call_entries + (target,), callee_rsp, aliases)
            )
        elif mnemonic == Mnemonic.RET:
            if instruction.op_count:
                raise LiftUnsupported("ret imm16 stack cleanup is not modeled")
            mode = "internal" if return_stack else "top-level"
            return_modes.setdefault(ip, set()).add(mode)
            if return_stack:
                pending.append((
                    return_stack[-1], return_stack[:-1], call_entries[:-1],
                    None if rsp is None else rsp + 8, aliases,
                ))
            elif strict_frame and rsp != 0:
                raise LiftUnsupported(
                    f"outer RET at 0x{ip:X} sees an unbalanced stack frame"
                )
        elif mnemonic == Mnemonic.INT3:
            # A reached INT3 must be no-return call padding (lifted as a
            # fail-fast HALT); an INT3 that control never reaches (alignment
            # after a final JMP/RET) is never executed.
            if not _is_fault_padding(instruction, previous_by_ip.get(ip)):
                raise LiftUnsupported(
                    f"int3 at 0x{ip:X} is reachable and is not no-return call padding"
                )
            fault_padding.add(ip)
        elif mnemonic == Mnemonic.JMP and _tail_exit_kind(
                instruction, base, end, contains=contains):
            kind, target = _tail_exit_kind(instruction, base, end, contains=contains)
            if return_stack:
                raise LiftUnsupported(
                    f"tail jump at 0x{ip:X} inside an internal call is not modeled"
                )
            if rsp is None or (strict_frame and rsp != 0):
                raise LiftUnsupported(
                    f"tail jump at 0x{ip:X} sees an unbalanced stack frame"
                )
            tails[ip] = (kind, target)
        elif mnemonic == Mnemonic.JMP:
            pending.append(
                (direct_target(instruction, "branch"), return_stack, call_entries, rsp, aliases)
            )
        elif mnemonic in _CC:
            pending.append(
                (direct_target(instruction, "branch"), return_stack, call_entries, rsp, aliases)
            )
            pending.append((
                fallthrough_target(next_ip), return_stack, call_entries, rsp, aliases
            ))
        elif (next_ip in range_ends
              and next_ip not in starts
              and _is_final_nop_padding(instruction, previous_by_ip.get(ip))):
            fault_padding.add(ip)
        elif instruction.flow_control == FlowControl.NEXT:
            new_rsp, new_aliases, deepest = _stack_transfer(
                instruction, rsp, aliases, strict=strict_frame, limit=stack_limit
            )
            if deepest is not None and deepest_seen is not None:
                deepest_seen = max(deepest_seen, -deepest)
            pending.append((
                fallthrough_target(next_ip), return_stack, call_entries,
                new_rsp, new_aliases
            ))
        else:
            raise LiftUnsupported(
                f"unsupported control flow at 0x{instruction.ip:X}"
            )

    # Instructions no analyzed path reaches are dead: control enters a
    # selected extent only at its entry (direct transfers into interiors are
    # rejected by the direct-control proof, code addresses inside the extent
    # cannot be formed by the lift, and accepted handlers never resume in the
    # function), so the lift replaces them with a fail-fast HALT.
    reached = {state[0] for state in visited}
    dead = frozenset(ip for ip in instruction_by_ip if ip not in reached)
    all_returns = {
        item.ip for item in instructions
        if item.mnemonic == Mnemonic.RET and item.ip not in dead
    }
    missing = sorted(all_returns - return_modes.keys())
    if missing:
        raise LiftUnsupported(f"unreachable RET at 0x{missing[0]:X} has no sound role")
    ambiguous = sorted(ip for ip, modes in return_modes.items() if len(modes) != 1)
    if ambiguous:
        raise LiftUnsupported(
            f"RET at 0x{ambiguous[0]:X} is both internal and top-level"
        )
    unreachable_calls = sorted(set(external_kinds) - set(windows) - dead)
    if unreachable_calls:
        raise LiftUnsupported(
            f"unreachable native call at 0x{unreachable_calls[0]:X} has no proven frame"
        )
    external_calls = tuple(
        ExternalCallSite(
            rva=ip,
            return_rva=ip + instruction_by_ip[ip].len,
            kind=external_kinds[ip][0],
            target_rva=external_kinds[ip][1],
            window_qwords=windows[ip],
        )
        for ip in sorted(external_kinds)
        if ip not in dead
    )
    return InternalCallAnalysis(
        internal_call_rvas=tuple(calls),
        internal_return_rvas=tuple(
            sorted(ip for ip, modes in return_modes.items() if "internal" in modes)
        ),
        top_level_return_rvas=tuple(
            sorted(ip for ip, modes in return_modes.items() if "top-level" in modes)
        ),
        max_call_depth=max_depth,
        external_calls=external_calls,
        max_stack_bytes=deepest_seen,
        fault_padding_rvas=tuple(sorted(fault_padding)),
        published_fault_rvas=tuple(
            instruction.ip for instruction in instructions
            if _may_fault(instruction) and instruction.ip not in dead
        ),
        dead_rvas=tuple(sorted(dead)),
        tail_exits=tuple((ip, *tails[ip]) for ip in sorted(tails)),
    )


def analyze_internal_calls(
        code: bytes, base: int = 0x1000, *,
        ranges: tuple[tuple[int, int], ...] | None = None) -> InternalCallAnalysis:
    """Return the proven CALL/RET topology under the production native-frame
    contract (see `_analyze_internal_calls`), or raise LiftUnsupported.

    Without ``ranges`` the bytes are one contiguous extent exactly as before.
    With ranges, ``code`` is the concatenation of the sorted owned fragments
    and direct control may move between any of their instruction boundaries.
    """
    instructions, normalized = _decode_exact_ranges(code, base, ranges)
    end = max(rva + size for rva, size in normalized)
    return _analyze_internal_calls(
        instructions, base, end, strict_frame=True, ranges=normalized
    )


def lift_function(code: bytes, base: int = 0x1000, optimize_flags: bool = True,
                  *, strict_frame: bool = False,
                  ranges: tuple[tuple[int, int], ...] | None = None) -> str:
    """Lift x64 machine code into Daedalus VM assembly, or raise LiftUnsupported.

    `base` is the virtual address the code is decoded at (for branch targets).
    ``ranges`` optionally names sorted non-overlapping fragments whose bytes
    are concatenated in `code`; direct branches/calls among those fragments
    are internal while everything outside them remains a native exit.
    Production callers pass ``strict_frame=True`` so the bytecode is only
    produced for functions that honor the native bridge's stack contract; the
    lenient default keeps instruction-level oracle snippets (for example a
    lone ``pop rsp``) liftable."""
    return _Lifter(
        code, base, optimize_flags=optimize_flags, strict_frame=strict_frame,
        ranges=ranges,
    ).lift()
