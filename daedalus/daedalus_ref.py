#!/usr/bin/env python3
"""
daedalus_ref.py -- Reference interpreter + basic-block decomposition for the
Daedalus VM ISA.

This is the Python oracle for the SP5 differential harness: the assembler /
rolling codec is only trusted when the reference interpreter produces the
IDENTICAL result running the plaintext bytecode and running the
rolling-encrypted bytecode (see tests/test_rolling_bytecode.py). It is also the
build-time simulator the rolling encoder uses to reason about control flow.

Scope: the PURE ISA subset (stack / arithmetic / comparison / control flow /
locals+data addressing and locals/data memory ops). The domain-specific native
ops (n_sha256, n_hkdf, n_scatter_init, n_call_ptr, ...) are NOT modeled here --
they call into stub crypto / Win32 and have no meaning outside the loaded image.
A program that dispatches a native op raises NativeOpUnsupported; the rolling
*codec* round-trip (daedalus_rolling.decode == plaintext) is proven separately on
the real native-using programs, where it does not need to execute them.

Decode metadata (byte -> mnemonic/width/kind) is imported from daedalus_disasm so
there is exactly one source of truth for the wire format.

Agreement with the C interpreter (stub/src/daedalus_vm.c). These rules are
shared; tests/test_daedalus_vm_robustness.py checks them against the C:

  * A jmp/jz/jnz/call target at or past the end of the code is a fault when
    the instruction executes, whether or not a conditional branch is taken.
  * The tier-2/cleanup opcodes (0xA0-0xA9) and jmp_import (0xB1) are reserved:
    nothing emits them and no build dispatches them, so they fault.
  * run() returns the raw 64-bit HALT operand (the oracle's convenience);
    run_status()/halt_status() give daedalus_vm_exec's int contract, where an
    operand outside 0..HALT_STATUS_MAX is a fault.
  * Step budget: the stub's own programs (C daedalus_vm_exec) fail after
    DVM_MAX_STEPS = 1,000,000 instructions, which is run()'s default.
    Lifted functions (C daedalus_vm_exec_x64*) have no budget; model them with
    max_steps=None. The lifter oracle keeps the default as a test-time bound.
  * Opcode allowlists: context='stub' or 'x64' applies the C entry point's
    allowlist (OPCODE_ALLOWLISTS); the default None checks nothing extra.

The one deliberate difference: local_addr/data_addr push synthetic addresses
here, so a result computed from such an address differs from the C value.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

# Single source of truth for the wire format.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from daedalus_disasm import OPCODE_TABLE  # noqa: E402  byte -> (mnemonic, width, kind)
import daedalus_fp  # noqa: E402  exact model of the f64 opcodes
import daedalus_intops  # noqa: E402  exact model of the 0xD0..0xDB integer opcodes

MASK64 = (1 << 64) - 1
MAX_INSTR_LEN = 9  # push_imm64 = opcode + 8 operand bytes

# Opcodes that terminate a basic block (control leaves this instruction to a
# target and/or the next instruction becomes a new block leader).
_BRANCH = {'jmp', 'jz', 'jnz', 'call', 'ret', 'halt'}
_HAS_TARGET = {'jmp', 'jz', 'jnz', 'call'}

DVM_STACK_SIZE = 64
DVM_LOCAL_SIZE = 1024
DVM_RET_STACK_SIZE = 32
DVM_MAX_STEPS = 1_000_000          # stub/src/daedalus_vm.h DVM_MAX_STEPS
HALT_STATUS_MAX = 0x7FFFFFFF       # stub/src/daedalus_vm.h DVM_HALT_STATUS_MAX

# Per-context opcode allowlists over CANONICAL opcode bytes, mirroring
# stub/src/daedalus_vm.c dvm_opcode_allowed (contexts: daedalus_vm.h
# DVM_CONTEXT_*). 'stub' is daedalus_vm_exec (the stub's own .vasm programs);
# 'x64' is daedalus_vm_exec_x64* (lifted functions), which never gets the
# n_* natives or n_call_ptr (0x20..0x2B). Both admit the shuffle layer's decoy
# canonical IDs (0x80..0x90), which are semantic no-ops.
CONTEXT_STUB = 'stub'
CONTEXT_X64 = 'x64'
_DECOY_CANONICAL = frozenset(range(0x80, 0x91))
OPCODE_ALLOWLISTS = {
    CONTEXT_STUB: frozenset(range(0x00, 0x38)) | _DECOY_CANONICAL,
    CONTEXT_X64: (frozenset(range(0x00, 0x20)) | frozenset(range(0x2C, 0x3B))
                  | frozenset({0xB0}) | frozenset(range(0xB2, 0xBA))
                  | frozenset(range(0xC0, 0xCE)) | frozenset(range(0xD0, 0xDE))
                  | _DECOY_CANONICAL),
}
_CANONICAL_BY_MNEMONIC = {m: op for op, (m, _w, _k) in OPCODE_TABLE.items()}


def opcode_allowed(context: str, mnemonic: str) -> bool:
    """True iff `mnemonic` may execute under `context` ('stub' or 'x64')."""
    canonical = _CANONICAL_BY_MNEMONIC.get(mnemonic)
    return canonical is not None and canonical in OPCODE_ALLOWLISTS[context]


def halt_status(value: int) -> int:
    """daedalus_vm_exec's int return for a HALT operand: the operand itself
    when it is 0..HALT_STATUS_MAX, otherwise a VM fault (C returns -1 rather
    than truncate: (int)2^32 would read as success)."""
    if not 0 <= value <= HALT_STATUS_MAX:
        raise DaedalusError(f"halt status 0x{value:X} out of range")
    return value

# Synthetic, stable base addresses handed out by local_addr / data_addr so the
# interpreter can model memory ops without a real address space.
_LOCAL_BASE = 0x0001_0000
_DATA_BASE = 0x0002_0000


class DaedalusError(Exception):
    """Structural VM fault (mirrors daedalus_vm_exec returning -1)."""


class NativeOpUnsupported(DaedalusError):
    """A native n_* op was dispatched; not modeled by the reference VM."""


def iter_instructions(code: bytes, optable=None):
    """Yield (offset, mnemonic, width, kind, operand) over a code stream.

    `optable` maps opcode byte -> (mnemonic, width, kind); defaults to the
    canonical table. Pass a shuffled table to decode per-build-renumbered
    (wire) bytecode -- boundaries/leaders are identical to canonical, but the
    branch-op identification needs the right table.

    Raises DaedalusError on an unknown opcode or a truncated operand -- the same
    conditions under which the C interpreter returns -1.
    """
    if optable is None:
        optable = OPCODE_TABLE
    pc = 0
    n = len(code)
    while pc < n:
        opc = code[pc]
        if opc not in optable:
            raise DaedalusError(f"unknown opcode 0x{opc:02X} at 0x{pc:04X}")
        mnemonic, width, kind = optable[opc]
        if pc + 1 + width > n:
            raise DaedalusError(f"truncated {mnemonic} at 0x{pc:04X}")
        operand = None
        if width == 1:
            operand = code[pc + 1]
        elif width == 2:
            operand = struct.unpack_from('<H', code, pc + 1)[0]
        elif width == 4:
            operand = struct.unpack_from('<I', code, pc + 1)[0]
        elif width == 8:
            operand = struct.unpack_from('<Q', code, pc + 1)[0]
        yield pc, mnemonic, width, kind, operand
        pc += 1 + width


def instruction_offsets(code: bytes):
    """Return the sorted list of valid instruction start offsets in `code`."""
    return [off for (off, _m, _w, _k, _o) in iter_instructions(code)]


def decode_operand(kind: str, width: int, operand, masks):
    """Undo the per-build operand wire encoding (operand_masks.py): XOR the
    operand with the matching nonzero mask. None -> identity."""
    if masks is None or operand is None or width == 0 or kind == 'none':
        return operand
    if kind == 'label':
        mask = masks['label32']
    else:
        mask = masks[{1: 'imm8', 2: 'imm16', 4: 'imm32', 8: 'imm64'}[width]]
    return (operand ^ mask) & ((1 << (width * 8)) - 1)


def compute_leaders(code: bytes, optable=None, masks=None) -> list[int]:
    """Basic-block leaders: offset 0, every branch target, and every offset
    immediately following a block-terminating instruction.

    Leaders are the resync points for the rolling codec: the accumulator is
    reseeded from (seed, leader_offset) at each leader, so a block's encryption
    is a function of the seed, its leader offset, and its own plaintext bytes --
    path-independent, hence always decodable regardless of which control-flow
    path reached it at runtime. `optable` (see iter_instructions) selects the
    canonical or a shuffled decode table. `masks` is the operand wire-mask
    table the program was assembled with (daedalus_asm masks=); branch
    targets are xor-decoded before they become leaders.
    """
    leaders = {0}
    valid = set()
    for off, mnemonic, width, kind, operand in iter_instructions(code, optable):
        valid.add(off)
        nxt = off + 1 + width
        if mnemonic in _BRANCH:
            if nxt < len(code):
                leaders.add(nxt)          # instruction after a branch
        if mnemonic in _HAS_TARGET and operand is not None:
            leaders.add(decode_operand(kind, width, operand, masks))
    # A target that is not a real instruction boundary is a malformed program;
    # surface it rather than silently keying a mid-instruction offset.
    for L in leaders:
        if L != len(code) and L not in valid and L != 0:
            raise DaedalusError(f"leader 0x{L:04X} is not an instruction boundary")
    return sorted(leaders)


# --------------------------------------------------------------------------
# Reference interpreter (pure ISA subset)
# --------------------------------------------------------------------------
class RefVM:
    """Faithful stack-machine interpreter for the pure Daedalus ISA subset.

    Mirrors daedalus_vm.c semantics: 64-bit little-endian values, sp = next free
    slot, structural faults -> DaedalusError (the C -1). Native ops are refused.
    Memory ops are honored only for addresses inside the synthetic locals/data
    windows handed out by local_addr / data_addr.
    """

    def __init__(self, code: bytes, data: bytes, args=None,
                 decoder=None, mem=None, mem_base=0, callout=None,
                 regions=None, cpuid=None, xgetbv=None, context=None, bsr32=None,
                 masks=None, vmask=None):
        if context is not None and context not in OPCODE_ALLOWLISTS:
            raise ValueError(f"unknown VM context {context!r}")
        # None checks no allowlist (the historical behaviour every oracle
        # caller relies on); 'stub' / 'x64' apply the C entry point's list.
        self.context = context
        self.code = code
        self.data = bytes(data)
        self.args = list(args or [])
        self.stack: list[int] = []
        self.ret_stack: list[int] = []
        self.locals = bytearray(DVM_LOCAL_SIZE)
        # Optional writable memory region: lets the x64-lifter oracle model real
        # process memory for lifted load/store. None (the default) preserves the
        # exact prior behaviour for every other caller.
        self.mem = bytearray(mem) if mem is not None else None
        self.mem_base = mem_base
        # Optional extra writable regions [(base, bytes), ...] beside `mem`
        # (the x64 oracle maps image pointer slots and heap data this way).
        self.regions = [
            (int(base), bytearray(blob)) for base, blob in (regions or ())
        ]
        self.pc = 0
        # `decoder`, when supplied, is a RollingDecoder-like object exposing
        # fetch(pc) -> (mnemonic, width, kind, operand, plain_bytes). When None
        # the interpreter decodes plaintext `code` directly.
        self.decoder = decoder
        self.trace: list[int] = []   # dispatched pc sequence (for diffing)
        # Optional model of the native x64 call-out (`call_import`). The C
        # interpreter calls real code; the reference VM delegates to this
        # callable(vm, target, return_va, window_qwords), which must apply the
        # same register/flag/argument-window contract (see lifter/oracle.py).
        # None (the default) keeps call_import unsupported here.
        self.callout = callout
        # The f64 opcodes compute under this MXCSR and accumulate its sticky
        # status flags. In the C interpreter it is the thread's real MXCSR,
        # not VM state; 0x1F80 is the Windows thread default.
        self.mxcsr = daedalus_fp.MXCSR_DEFAULT
        # Model of the host CPU's CPUID for the `cpuid` opcode:
        # callable(leaf, subleaf) -> (eax, ebx, ecx, edx). The C interpreter
        # executes the real instruction; None keeps `cpuid` unsupported here.
        self.cpuid = cpuid
        # Model of XGETBV for the `xgetbv` opcode: callable(xcr) -> 64-bit
        # XCR value (raise DaedalusError for an XCR the model faults on).
        self.xgetbv = xgetbv
        # Model of `bsr r32` for the `bsr32` opcode: callable(dst, src) ->
        # the 64-bit destination afterwards (the host decides src == 0).
        self.bsr32 = bsr32
        # Per-build operand wire masks (operand_masks.py). When the program
        # was assembled with masks= the interpreter XORs each inline operand
        # back off exactly once per consumption -- same rule as the C
        # dvm_dec_* helpers. None keeps the canonical unmasked wire format.
        self.masks = masks
        # Per-build operand-stack value encoding (value_masks.py, Decision 4
        # -- encoded guest values). When supplied, self.stack holds each
        # resident slot as rotl64(v, rot) ^ mask64, exactly like the C
        # interpreter under DVM_VMASK64/DVM_VROT: _push encodes, _pop
        # decodes, and the in-place opcodes below decode on read and
        # re-encode on write. None (the default) is the identity encoding of
        # a genuinely shuffle-off build. Externally visible results are
        # identical either way; the parameter exists so residency itself can
        # be observed.
        self.vmask = vmask
        if vmask is None:
            self._vrot, self._vmask64 = 0, 0
        else:
            self._vrot = int(vmask["rot"])
            self._vmask64 = int(vmask["mask64"]) & MASK64
            if not 1 <= self._vrot <= 63 or not self._vmask64:
                raise ValueError("value mask needs mask64 != 0 and rot 1..63")

    # ---- value residency encoding (dvm_venc/dvm_vdec in the C) -----------
    def _venc(self, v):
        v &= MASK64
        r = self._vrot
        return (((v << r) | (v >> (64 - r))) & MASK64) ^ self._vmask64

    def _vdec(self, slot):
        x = (slot ^ self._vmask64) & MASK64
        r = self._vrot
        return ((x >> r) | (x << (64 - r))) & MASK64

    # ---- stack helpers (fault on under/overflow, like the C) -------------
    def _push(self, v):
        if len(self.stack) >= DVM_STACK_SIZE:
            raise DaedalusError("stack overflow")
        self.stack.append(self._venc(v))

    def _pop(self):
        if not self.stack:
            raise DaedalusError("stack underflow")
        return self._vdec(self.stack.pop())

    def _mem_ref(self, addr, size):
        """Resolve a synthetic address to (buffer, index) or fault."""
        if _LOCAL_BASE <= addr < _LOCAL_BASE + DVM_LOCAL_SIZE:
            off = addr - _LOCAL_BASE
            if off + size > DVM_LOCAL_SIZE:
                raise DaedalusError("local OOB")
            return self.locals, off
        if _DATA_BASE <= addr < _DATA_BASE + len(self.data):
            off = addr - _DATA_BASE
            if off + size > len(self.data):
                raise DaedalusError("data OOB")
            return self.data, off
        if self.mem is not None and \
                self.mem_base <= addr < self.mem_base + len(self.mem):
            off = addr - self.mem_base
            if off + size > len(self.mem):
                raise DaedalusError("mem OOB")
            return self.mem, off
        for base, blob in self.regions:
            if base <= addr < base + len(blob):
                off = addr - base
                if off + size > len(blob):
                    raise DaedalusError("region OOB")
                return blob, off
        raise DaedalusError(f"unmodeled memory address 0x{addr:X}")

    def _fetch(self):
        if self.decoder is not None:
            return self.decoder.fetch(self.pc)
        for off, mnemonic, width, kind, operand in iter_instructions(
                self.code[self.pc:self.pc + MAX_INSTR_LEN]):
            plain = self.code[self.pc:self.pc + 1 + width]
            return mnemonic, width, kind, operand, plain
        raise DaedalusError("fetch past end")

    def run_status(self, max_steps=1_000_000):
        """Execute to halt and return what daedalus_vm_exec would: the HALT
        status, or DaedalusError for an operand outside 0..HALT_STATUS_MAX."""
        return halt_status(self.run(max_steps=max_steps))

    def run(self, max_steps=1_000_000):
        """Execute to halt; return the raw 64-bit HALT operand. Faults raise
        DaedalusError. The default budget is the C DVM_MAX_STEPS of the
        stub's own programs; max_steps=None runs unbounded, as the C does for
        lifted functions."""
        steps = 0
        while True:
            steps += 1
            if max_steps is not None and steps > max_steps:
                raise DaedalusError("step limit (possible infinite loop)")
            if self.pc >= len(self.code):
                raise DaedalusError("ran past code without halt")
            mnemonic, width, kind, operand, _plain = self._fetch()
            operand = decode_operand(kind, width, operand, self.masks)
            self.trace.append(self.pc)
            nxt = self.pc + 1 + width
            m = mnemonic
            if self.context is not None and not opcode_allowed(self.context, m):
                raise DaedalusError(
                    f"opcode '{m}' is not allowed in the {self.context} context")
            # C checks every branch/call target when the instruction runs,
            # taken or not (daedalus_vm.c DVM_JMP/JZ/JNZ/CALL).
            if m in _HAS_TARGET and operand >= len(self.code):
                raise DaedalusError(f"{m} target 0x{operand:X} out of range")

            if m == 'halt':
                return int(self._pop() & MASK64)
            elif m == 'nop':
                pass
            elif m in ('push_imm8', 'push_imm16', 'push_imm32', 'push_imm64'):
                self._push(operand)
            elif m == 'pop':
                self._pop()
            elif m == 'dup':
                v = self._pop(); self._push(v); self._push(v)
            elif m == 'swap':
                b = self._pop(); a = self._pop(); self._push(b); self._push(a)
            elif m in ('add', 'sub', 'xor', 'and', 'or', 'shl', 'shr', 'mul'):
                b = self._pop(); a = self._pop()
                if m == 'add': r = a + b
                elif m == 'sub': r = a - b
                elif m == 'xor': r = a ^ b
                elif m == 'and': r = a & b
                elif m == 'or': r = a | b
                elif m == 'shl': r = a << (b & 63)
                elif m == 'shr': r = a >> (b & 63)
                else: r = a * b
                self._push(r)
            elif m in ('div', 'mod'):
                b = self._pop(); a = self._pop()
                if b == 0:
                    raise DaedalusError("div/mod by zero")
                self._push(a // b if m == 'div' else a % b)
            elif m == 'neg':
                self._push((-self._pop()) & MASK64)
            elif m == 'not':
                self._push((~self._pop()) & MASK64)
            elif m in ('cmp_eq', 'cmp_lt', 'cmp_gt', 'cmp_ge', 'cmp_ne'):
                b = self._pop(); a = self._pop()
                if m == 'cmp_eq': r = a == b
                elif m == 'cmp_lt': r = a < b
                elif m == 'cmp_gt': r = a > b
                elif m == 'cmp_ge': r = a >= b
                else: r = a != b
                self._push(1 if r else 0)
            elif m in ('load8', 'load16', 'load32', 'load64'):
                size = {'load8': 1, 'load16': 2, 'load32': 4, 'load64': 8}[m]
                addr = self._pop()
                buf, idx = self._mem_ref(addr, size)
                self._push(int.from_bytes(buf[idx:idx + size], 'little'))
            elif m in ('store8', 'store16', 'store32', 'store64'):
                size = {'store8': 1, 'store16': 2, 'store32': 4, 'store64': 8}[m]
                val = self._pop(); addr = self._pop()
                buf, idx = self._mem_ref(addr, size)
                if not isinstance(buf, bytearray):
                    raise DaedalusError("store into read-only data")
                buf[idx:idx + size] = (val & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')
            elif m == 'store128':
                high = self._pop(); low = self._pop(); addr = self._pop()
                buf, idx = self._mem_ref(addr, 16)
                if not isinstance(buf, bytearray):
                    raise DaedalusError("store into read-only data")
                buf[idx:idx + 16] = (low.to_bytes(8, 'little') +
                                     high.to_bytes(8, 'little'))
            elif m == 'load128a':
                # Aligned form: inspect but do not pop the address until the
                # architectural load is known not to fault. On success the
                # address is replaced by the low lane and the high lane pushes.
                if not self.stack:
                    raise DaedalusError("stack underflow")
                if len(self.stack) >= DVM_STACK_SIZE:
                    raise DaedalusError("stack overflow")
                addr = self._vdec(self.stack[-1])
                if addr & 15:
                    raise DaedalusError("aligned 128-bit load is unaligned")
                buf, idx = self._mem_ref(addr, 16)
                low = int.from_bytes(buf[idx:idx + 8], 'little')
                high = int.from_bytes(buf[idx + 8:idx + 16], 'little')
                self.stack[-1] = self._venc(low)
                self.stack.append(self._venc(high))
            elif m == 'store128a':
                # Peek at addr/low/high so an alignment or memory fault leaves
                # both memory and the VM operand stack uncommitted.
                if len(self.stack) < 3:
                    raise DaedalusError("stack underflow")
                addr, low, high = (self._vdec(x) for x in self.stack[-3:])
                if addr & 15:
                    raise DaedalusError("aligned 128-bit store is unaligned")
                buf, idx = self._mem_ref(addr, 16)
                if not isinstance(buf, bytearray):
                    raise DaedalusError("store into read-only data")
                buf[idx:idx + 16] = (low.to_bytes(8, 'little') +
                                     high.to_bytes(8, 'little'))
                del self.stack[-3:]
            elif m in ('xadd8', 'xadd16', 'xadd32', 'xadd64',
                       'xchg8', 'xchg16', 'xchg32', 'xchg64'):
                # Atomic read-modify-write (mirror daedalus_vm.c DVM_XADD*/DVM_XCHG*):
                # pop val, pop addr, perform the RMW at the mnemonic width, push
                # the OLD zero-extended value. The interpreter is single-threaded,
                # so atomicity is trivially faithful. xadd wraps mod 2^(8*size).
                size = int(m[4:]) // 8
                val = self._pop(); addr = self._pop()
                buf, idx = self._mem_ref(addr, size)
                if not isinstance(buf, bytearray):
                    raise DaedalusError("atomic RMW into read-only data")
                mask = (1 << (8 * size)) - 1
                old = int.from_bytes(buf[idx:idx + size], 'little')
                if m.startswith('xadd'):
                    new = (old + (val & mask)) & mask
                else:
                    new = val & mask
                buf[idx:idx + size] = new.to_bytes(size, 'little')
                self._push(old)
            elif m in daedalus_fp.OPCODES:
                # SSE2 scalar double (mirror daedalus_vm.c DVM_F64*): operands
                # are inspected in place and replaced only once the operation
                # is known not to fault, so a fault commits nothing.
                needed = 2 if m in daedalus_fp.BINARY_OPCODES else 1
                if len(self.stack) < needed:
                    raise DaedalusError("stack underflow")
                b = self._vdec(self.stack[-1])
                a = self._vdec(self.stack[-2]) if needed == 2 else 0
                try:
                    value, self.mxcsr = daedalus_fp.execute(m, a, b, self.mxcsr)
                except daedalus_fp.FpUnmasked as exc:
                    raise DaedalusError(str(exc)) from exc
                del self.stack[-needed:]
                self.stack.append(self._venc(value))
            elif m in daedalus_intops.DIVIDE_OPCODES:
                # Mirror daedalus_vm.c DVM_UDIV128/DVM_SDIV128: operands are
                # inspected in place and replaced only on success.
                if len(self.stack) < 3:
                    raise DaedalusError("stack underflow")
                hi, lo, divisor = (self._vdec(x) for x in self.stack[-3:])
                try:
                    result = getattr(daedalus_intops, m)(hi, lo, divisor)
                except daedalus_intops.DivideByZero as exc:
                    raise DaedalusError(str(exc)) from exc
                self.stack[-3:] = [self._venc(x) for x in result]
            elif m == 'lzcnt64':
                self._push(daedalus_intops.lzcnt64(self._pop()))
            elif m in daedalus_intops.CMPXCHG_OPCODES:
                # Mirror daedalus_vm.c DVM_CMPXCHG*: the access (a locked
                # read-modify-write cycle even when the compare fails) happens
                # before the operand stack changes.
                size = daedalus_intops.CMPXCHG_OPCODES[m]
                if len(self.stack) < 3:
                    raise DaedalusError("stack underflow")
                addr, expected, new = (self._vdec(x) for x in self.stack[-3:])
                buf, idx = self._mem_ref(addr, size)
                if not isinstance(buf, bytearray):
                    raise DaedalusError("atomic RMW into read-only data")
                old, store = daedalus_intops.cmpxchg(
                    int.from_bytes(buf[idx:idx + size], 'little'),
                    expected, new, size)
                if store is not None:
                    buf[idx:idx + size] = store.to_bytes(size, 'little')
                del self.stack[-3:]
                self.stack.append(self._venc(old))
            elif m == 'cpuid':
                if self.cpuid is None:
                    raise NativeOpUnsupported(m)
                if len(self.stack) < 2 or len(self.stack) + 2 > DVM_STACK_SIZE:
                    raise DaedalusError("cpuid stack bounds")
                leaf, subleaf = (self._vdec(x) for x in self.stack[-2:])
                values = self.cpuid(leaf & 0xFFFFFFFF, subleaf & 0xFFFFFFFF)
                self.stack[-2:] = [self._venc(v & 0xFFFFFFFF) for v in values]
            elif m == 'xgetbv':
                if self.xgetbv is None:
                    raise NativeOpUnsupported(m)
                if len(self.stack) < 1 or len(self.stack) + 1 > DVM_STACK_SIZE:
                    raise DaedalusError("xgetbv stack bounds")
                value = self.xgetbv(
                    self._vdec(self.stack[-1]) & 0xFFFFFFFF) & MASK64
                self.stack[-1:] = [self._venc(value & 0xFFFFFFFF),
                                   self._venc(value >> 32)]
            elif m == 'bsr32':
                if self.bsr32 is None:
                    raise NativeOpUnsupported(m)
                if len(self.stack) < 2:
                    raise DaedalusError("stack underflow")
                dst, src = (self._vdec(x) for x in self.stack[-2:])
                del self.stack[-2:]
                self.stack.append(self._venc(self.bsr32(dst & MASK64, src & 0xFFFFFFFF)
                                             & MASK64))
            elif m in daedalus_intops.REP_STOS_OPCODES:
                # Mirror daedalus_vm.c DVM_REP_STOS*: the cells stay on the
                # stack until the last element is stored, and each element
                # commits the destination and count cells right after its
                # store, so a fault part-way leaves native-equivalent progress.
                size = daedalus_intops.REP_STOS_OPCODES[m]
                if len(self.stack) < 3:
                    raise DaedalusError("stack underflow")
                dest_cell, count_cell, value = (
                    self._vdec(x) for x in self.stack[-3:])
                pattern = (value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')
                dest_buf, dest_idx = self._mem_ref(dest_cell, 8)
                count_buf, count_idx = self._mem_ref(count_cell, 8)
                for cell in (dest_buf, count_buf):
                    if not isinstance(cell, bytearray):
                        raise DaedalusError("rep_stos cell is read-only")
                while True:
                    count = int.from_bytes(count_buf[count_idx:count_idx + 8], 'little')
                    if count == 0:
                        break
                    dest = int.from_bytes(dest_buf[dest_idx:dest_idx + 8], 'little')
                    buf, idx = self._mem_ref(dest, size)
                    if not isinstance(buf, bytearray):
                        raise DaedalusError("store into read-only data")
                    buf[idx:idx + size] = pattern
                    dest_buf[dest_idx:dest_idx + 8] = (
                        (dest + size) & MASK64).to_bytes(8, 'little')
                    count_buf[count_idx:count_idx + 8] = (
                        (count - 1) & MASK64).to_bytes(8, 'little')
                del self.stack[-3:]
            elif m == 'push_arg':
                if operand >= len(self.args):
                    raise DaedalusError("arg index OOB")
                self._push(self.args[operand])
            elif m == 'local_addr':
                if operand >= DVM_LOCAL_SIZE:
                    raise DaedalusError("local_addr OOB")
                self._push(_LOCAL_BASE + operand)
            elif m == 'data_addr':
                if operand >= len(self.data):
                    raise DaedalusError("data_addr OOB")
                self._push(_DATA_BASE + operand)
            elif m == 'rot3':
                # [c b a] top=a -> [a c b] top=b  (mirror daedalus_vm.c ROT3)
                a = self._pop(); b = self._pop(); c = self._pop()
                self._push(a); self._push(c); self._push(b)
            elif m == 'pick':
                n = operand
                if n >= len(self.stack):
                    raise DaedalusError("pick OOB")
                self._push(self._vdec(self.stack[len(self.stack) - 1 - n]))
            elif m == 'jmp':
                self.pc = operand
                continue
            elif m == 'jz':
                cond = self._pop()
                self.pc = operand if cond == 0 else nxt
                continue
            elif m == 'jnz':
                cond = self._pop()
                self.pc = operand if cond != 0 else nxt
                continue
            elif m == 'call':
                if len(self.ret_stack) >= DVM_RET_STACK_SIZE:
                    raise DaedalusError("ret stack overflow")
                self.ret_stack.append(nxt)
                self.pc = operand
                continue
            elif m == 'ret':
                if not self.ret_stack:
                    raise DaedalusError("ret stack underflow")
                self.pc = self.ret_stack.pop()
                continue
            elif m == 'call_import':
                # Mirrors daedalus_vm.c DVM_CALL_IMPORT: operand = argument
                # window in qwords (4..512); pops return VA (TOS) then target.
                if self.callout is None:
                    raise NativeOpUnsupported(m)
                if not 4 <= operand <= 512:
                    raise DaedalusError("call_import window out of range")
                return_va = self._pop()
                target = self._pop()
                if target == 0:
                    raise DaedalusError("call_import null target")
                self.callout(self, target, return_va, operand)
            elif m.startswith('n_'):
                raise NativeOpUnsupported(m)
            else:
                raise DaedalusError(f"unhandled opcode '{m}'")

            self.pc = nxt


def run_plaintext(blob: bytes, args=None):
    """Assemble-then-run convenience: split a [u16 ds][data][code] blob and
    interpret it in plaintext. Returns (halt_value, trace)."""
    ds = struct.unpack_from('<H', blob, 0)[0]
    data = blob[2:2 + ds]
    code = blob[2 + ds:]
    vm = RefVM(code, data, args)
    val = vm.run()
    return val, vm.trace
