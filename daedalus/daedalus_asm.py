#!/usr/bin/env python3
"""
daedalus_asm.py -- Two-pass assembler for the Daedalus VM bytecode ISA.

Input:  .vasm text file
Output: binary blob [u16_LE data_size][data_bytes][code_bytes]
        or C header array (--format header)

Usage:
    python daedalus_asm.py input.vasm -o out.bin
    python daedalus_asm.py input.vasm --format header -o out.h
    python daedalus_asm.py input.vasm --format header --name DVM_PROG_FOO
"""

import argparse
import os
import re
import struct
import sys

# ---------------------------------------------------------------------------
# Opcode table: mnemonic -> (opcode_byte, operand_width, operand_kind)
#   operand_kind: 'none' | 'imm' | 'label'
# ---------------------------------------------------------------------------
OPCODES = {
    # -- stack manipulation --
    'halt':           (0x00, 0, 'none'),
    'nop':            (0x01, 0, 'none'),
    'push_imm8':      (0x02, 1, 'imm'),
    'push_imm32':     (0x03, 4, 'imm'),
    'push_imm64':     (0x04, 8, 'imm'),
    'pop':            (0x05, 0, 'none'),
    'dup':            (0x06, 0, 'none'),
    'swap':           (0x07, 0, 'none'),
    # -- arithmetic --
    'add':            (0x08, 0, 'none'),
    'sub':            (0x09, 0, 'none'),
    'xor':            (0x0A, 0, 'none'),
    'and':            (0x0B, 0, 'none'),
    'or':             (0x0C, 0, 'none'),
    'shl':            (0x0D, 0, 'none'),
    'shr':            (0x0E, 0, 'none'),
    'mul':            (0x0F, 0, 'none'),
    # -- memory --
    'load8':          (0x10, 0, 'none'),
    'load32':         (0x11, 0, 'none'),
    'load64':         (0x12, 0, 'none'),
    'store8':         (0x13, 0, 'none'),
    'store32':        (0x14, 0, 'none'),
    'store64':        (0x15, 0, 'none'),
    # -- comparison --
    'cmp_eq':         (0x16, 0, 'none'),
    'cmp_lt':         (0x17, 0, 'none'),
    # -- control flow --
    'jmp':            (0x18, 4, 'label'),
    'jz':             (0x19, 4, 'label'),
    'jnz':            (0x1A, 4, 'label'),
    'call':           (0x1B, 4, 'label'),
    # -- data access --
    'push_arg':       (0x1C, 1, 'imm'),
    'local_addr':     (0x1D, 2, 'imm'),
    'data_addr':      (0x1E, 2, 'imm'),
    # -- return --
    'ret':            (0x1F, 0, 'none'),
    # -- native ops (0 inline operands) --
    'n_sha256':       (0x20, 0, 'none'),
    'n_hkdf':         (0x21, 0, 'none'),
    'n_xor_buf':      (0x22, 0, 'none'),
    'n_getenv':       (0x23, 0, 'none'),
    'n_setenv_null':  (0x24, 0, 'none'),
    'n_hex_decode':   (0x25, 0, 'none'),
    'n_zero_mem':     (0x26, 0, 'none'),
    'n_scatter_init': (0x27, 0, 'none'),
    'n_copy_mem':     (0x28, 0, 'none'),
    'n_xor_repeat':   (0x29, 0, 'none'),
    'n_xor_const':    (0x2A, 0, 'none'),
    'n_call_ptr':     (0x2B, 0, 'none'),
    # -- v2 arithmetic --
    'div':            (0x2C, 0, 'none'),
    'mod':            (0x2D, 0, 'none'),
    'neg':            (0x2E, 0, 'none'),
    'not':            (0x2F, 0, 'none'),
    # -- v2 comparison --
    'cmp_gt':         (0x30, 0, 'none'),
    'cmp_ge':         (0x31, 0, 'none'),
    'cmp_ne':         (0x32, 0, 'none'),
    # -- v2 data/stack --
    'push_imm16':     (0x33, 2, 'imm'),
    'load16':         (0x34, 0, 'none'),
    'store16':        (0x35, 0, 'none'),
    'rot3':           (0x36, 0, 'none'),
    'pick':           (0x37, 1, 'imm'),
    'store128':       (0x38, 0, 'none'),
    'load128a':       (0x39, 0, 'none'),
    'store128a':      (0x3A, 0, 'none'),
    # -- tier-2 exception/unwind opcodes (reserved; P0 scaffolding only) --
    # Space 0xA0-0xA9 reserved per lifter/EXCEPTION_FRAME_DESIGN.md SS8 (P0
    # rollout gate). The spec names 0x90-0x99 as an example range, but that
    # collides with shuffle_opcodes.py's DECOY_CANONICAL_BASE (0x80) + 17
    # decoy slots (0x80..0x90 inclusive) -- 0x90 is a decoy canonical ID in
    # that per-build obfuscation layer, so a real opcode can never use it.
    # 0xA0-0xA9 is the next free range (clear of 0x00-0x3A real opcodes,
    # 0x80-0x90 decoys, and 0xFF trap). See shuffle_opcodes.py's
    # CANONICAL_OPCODES, which mirrors this same range. No interpreter logic
    # lands in this pass -- see lifter/exception_frame.py for the
    # dispatch-table stub that raises NotImplementedError until a later
    # agent implements Tier 2 (SS3.2/SS4).
    'fault_raise':            (0xA0, 4, 'imm'),    # SS3.2 opcode table row 1
    'fault_raise_record':     (0xA1, 2, 'imm'),    # SS3.2 opcode table row 2
    'fault_begin_try':        (0xA2, 2, 'imm'),    # SS3.2 opcode table row 3
    'fault_end_try':          (0xA3, 2, 'imm'),    # SS3.2 opcode table row 4
    'fault_handler_dispatch': (0xA4, 2, 'imm'),    # SS3.2 opcode table row 5
    'fault_continue':         (0xA5, 0, 'none'),   # SS3.2 opcode table row 6
    'fault_rethrow':          (0xA6, 0, 'none'),   # SS3.2 opcode table row 7
    'cleanup_push':           (0xA7, 2, 'imm'),    # SS3.2 opcode table row 8 (P1+P2)
    'cleanup_pop':            (0xA8, 0, 'none'),   # SS3.2 opcode table row 9 (P1+P2)
    'cleanup_pop_quiet':      (0xA9, 0, 'none'),   # SS3.2 opcode table row 10 (P1+P2)
    # -- indirect-call / IAT opcodes (reserved; P0 scaffolding only) --
    # Space 0xB0-0xB1 reserved per lifter/INDIRECT_CALL_RIP_DISP_DESIGN.md
    # SS3.2 (P0 rollout gate). The spec names 0x2B/0x2C as the example pair,
    # but 0x2B is already defined (n_call_ptr, operand kind 'none') and 0x2C
    # is already defined (div) -- both have operand shapes incompatible with
    # the required u16 import_index. Repurposing them would break the
    # existing wire-format round-trip. 0xB0-0xB1 is the next free range above
    # the 0xA0-0xA9 exception block (lifter/EXCEPTION_FRAME_DESIGN.md SS8),
    # clear of 0x00-0x3A real opcodes, 0x80-0x90 decoys, and 0xFF trap.
    # No interpreter logic lands in this pass -- see lifter/import_dispatch.py
    # for the Python dispatch stub that raises NotImplementedError until a
    # later agent implements P1 (SS3.1-SS3.5).
    'call_import':            (0xB0, 2, 'imm'),    # SS3.2 call via resolved IAT slot
    'jmp_import':             (0xB1, 2, 'imm'),    # SS3.2 tail-call via resolved IAT slot
    # -- atomic read-modify-write opcodes --
    # 0xB2-0xB9 continues the carve-block precedent of 0xB0-0xB1: the next free
    # range, clear of 0x00-0x3A real opcodes, 0x80-0x90 decoys, and 0xFF trap.
    # The contiguous base ISA (0x00..0x3A, pinned by tests/test_daedalus_fetch_length.py)
    # is untouched. These ARE dispatched (unlike the reserved blocks above):
    # pop val, pop addr; xadd*w does *addr += val atomically at width w and
    # pushes the OLD zero-extended value; xchg*w swaps and pushes the OLD value.
    # They are the VM backend for LOCK-prefixed x64 RMW forms and memory XCHG
    # lifted by lifter/x64_lifter.py.
    'xadd8':                  (0xB2, 0, 'none'),   # atomic += on uint8_t, push old
    'xadd16':                 (0xB3, 0, 'none'),   # atomic += on uint16_t, push old
    'xadd32':                 (0xB4, 0, 'none'),   # atomic += on uint32_t, push old
    'xadd64':                 (0xB5, 0, 'none'),   # atomic += on uint64_t, push old
    'xchg8':                  (0xB6, 0, 'none'),   # atomic swap on uint8_t, push old
    'xchg16':                 (0xB7, 0, 'none'),   # atomic swap on uint16_t, push old
    'xchg32':                 (0xB8, 0, 'none'),   # atomic swap on uint32_t, push old
    'xchg64':                 (0xB9, 0, 'none'),   # atomic swap on uint64_t, push old
    # -- SSE2 scalar-double opcodes --
    # 0xC0-0xCD, the next free block (clear of 0x00-0x3A, the 0x80-0x90
    # decoys, 0xA0-0xA9, 0xB0-0xB9 and the 0xFF trap). Operands and results
    # are 64-bit patterns on the operand stack, in x86 operand order: the
    # deeper one is the instruction's destination, the top one its source.
    # The interpreter executes the host CPU's own instruction under the
    # thread's live MXCSR (stub/src/daedalus_fp64.asm), so rounding, DAZ/FTZ,
    # NaN selection and the sticky status flags are the CPU's;
    # daedalus_fp.py is the reference VM's exact model of the same thing.
    # An operation that raises an unmasked SSE exception faults before
    # anything is popped.
    'f64add':                 (0xC0, 0, 'none'),   # pop b, a; push a + b (addsd)
    'f64sub':                 (0xC1, 0, 'none'),   # pop b, a; push a - b (subsd)
    'f64mul':                 (0xC2, 0, 'none'),   # pop b, a; push a * b (mulsd)
    'f64div':                 (0xC3, 0, 'none'),   # pop b, a; push a / b (divsd)
    'f64max':                 (0xC4, 0, 'none'),   # pop b, a; push MAXSD(a, b)
    'f64min':                 (0xC5, 0, 'none'),   # pop b, a; push MINSD(a, b)
    'f64sqrt':                (0xC6, 0, 'none'),   # pop b; push sqrt(b) (sqrtsd)
    'f64comi':                (0xC7, 0, 'none'),   # pop b, a; push CF|PF<<2|ZF<<6 (comisd)
    'f64ucomi':               (0xC8, 0, 'none'),   # pop b, a; push CF|PF<<2|ZF<<6 (ucomisd)
    'i64tof64':               (0xC9, 0, 'none'),   # pop int64; push double (cvtsi2sd r64)
    'f64toi32t':              (0xCA, 0, 'none'),   # pop double; push u32 (cvttsd2si r32)
    'f64toi64t':              (0xCB, 0, 'none'),   # pop double; push int64 (cvttsd2si r64)
    'f32tof64':               (0xCC, 0, 'none'),   # pop f32 (low dword); push double (cvtss2sd)
    'f64tof32':               (0xCD, 0, 'none'),   # pop double; push f32 zero-extended (cvtsd2ss)
    # -- integer opcodes for x64 instructions with no short bytecode form --
    # 0xD0-0xDD, the next free block (clear of every block above, the
    # 0x80-0x90 decoys and the 0xFF trap). Zero inline operands each.
    # Exact semantics: daedalus_intops.py (reference VM) and daedalus_vm.c.
    #   udiv128/sdiv128: [hi, lo, divisor] -> [quotient, remainder, ok]; the
    #     128/64 division of 64-bit DIV/IDIV. ok = 0 when the quotient does not
    #     fit (quotient and remainder are then 0). A zero divisor faults the VM:
    #     the lifter raises the guest #DE before it can get here.
    #   lzcnt64: [x] -> [leading zero count of x, 64 for 0].
    #   cmpxchg{w}: [addr, expected, new] -> [old]; one bus-locked compare and
    #     exchange at width w (the memory is written only when old == expected,
    #     but the locked cycle always runs). A faulting access commits nothing.
    #   cpuid: [leaf, subleaf] -> [eax, ebx, ecx, edx] of the host CPU.
    #   rep_stos{w}: [dest_cell, count_cell, value] -> []; `rep stos` with DF=0
    #     over two 64-bit cells (the guest RDI and RCX locals), each updated
    #     after every element so a fault sees the progress the CPU would show.
    #   xgetbv: [xcr] -> [eax, edx] of the host's XGETBV (which can #GP/#UD).
    #   bsr32: [dst, src] -> [the host's `bsr r32, r32` with the destination
    #     register holding dst first]: for src != 0 the zero-extended index
    #     of its highest set bit; for src == 0 whatever this CPU leaves (the
    #     vendors differ on the upper half), so it is the host's own result.
    'udiv128':                (0xD0, 0, 'none'),   # pop d, lo, hi; push q, r, ok (div r/m64)
    'sdiv128':                (0xD1, 0, 'none'),   # pop d, lo, hi; push q, r, ok (idiv r/m64)
    'lzcnt64':                (0xD2, 0, 'none'),   # pop x; push lzcnt(x)
    'cmpxchg8':               (0xD3, 0, 'none'),   # pop new, exp, addr; lock cmpxchg u8, push old
    'cmpxchg16':              (0xD4, 0, 'none'),   # pop new, exp, addr; lock cmpxchg u16, push old
    'cmpxchg32':              (0xD5, 0, 'none'),   # pop new, exp, addr; lock cmpxchg u32, push old
    'cmpxchg64':              (0xD6, 0, 'none'),   # pop new, exp, addr; lock cmpxchg u64, push old
    'cpuid':                  (0xD7, 0, 'none'),   # pop subleaf, leaf; push eax, ebx, ecx, edx
    'rep_stos8':              (0xD8, 0, 'none'),   # pop value, count_cell, dest_cell; rep stosb
    'rep_stos16':             (0xD9, 0, 'none'),   # pop value, count_cell, dest_cell; rep stosw
    'rep_stos32':             (0xDA, 0, 'none'),   # pop value, count_cell, dest_cell; rep stosd
    'rep_stos64':             (0xDB, 0, 'none'),   # pop value, count_cell, dest_cell; rep stosq
    'xgetbv':                 (0xDC, 0, 'none'),   # pop xcr; push eax, edx
    'bsr32':                  (0xDD, 0, 'none'),   # pop src, dst; push host bsr r32 result
}


def _parse_int(s):
    """Parse a decimal or hex integer string."""
    s = s.strip()
    if s.startswith('0x') or s.startswith('0X'):
        return int(s, 16)
    return int(s)


def _resolve_value(tok, constants, ln):
    """A named constant or an integer literal, with a line-numbered error."""
    if tok in constants:
        return constants[tok]
    try:
        return _parse_int(tok)
    except ValueError:
        raise SyntaxError(
            f"line {ln}: unknown constant or invalid integer {tok!r}") from None


def _fit_imm(val, nbytes, ln, what):
    """Reject a value the encoder would otherwise truncate silently.

    Accepts anything representable in ``nbytes`` bytes as either signed or
    unsigned, so -1 and 0xFF both fit in one byte; anything else is an error."""
    bits = 8 * nbytes
    if not -(1 << (bits - 1)) <= val <= (1 << bits) - 1:
        raise SyntaxError(
            f"line {ln}: {what} value {val} does not fit in {bits} bits")
    return val


def _encode_operand(kind, width, value, masks):
    """Wire-format operand encode: xor with the per-build mask (bijective
    per width). ``masks`` is the operand_masks.py dict
    ({'label32','imm8','imm16','imm32','imm64'}); None is the identity
    (unmasked canonical) encoding."""
    if masks is None:
        return value
    if kind == 'label':
        mask = masks['label32']
    else:
        mask = masks[{1: 'imm8', 2: 'imm16', 4: 'imm32', 8: 'imm64'}[width]]
    return (value ^ mask) & ((1 << (width * 8)) - 1)


def assemble(source, opcodes=None, masks=None):
    """
    Two-pass assembly of Daedalus .vasm source.

    Returns bytes: [u16_LE data_size][data_bytes][code_bytes]. ``opcodes`` may
    supply an immutable per-build mnemonic mapping; the module canonical table
    is only the backward-compatible default and is never mutated here.
    ``masks`` may supply the per-build operand wire masks
    (daedalus.operand_masks.derive_operand_masks); None keeps the unmasked
    canonical operand encoding.
    """
    return assemble_with_labels(source, opcodes=opcodes, masks=masks)[0]


def assemble_with_labels(source, opcodes=None, masks=None):
    """
    Two-pass assembly of Daedalus .vasm source, plus the code label offsets.

    Returns ``(blob, leaders)``: ``blob`` is the same
    [u16_LE data_size][data_bytes][code_bytes] output ``assemble`` produces,
    and ``leaders`` is ``sorted({0} | code-label offsets)`` -- the basic-block
    leader set ``packer.bytecode_pages.seal_program_blocks`` consumes (code
    offsets, not blob offsets). ``masks`` is the operand wire-mask table;
    None emits unmasked operands.
    """
    opcode_table = OPCODES if opcodes is None else opcodes
    lines = source.split('\n')
    constants = {}
    data_bytes = bytearray()

    # Code items: interleaved labels and instructions.
    # ('label', name, line_no) | ('inst', mnemonic, operand_str|None, line_no)
    code_items = []

    section = None  # None | 'data' | 'code'

    # ---- Lexing / parsing ------------------------------------------------
    for idx, raw in enumerate(lines):
        ln = idx + 1
        line = raw.split(';')[0].strip()
        if not line:
            continue

        # .const NAME value
        if line.startswith('.const '):
            parts = line.split(None, 2)
            if len(parts) < 3:
                raise SyntaxError(f"line {ln}: malformed .const directive")
            constants[parts[1]] = _parse_int(parts[2])
            continue

        # Section switches
        if line == '.data':
            section = 'data'
            continue
        if line == '.code':
            section = 'code'
            continue

        # ---- .data section -----------------------------------------------
        if section == 'data':
            m = re.match(r'^(\w+)\s*:\s*(.*)', line)
            if m:
                rest = m.group(2).strip()
                if not rest:
                    continue
                line = rest
            if line.lower().startswith('db ') or line.lower().startswith('db\t'):
                for tok in line[3:].split(','):
                    tok = tok.strip()
                    if tok:
                        data_bytes.append(
                            _fit_imm(_resolve_value(tok, {}, ln), 1, ln, 'db') & 0xFF)
            else:
                raise SyntaxError(f"line {ln}: unexpected in .data: {line}")
            continue

        # ---- .code section -----------------------------------------------
        if section == 'code':
            # Label (possibly followed by an instruction on the same line)
            m = re.match(r'^(\w+)\s*:\s*(.*)', line)
            if m:
                code_items.append(('label', m.group(1), ln))
                rest = m.group(2).strip()
                if not rest:
                    continue
                line = rest

            parts = line.split(None, 1)
            mnemonic = parts[0].lower()
            operand = parts[1].strip() if len(parts) > 1 else None

            if mnemonic not in opcode_table:
                raise SyntaxError(f"line {ln}: unknown opcode '{mnemonic}'")

            code_items.append(('inst', mnemonic, operand, ln))
            continue

        raise SyntaxError(f"line {ln}: content outside .data/.code section")

    # ---- Pass 1: compute label -> code byte offset -----------------------
    code_labels = {}
    offset = 0
    for item in code_items:
        if item[0] == 'label':
            name = item[1]
            if name in code_labels:
                raise SyntaxError(f"line {item[2]}: duplicate label '{name}'")
            code_labels[name] = offset
        else:
            _, mnemonic, _, _ = item
            _, width, _ = opcode_table[mnemonic]
            offset += 1 + width

    # ---- Pass 2: emit code bytes -----------------------------------------
    code = bytearray()
    for item in code_items:
        if item[0] == 'label':
            continue

        _, mnemonic, operand_str, ln = item
        opcode, width, kind = opcode_table[mnemonic]

        code.append(opcode)

        if kind == 'none':
            if operand_str is not None:
                raise SyntaxError(f"line {ln}: {mnemonic} takes no operand")

        elif kind == 'imm':
            if operand_str is None:
                raise SyntaxError(f"line {ln}: {mnemonic} requires an operand")
            val = _fit_imm(_resolve_value(operand_str, constants, ln), width, ln, mnemonic)
            val = _encode_operand(kind, width, val, masks)
            if width == 1:
                code.append(val & 0xFF)
            elif width == 2:
                code.extend(struct.pack('<H', val & 0xFFFF))
            elif width == 4:
                code.extend(struct.pack('<I', val & 0xFFFFFFFF))
            elif width == 8:
                code.extend(struct.pack('<Q', val & 0xFFFFFFFFFFFFFFFF))

        elif kind == 'label':
            if operand_str is None:
                raise SyntaxError(f"line {ln}: {mnemonic} requires a label")
            if operand_str not in code_labels:
                raise SyntaxError(f"line {ln}: undefined label '{operand_str}'")
            code.extend(struct.pack(
                '<I', _encode_operand(kind, 4, code_labels[operand_str], masks)))

    # ---- Build blob: [u16_LE data_size][data][code] ----------------------
    ds = len(data_bytes)
    if ds > 0xFFFF:
        raise ValueError(f"data section too large: {ds} bytes")

    blob = bytearray()
    blob.extend(struct.pack('<H', ds))
    blob.extend(data_bytes)
    blob.extend(code)
    leaders = sorted({0} | set(code_labels.values()))
    return bytes(blob), leaders


def _format_header(blob, name, opcodes=None):
    """Render blob as a C static-const uint8_t array."""
    opcode_table = OPCODES if opcodes is None else opcodes
    # Reverse-lookup table: opcode_byte -> operand width
    op_width = {}
    for _, (opc, w, _) in opcode_table.items():
        op_width[opc] = w

    ds = struct.unpack_from('<H', blob, 0)[0]
    out = []
    out.append(f'static const uint8_t {name}[] = {{')
    out.append(f'    /* header: data_size = {ds} (u16 LE) */')
    out.append(f'    0x{blob[0]:02X}, 0x{blob[1]:02X},')

    if ds > 0:
        out.append(f'    /* data[0..{ds - 1}] */')
        out.append('    ' + ', '.join(f'0x{b:02X}' for b in blob[2:2 + ds]) + ',')

    code_start = 2 + ds
    out.append('    /* code */')
    i = code_start
    code_off = 0
    while i < len(blob):
        opc = blob[i]
        w = op_width.get(opc, 0)
        end = i + 1 + w
        hex_frag = ', '.join(f'0x{blob[j]:02X}' for j in range(i, min(end, len(blob))))
        trail = ',' if end < len(blob) else ','
        out.append(f'    /* 0x{code_off:02X} */ {hex_frag}{trail}')
        code_off += 1 + w
        i = end

    out.append('};')
    out.append(f'static const uint32_t {name}_SIZE = sizeof({name});')
    return '\n'.join(out) + '\n'


def _load_shuffled_opcodes(path):
    """Load a shuffled opcode map generated by shuffle_opcodes.py."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('_shuffled', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.SHUFFLED_OPCODES


def main():
    ap = argparse.ArgumentParser(description='Daedalus VM assembler')
    ap.add_argument('input', help='Input .vasm file')
    ap.add_argument('--format', choices=['bin', 'header'], default='bin',
                    help='Output format (default: bin)')
    ap.add_argument('--output', '-o', help='Output file path')
    ap.add_argument('--name', default=None,
                    help='C array name for --format header')
    ap.add_argument('--shuffled-map', default=None,
                    help='Path to daedalus_opcodes_shuffled.py for per-build opcode randomization')
    args = ap.parse_args()

    opcode_table = (
        _load_shuffled_opcodes(args.shuffled_map)
        if args.shuffled_map
        else OPCODES
    )

    with open(args.input, 'r') as f:
        source = f.read()

    blob = assemble(source, opcodes=opcode_table)

    if args.format == 'bin':
        if args.output:
            with open(args.output, 'wb') as f:
                f.write(blob)
        else:
            sys.stdout.buffer.write(blob)
    else:
        name = args.name
        if name is None:
            base = os.path.splitext(os.path.basename(args.input))[0].upper()
            name = 'DVM_PROG_' + base
        text = _format_header(blob, name, opcodes=opcode_table)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(text)
        else:
            sys.stdout.write(text)


if __name__ == '__main__':
    main()
