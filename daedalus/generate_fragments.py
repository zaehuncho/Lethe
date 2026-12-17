#!/usr/bin/env python3
"""
generate_fragments.py -- emit daedalus_fragments.asm at build time.

The Daedalus VM's threaded-dispatch spine (docs/VM_REDESIGN.md, Decision 3)
replaces the central dvm_run loop for flat stub-context programs and
block-envelope x64-context runs: one MASM fragment per canonical opcode per
family, each calling its C semantic (the extracted dvm_op_* handlers of
daedalus_vm_ops.h) and then doing the decode-and-transfer inline, jumping --
never calling -- to the next fragment.

Stage 3 permutes each family's fragment order and separates neighbouring
fragments with 0..15 bytes of seeded faulting filler. The .asm is
self-contained: it carries the per-build DVM_OPCODE_UNMAP table, the
canonical DVM_FETCH_LEN table, and the two 256-entry fragment tables
(DVM_SPINE_TABLE_STUB / DVM_SPINE_TABLE_X64) whose entries ARE the
per-context opcode allowlist -- illegal opcodes point at the shared fault
fragment, decoys at a no-op fragment.

Two modes, matched to the bytecode the interpreter is built for:

    python generate_fragments.py \\
        --shuffled-map daedalus_opcodes_shuffled.py \\
        --output daedalus_fragments.asm        # production stub build

    python generate_fragments.py \\
        --canonical \\
        --output daedalus_fragments.asm        # canonical-map test harnesses

In canonical mode the unmap is the identity and decoy canonical IDs fault,
exactly as a non-DVM_SHUFFLED interpreter's dispatch does.
"""
from __future__ import annotations

import argparse
import importlib.util
import random
import sys
from pathlib import Path

try:
    from daedalus import metamorph_seed, operand_masks, value_masks, vm_layout
except ImportError:  # direct script invocation puts daedalus/ on sys.path
    import metamorph_seed  # type: ignore[no-redef]
    import operand_masks  # type: ignore[no-redef]
    import value_masks  # type: ignore[no-redef]
    import vm_layout  # type: ignore[no-redef]

DVM_MAX_STEPS = 0xF4240          # 1_000_000, daedalus_vm.h
DVM_DECOY_FIRST = 0x80           # DVM_DECOY_CANONICAL_FIRST
DVM_DECOY_LAST = 0x90            # DVM_DECOY_CANONICAL_LAST
DVM_JMP_IMPORT = 0xB1            # reserved, never dispatched
TIER2_FIRST = 0xA0               # DVM_FAULT_RAISE ..
TIER2_LAST = 0xA9                # .. DVM_CLEANUP_POP_QUIET (x64 context only)

# Canonical-map harnesses have no generated shuffle module to carry
# BUILD_SEED. A fixed master keeps their layout seeded and reproducible while
# remaining domain-separated from production layout material.
_CANONICAL_LAYOUT_MASTER = vm_layout.CANONICAL_LAYOUT_MASTER
_PADDING_MAX = 15


def _layout_rng(master: object, purpose: str) -> random.Random:
    """A deterministic RNG for one layout decision class."""
    subseed = metamorph_seed.MetamorphSeed(master).subseed(
        f"{metamorph_seed.DOMAIN_FRAGMENT_LAYOUT}/{purpose}")
    return random.Random(int.from_bytes(subseed, "big"))


def _padding(rng: random.Random) -> list[str]:
    """0..15 bytes of filler that faults if control ever reaches a gap."""
    count = rng.randrange(_PADDING_MAX + 1)
    if count == 0:
        return []
    if rng.randrange(2) == 0:
        values = [0xCC] * count                    # int3
    else:
        values = [0x0F, 0x0B] * (count // 2)       # ud2
        if count & 1:
            values.append(0xCC)
    row = ",".join(f"0{byte:02X}h" for byte in values)
    return [f"    db      {row}"]


def _emit_family(fragments: list[tuple[list[str], bool]],
                 rng: random.Random) -> list[str]:
    """One independently permuted family, padded between real fragments."""
    out: list[str] = []
    for index, (fragment, conditional) in enumerate(fragments):
        if conditional:
            out.append("IFDEF DVM_TIER2_FAULT_OPS")
        out += fragment
        if index + 1 < len(fragments):
            out += _padding(rng)
        if conditional:
            out.append("ENDIF")
        out.append("")
    return out

# Canonical IDs that carry a dvm_op_* semantic outside DVM_TIER2_FAULT_OPS:
# every CANONICAL_OPCODES entry except the reserved tier-2 block and
# jmp_import (reserved, no handler). Filled in main() once the canonical
# table is loaded.


def _load_daedalus(daedalus_dir: Path):
    """Import shuffle_opcodes + daedalus_asm from the sibling dir."""
    if str(daedalus_dir) not in sys.path:
        sys.path.insert(0, str(daedalus_dir))
    import daedalus_asm  # type: ignore
    import shuffle_opcodes  # type: ignore
    return daedalus_asm, shuffle_opcodes


def _load_shuffled_map(path: Path):
    spec = importlib.util.spec_from_file_location("_dvm_shuffled", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _allowed(context: str, canonical: int) -> bool:
    """Mirror of dvm_opcode_allowed (daedalus_vm.c), minus the decoy range,
    which is handled separately because decoys dispatch only under
    DVM_SHUFFLED."""
    if canonical <= 0x1F:                     # 0x00..0x1F core ISA
        return True
    if context == "stub":                     # natives + v2 ops
        return canonical <= 0x37              # DVM_PICK
    return ((0x2C <= canonical <= 0x3A)       # DVM_DIV .. DVM_STORE128A
            or canonical == 0xB0              # DVM_CALL_IMPORT
            or (0xB2 <= canonical <= 0xB9)    # DVM_XADD8 .. DVM_XCHG64
            or (0xC0 <= canonical <= 0xCD)    # DVM_F64ADD .. DVM_F64TOF32
            or (0xD0 <= canonical <= 0xDD))   # DVM_UDIV128 .. DVM_BSR32


def _table_target(family: str, canonical: int, name_by_canonical: dict,
                  tier2: bool, shuffled: bool) -> str:
    """The fragment a table slot points at (the allowlist IS the table)."""
    if DVM_DECOY_FIRST <= canonical <= DVM_DECOY_LAST:
        return f"dvm_frag_{family}_DECOY" if shuffled else "dvm_frag_fault"
    if TIER2_FIRST <= canonical <= TIER2_LAST:
        return "dvm_frag_fault" if not tier2 else \
            f"dvm_frag_{family}_{name_by_canonical[canonical].upper()}"
    name = name_by_canonical.get(canonical)
    if name is None or not _allowed(family, canonical):
        return "dvm_frag_fault"
    return f"dvm_frag_{family}_{name.upper()}"


def _tail(family: str, name: str, *, result_check: bool) -> list[str]:
    """The dispatch tail appended to a fragment (see VM_REDESIGN.md addendum
    2): family watchdog for stub, bounds check, unmap, length validate,
    threaded jmp. The semantic owns pc -- the tail never writes it."""
    frag = f"dvm_frag_{family}_{name}"
    lines = []
    if result_check:
        lines += [
            "    test    eax, eax",
            "    js      dvm_frag_fault",
            "    jnz     dvm_frag_halt",
        ]
    if family == "stub":
        lines += [
            "    inc     r12d                        ; dispatch watchdog",
            "    cmp     r12d, r13d",
            "    ja      dvm_frag_fault",
        ]
    lines += [
        f"{frag}_retry:",
        "    mov     eax, [rbx + VM_PC]",
        "    cmp     eax, [rbx + VM_SPINE_BASE]",
        f"    jb      {frag}_stepin",
        "    cmp     eax, [rbx + VM_SPINE_END]",
        f"    jae     {frag}_stepin",
        "    mov     rcx, [rbx + VM_SPINE_WINDOW]",
        "    mov     edx, eax",
        "    sub     edx, [rbx + VM_SPINE_BASE]",
        "    lea     rsi, [rcx + rdx]               ; ip for the next semantic",
        "    movzx   r8d, byte ptr [rcx + rdx]       ; wire opcode byte",
        "    lea     r11, DVM_OPCODE_UNMAP",
        "    movzx   r8d, byte ptr [r11 + r8]        ; canonical opcode",
        "    lea     r11, DVM_FETCH_LEN",
        "    movzx   r9d, byte ptr [r11 + r8]        ; instruction length",
        "    lea     r10, [rax + r9]                 ; 64-bit: pc + len",
        "    mov     r11d, [rbx + VM_SPINE_END]",
        "    cmp     r10, r11",
        "    ja      dvm_frag_fault                  ; spans the resident edge",
        "    mov     r11, [rbx + VM_SPINE_TABLE]",
        "    jmp     qword ptr [r11 + r8*8]          ; threaded -- never call",
        f"{frag}_stepin:",
        "    mov     rcx, rbx",
        "    call    dvm_spine_step_in               ; per-block slow path",
        "    test    eax, eax",
        "    jnz     dvm_frag_fault",
        f"    jmp     {frag}_retry                    ; residency holds; restart",
    ]
    return lines


def _fragment(family: str, name: str) -> list[str]:
    """One fragment: endbr64 + semantic call + inline tail. HALT exits
    directly -- its status is a positive return that must leave the spine,
    not a 'continue'."""
    lines = [f"dvm_frag_{family}_{name.upper()}:", "    endbr64"]
    if name == "halt":
        lines += [
            "    mov     rcx, rbx",
            "    mov     rdx, rsi",
            "    call    dvm_op_HALT                   ; eax = status or -1",
            "    jmp     dvm_frag_exit",
        ]
        return lines
    lines += [
        "    mov     rcx, rbx",
        "    mov     rdx, rsi",
        f"    call    dvm_op_{name.upper()}",
    ]
    lines += _tail(family, name.upper(), result_check=True)
    return lines


def _decoy_fragment(family: str) -> list[str]:
    """A decoy is a one-byte semantic no-op: pc += 1, then straight to the
    dispatch tail (no semantic call, no result check)."""
    return ([f"dvm_frag_{family}_DECOY:", "    endbr64",
             "    add     dword ptr [rbx + VM_PC], 1"]
            + _tail(family, "DECOY", result_check=False))


def _dispatch_block() -> list[str]:
    """The shared first-dispatch tail expansion dvm_spine_enter falls into:
    the decoy-tail shape (watchdog + decode + step-in) with no preceding
    semantic result. Family-neutral: the increment charges the first
    instruction of a stub-context run exactly like the legacy loop's
    ++steps, and in the x64 context it is a one-time count of 1 that the
    family tails never continue -- the budget cannot fault on it."""
    return [
        "dvm_spine_dispatch:",
        "    inc     r12d",
        "    cmp     r12d, r13d",
        "    ja      dvm_frag_fault",
        "dvm_spine_dispatch_retry:",
        "    mov     eax, [rbx + VM_PC]",
        "    cmp     eax, [rbx + VM_SPINE_BASE]",
        "    jb      dvm_spine_dispatch_stepin",
        "    cmp     eax, [rbx + VM_SPINE_END]",
        "    jae     dvm_spine_dispatch_stepin",
        "    mov     rcx, [rbx + VM_SPINE_WINDOW]",
        "    mov     edx, eax",
        "    sub     edx, [rbx + VM_SPINE_BASE]",
        "    lea     rsi, [rcx + rdx]",
        "    movzx   r8d, byte ptr [rcx + rdx]",
        "    lea     r11, DVM_OPCODE_UNMAP",
        "    movzx   r8d, byte ptr [r11 + r8]",
        "    lea     r11, DVM_FETCH_LEN",
        "    movzx   r9d, byte ptr [r11 + r8]",
        "    lea     r10, [rax + r9]",
        "    mov     r11d, [rbx + VM_SPINE_END]",
        "    cmp     r10, r11",
        "    ja      dvm_frag_fault",
        "    mov     r11, [rbx + VM_SPINE_TABLE]",
        "    jmp     qword ptr [r11 + r8*8]",
        "dvm_spine_dispatch_stepin:",
        "    mov     rcx, rbx",
        "    call    dvm_spine_step_in",
        "    test    eax, eax",
        "    jnz     dvm_frag_fault",
        "    jmp     dvm_spine_dispatch_retry",
    ]


def emit_opmasks_header(masks: dict, vmask: dict, *, canonical: bool) -> str:
    """The DVM_OPMASK_*/DVM_VMASK64 defines daedalus_vm.c includes under
    ``DVM_SPINE && !DVM_SHUFFLED`` (canonical-map harnesses): deterministic
    nonzero per-build operand wire masks and operand-stack value encoding
    derived from the spine's layout master -- the same seed discipline the
    fragment layout uses."""
    mode = "canonical harness seed" if canonical else "build seed"
    return (
        "/* daedalus_opmasks.h -- generated by daedalus/generate_fragments.py\n"
        " * DO NOT EDIT. Per-build operand wire masks (docs/VM_REDESIGN.md,\n"
        " * Decision 4 -- operand encoding): every inline operand is XORed\n"
        f" * with its nonzero mask ({mode}). The interpreter XORs it back\n"
        " * off exactly once per operand consumption.\n"
        " *\n"
        " * Per-build operand-stack value encoding (Decision 4 -- encoded\n"
        " * guest values): resident slots hold rotl64(v, DVM_VROT) ^\n"
        " * DVM_VMASK64 so no plaintext operand is observable in vm->stack[].\n"
        " * dvm_push encodes, dvm_pop decodes. */\n"
        "#pragma once\n\n"
        + operand_masks.emit_c_defines(masks)
        + "\n#define DVM_OPERAND_MASKS_SHA256 \""
        + operand_masks.operand_masks_sha256(masks) + "\"\n\n"
        + value_masks.emit_c_defines(vmask)
        + "\n#define DVM_VALUE_MASK_SHA256 \""
        + value_masks.value_mask_sha256(vmask) + "\"\n"
    )


def _db_rows(name: str, values: list[int]) -> list[str]:
    lines = [f"{name} LABEL BYTE"]
    for off in range(0, 256, 16):
        row = ",".join(f"0{v:02X}h" for v in values[off:off + 16])
        lines.append(f"    db      {row}")
    return lines


def emit_asm(shuffled: bool, unmap: list[int], canonical: dict,
             layout_master: object,
             layout: vm_layout.VmLayout | None = None) -> str:
    if layout is None:
        layout = vm_layout.generate_layout(
            layout_master, canonical=not shuffled)
    name_by_canonical = {byte: name
                         for name, (byte, _w, _k) in canonical.items()}
    handler_names = [name for name, (byte, _w, _k) in canonical.items()
                     if not (TIER2_FIRST <= byte <= TIER2_LAST)
                     and byte != DVM_JMP_IMPORT]
    tier2_names = [name for name, (byte, _w, _k) in canonical.items()
                   if TIER2_FIRST <= byte <= TIER2_LAST]

    # DVM_FETCH_LEN[256]: canonical -> total instruction length (opcode +
    # operand width). Unknown / decoy / reserved canonicals decode as
    # length-1: decoys are one-byte no-ops and reserved/trap slots jump
    # straight to the fault fragment.
    fetch_len = [1] * 256
    for name, (byte, width, _k) in canonical.items():
        fetch_len[byte] = 1 + width

    out = []
    a = out.append
    a("; daedalus_fragments.asm -- generated by daedalus/generate_fragments.py")
    a(";")
    a("; DO NOT EDIT. Re-emitted on every build. Threaded-dispatch spine for")
    a("; the Daedalus VM (docs/VM_REDESIGN.md, Decision 3 + addenda): flat")
    a("; stub-context programs and 'DVSB' block-envelope x64 runs dispatch")
    a("; through these per-opcode fragments instead of the central loop.")
    a(";")
    a("; Entry ABI:")
    a(";   int dvm_spine_enter(DaedalusVM *vm /* rcx */)")
    a(";   eax out: the dvm_run result -- positive HALT status, -1 on fault.")
    a(";")
    a("; Spine register discipline (invisible to C):")
    a(";   rbx  = DaedalusVM *vm")
    a(";   rsi  = ip: window pointer to the current instruction's opcode byte")
    a(";   r12d = dispatch step counter, r13d = step budget (stub family only)")
    a(";   rsp is constant across the whole spine: the entry trampoline")
    a(";   allocates 32 bytes of shadow space once, and every C call site")
    a(";   (semantics, dvm_spine_step_in) runs at a 16-aligned rsp.")
    a(";")
    a("; Tables (.rdata):")
    a(";   DVM_OPCODE_UNMAP     db[256]  wire byte -> canonical")
    a(";   DVM_FETCH_LEN        db[256]  canonical -> instruction length")
    a(";   DVM_SPINE_TABLE_STUB dq[256]  canonical -> stub-family fragment")
    a(";   DVM_SPINE_TABLE_X64  dq[256]  canonical -> x64-family fragment")
    a("; The tables ARE the per-context allowlists: illegal opcodes point at")
    a("; dvm_frag_fault, decoys at the one-byte no-op fragment.")
    a(";")
    mode = "shuffled" if shuffled else "canonical (identity unmap)"
    a(f"; Mode: {mode}")
    a("")
    a("OPTION CASEMAP:NONE")
    a("; ml64 scopes labels to their enclosing PROC by default; the spine")
    a("; keeps every fragment inside dvm_spine_enter's PROC (its unwind data")
    a("; must cover them), so the fragment tables in .const need global")
    a("; label visibility.")
    a("OPTION NOSCOPED")
    a("")
    a("EXTERN dvm_spine_step_in:PROC")
    for name in handler_names:
        a(f"EXTERN dvm_op_{name.upper()}:PROC")
    a("IFDEF DVM_TIER2_FAULT_OPS")
    for name in tier2_names:
        a(f"EXTERN dvm_op_{name.upper()}:PROC")
    a("ENDIF")
    a("")
    a("PUBLIC dvm_spine_enter")
    a("PUBLIC DVM_OPCODE_UNMAP")
    a("PUBLIC DVM_FETCH_LEN")
    a("PUBLIC DVM_SPINE_TABLE_STUB")
    a("PUBLIC DVM_SPINE_TABLE_X64")
    a("")
    a("; DaedalusVM field offsets -- emitted by the same vm_layout calculation")
    a("; that generated the C struct, then asserted by the DvmSpineOffsetGuard")
    a("; typedefs in daedalus_vm.c.")
    a(f"VM_PC            EQU {layout.offsets['pc']}")
    a(f"VM_SPINE_WINDOW  EQU {layout.offsets['spine_window']}")
    a(f"VM_SPINE_TABLE   EQU {layout.offsets['spine_table']}")
    a(f"VM_SPINE_BASE    EQU {layout.offsets['spine_base']}")
    a(f"VM_SPINE_END     EQU {layout.offsets['spine_end']}")
    a(f"DVM_MAX_STEPS    EQU 0{DVM_MAX_STEPS:X}h")
    a("")
    a(".code")
    a("")
    a("; -----------------------------------------------------------------")
    a("; int dvm_spine_enter(DaedalusVM *vm)")
    a(";")
    a("; Save the nonvolatiles the spine owns, prime the registers and fall")
    a("; into the shared first-dispatch tail expansion. Control returns here")
    a("; only through the exit fragments. The unwind data covers the whole")
    a("; PROC -- fragments included -- so a fault raised inside a semantic")
    a("; call unwinds through this frame exactly like the legacy loop's.")
    a("; -----------------------------------------------------------------")
    a("dvm_spine_enter PROC FRAME")
    a("    endbr64")
    for reg in ("rbx", "rsi", "rdi", "r12", "r13"):
        a(f"    push    {reg}")
        a(f"    .pushreg {reg}")
    a("    sub     rsp, 32                     ; shadow space for all C calls")
    a("    .allocstack 32")
    a("    .endprolog")
    a("")
    a("    mov     rbx, rcx                    ; vm")
    a("    xor     r12d, r12d                  ; step counter")
    a("    mov     r13d, DVM_MAX_STEPS         ; stub-family step budget")
    out += _dispatch_block()
    a("")
    a("; Shared exits. eax carries the outcome: -1 fault, else the HALT")
    a("; status. dvm_frag_fault is a table target (every illegal opcode")
    a("; entry), so it needs its own endbr64.")
    a("dvm_frag_fault:")
    a("    endbr64")
    a("    mov     eax, -1")
    a("dvm_frag_exit:")
    a("    add     rsp, 32")
    a("    pop     r13")
    a("    pop     r12")
    a("    pop     rdi")
    a("    pop     rsi")
    a("    pop     rbx")
    a("    ret")
    a("dvm_frag_halt:")
    a("    endbr64")
    a("    jmp     dvm_frag_exit")
    a("")
    for family in ("stub", "x64"):
        a(f"; ---- {family} family "
          + ("(increments + compares r12d against the step budget)"
             if family == "stub"
             else "(no step budget: guest loops are unbounded)"))
        fragments = [(_fragment(family, name), False)
                     for name in handler_names]
        if shuffled:
            fragments.append((_decoy_fragment(family), False))
        if family == "x64" and tier2_names:
            fragments += [(_fragment(family, name), True)
                          for name in tier2_names]
        order_rng = _layout_rng(layout_master, f"{family}-order")
        order_rng.shuffle(fragments)
        padding_rng = _layout_rng(layout_master, f"{family}-padding")
        out += _emit_family(fragments, padding_rng)
    a("dvm_spine_enter ENDP")
    a("")
    a("; The tables sit after the code: ml64 does not resolve `dq OFFSET` of a")
    a("; forward-referenced code label, so the fragment labels must exist")
    a("; before these entries are emitted.")
    a(".const")
    a("ALIGN 16")
    out += _db_rows("DVM_OPCODE_UNMAP", unmap)
    out += _db_rows("DVM_FETCH_LEN", fetch_len)
    a("ALIGN 8")
    for family in ("stub", "x64"):
        a(f"DVM_SPINE_TABLE_{family.upper()} LABEL QWORD")
        for c in range(256):
            if TIER2_FIRST <= c <= TIER2_LAST and family == "x64":
                a("IFDEF DVM_TIER2_FAULT_OPS")
                a(f"    dq      OFFSET {_table_target(family, c, name_by_canonical, True, shuffled)}")
                a("ELSE")
                a("    dq      OFFSET dvm_frag_fault")
                a("ENDIF")
            else:
                a(f"    dq      OFFSET {_table_target(family, c, name_by_canonical, False, shuffled)}")
        a("")
    a("END")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--shuffled-map", type=Path,
                    help="Path to daedalus_opcodes_shuffled.py (production "
                         "builds: per-build unmap, decoys legal)")
    ap.add_argument("--canonical", action="store_true",
                    help="Identity unmap, decoys fault -- for canonical-map "
                         "test harnesses (mutually exclusive with "
                         "--shuffled-map)")
    ap.add_argument("--layout-seed",
                    help="Hex seed for the canonical layout permutation "
                         "(canonical mode only; omit for the fixed harness "
                         "seed)")
    ap.add_argument("--output", required=True, type=Path,
                    help="Path to write daedalus_fragments.asm")
    ap.add_argument("--opmasks-header", type=Path,
                    help="Optional path to also emit daedalus_opmasks.h: the "
                         "deterministic operand wire masks for canonical-map "
                         "harnesses (derived from the layout master)")
    ap.add_argument("--layout-header", type=Path,
                    help="Optional path to also emit daedalus_vm_layout.h: "
                         "the generated DaedalusVM body and spine offsets "
                         "from the same layout master")
    args = ap.parse_args()

    if bool(args.shuffled_map) == bool(args.canonical):
        print("error: exactly one of --shuffled-map or --canonical is required",
              file=sys.stderr)
        return 1
    if args.layout_seed and not args.canonical:
        print("error: --layout-seed is only valid with --canonical; shuffled "
              "mode derives layout material from BUILD_SEED", file=sys.stderr)
        return 1

    daedalus_dir = Path(__file__).resolve().parent
    _daedalus_asm, shuffle_opcodes = _load_daedalus(daedalus_dir)
    canonical = shuffle_opcodes.CANONICAL_OPCODES

    if args.shuffled_map:
        mod = _load_shuffled_map(args.shuffled_map)
        # Rebuild the wire->canonical unmap exactly as generate_shuffle did:
        # real wire bytes -> canonical, decoy wire bytes -> 0x80+i, the rest
        # -> 0xFF (TRAP_CANONICAL).
        unmap = [shuffle_opcodes.TRAP_CANONICAL] * 256
        for name, (wire, _w, _k) in mod.SHUFFLED_OPCODES.items():
            unmap[wire] = canonical[name][0]
        for i, wire in enumerate(mod.DECOY_WIRE_BYTES):
            unmap[wire] = shuffle_opcodes.DECOY_CANONICAL_BASE + i
        shuffled = True
        layout_master = getattr(mod, "BUILD_SEED", None)
        if not isinstance(layout_master, str) or not layout_master.strip():
            print("error: shuffled map does not carry a usable BUILD_SEED",
                  file=sys.stderr)
            return 1
    else:
        unmap = list(range(256))
        shuffled = False
        if args.layout_seed:
            try:
                layout_master = bytes.fromhex(args.layout_seed)
            except ValueError:
                print("error: --layout-seed must be a valid hex string",
                      file=sys.stderr)
                return 1
            if not layout_master:
                print("error: --layout-seed must not be empty",
                      file=sys.stderr)
                return 1
        else:
            layout_master = _CANONICAL_LAYOUT_MASTER

    layout = vm_layout.generate_layout(
        layout_master, canonical=not shuffled)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        emit_asm(shuffled, unmap, canonical, layout_master, layout),
                           encoding="utf-8", newline="\n")
    print(f"generate_fragments: wrote {args.output} "
          f"({'shuffled' if shuffled else 'canonical'} map)")
    if args.layout_header is not None:
        args.layout_header.parent.mkdir(parents=True, exist_ok=True)
        args.layout_header.write_text(
            vm_layout.emit_header(
                layout, canonical=not shuffled,
                generator="daedalus/generate_fragments.py"),
            encoding="utf-8", newline="\n")
        print(f"generate_fragments: wrote {args.layout_header}")
    if args.opmasks_header is not None:
        masks = operand_masks.derive_operand_masks(layout_master)
        vmask = value_masks.derive_value_mask(layout_master)
        args.opmasks_header.parent.mkdir(parents=True, exist_ok=True)
        args.opmasks_header.write_text(
            emit_opmasks_header(masks, vmask, canonical=not shuffled),
            encoding="utf-8", newline="\n")
        print(f"generate_fragments: wrote {args.opmasks_header}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
