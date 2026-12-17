#!/usr/bin/env python3
"""Per-build DaedalusVM state-layout generation.

The interpreter itself reaches every DaedalusVM member by name, so the
struct's physical layout is a pure implementation detail.  The threaded
spine is the exception: generated MASM dereferences five fields through
numeric EQU constants.  This module owns the one layout calculation that
produces both artifacts -- the C struct body and those constants -- so the
two can never drift apart.

Layout material derives from the build master seed through the
'state-layout/v1' metamorph domain.  Fields are grouped by alignment class;
group order and member order are independently shuffled, and small aligned
padding arrays are inserted between groups.  All unconditional fields sit
ahead of the configuration-gated cache sections, which keeps the emitted
spine offsets valid whether DVM_PAGED_RUNTIME, DVM_BLOCK_RUNTIME or
DVM_ROLLING is compiled in.

Canonical-map harnesses pin ``stack`` at offset zero.  One existing native
underflow probe deliberately boxes a VM after four guard words and asserts
that address adjacency.  Production layouts have no such constraint and
permute ``stack`` with the rest of the state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    from daedalus import metamorph_seed
except ImportError:  # direct script invocation puts daedalus/ on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import metamorph_seed  # type: ignore[no-redef]

__all__ = [
    "CONDITIONAL_SECTIONS",
    "CORE_FIELDS",
    "CANONICAL_LAYOUT_MASTER",
    "SPINE_OFFSET_NAMES",
    "VmField",
    "VmLayout",
    "canonical_layout",
    "emit_header",
    "generate_layout",
]


@dataclass(frozen=True)
class VmField:
    """One C member. ``size`` is required for unconditional offset math."""

    name: str
    declaration: str
    size: int | None
    align: int
    comment: str = ""


@dataclass(frozen=True)
class VmPad:
    name: str
    size: int


@dataclass(frozen=True)
class ConditionalSection:
    guard: str
    entries: tuple[VmField | VmPad, ...]
    comment: str = ""


@dataclass(frozen=True)
class VmLayout:
    """The generated core layout plus configuration-gated tail sections."""

    entries: tuple[VmField | VmPad, ...]
    offsets: dict[str, int]
    core_size: int
    pad_bytes: int
    conditional_sections: tuple[ConditionalSection, ...]
    sha256: str


# Every field below is unconditional in DaedalusVM.  ``size``/``align`` are
# the MSVC x64 ABI facts needed to reproduce offsetof before the C compiler
# sees the generated header.  The typedef guards in daedalus_vm.c make any
# accidental mismatch a compile error.
CORE_FIELDS: tuple[VmField, ...] = (
    VmField("stack", "uint64_t stack[DVM_STACK_SIZE]", 512, 8,
            "operand stack; slots carry the generated value encoding"),
    VmField("sp", "int sp", 4, 4,
            "next free stack slot"),
    VmField("ret_stack", "uint32_t ret_stack[DVM_RET_STACK_SIZE]", 128, 4,
            "CALL/RET return addresses"),
    VmField("rsp", "int rsp", 4, 4,
            "return-stack pointer"),
    VmField("locals", "uint8_t locals[DVM_LOCAL_SIZE]", 1024, 1,
            "guest scratch frame"),
    VmField("code", "const uint8_t *code", 8, 8,
            "current plaintext/decoded code stream"),
    VmField("code_size", "uint32_t code_size", 4, 4,
            "byte length of code"),
    VmField("pc", "uint32_t pc", 4, 4,
            "interpreter program counter"),
    VmField("data", "const uint8_t *data", 8, 8,
            "embedded read-only data region"),
    VmField("data_size", "uint16_t data_size", 2, 2,
            "byte length of data"),
    VmField("args", "uint64_t args[8]", 64, 8,
            "legacy stub-program argument slots"),
    VmField("arg_count", "int arg_count", 4, 4,
            "number of valid args entries"),
    VmField("cleanup_stack", "uint16_t cleanup_stack[DVM_CLEANUP_MAX]", 64, 2,
            "Tier-1 cleanup scope IDs"),
    VmField("cleanup_stack_depth", "uint16_t cleanup_stack_depth", 2, 2,
            "cleanup stack depth"),
    VmField("cleanup_pop_count", "uint32_t cleanup_pop_count", 4, 4,
            "observable cleanup-pop counter"),
    VmField("pending_fault_code", "uint32_t pending_fault_code", 4, 4,
            "Tier-2 pending fault code"),
    VmField("pending_fault_record_offset",
            "uint64_t pending_fault_record_offset", 8, 8,
            "locals offset of a captured exception record"),
    VmField("active_scope_id", "uint16_t active_scope_id", 2, 2,
            "current Tier-2 try scope"),
    VmField("scope_stack", "uint16_t scope_stack[DVM_SCOPE_STACK_MAX]", 64, 2,
            "nested outer Tier-2 scopes"),
    VmField("scope_stack_depth", "uint16_t scope_stack_depth", 2, 2,
            "Tier-2 scope stack depth"),
    VmField("handler_table_offset", "uint32_t handler_table_offset", 4, 4,
            "last walked Tier-2 handler table offset"),
    VmField("fault_raise_count", "uint32_t fault_raise_count", 4, 4,
            "Tier-2 raise counter"),
    VmField("fault_continue_count", "uint32_t fault_continue_count", 4, 4,
            "Tier-2 handled-fault counter"),
    VmField("spine_window", "const uint8_t *spine_window", 8, 8,
            "resident plaintext window base"),
    VmField("spine_table", "const uint64_t *spine_table", 8, 8,
            "context fragment table"),
    VmField("spine_base", "uint32_t spine_base", 4, 4,
            "code offset covered by spine_window[0]"),
    VmField("spine_end", "uint32_t spine_end", 4, 4,
            "one-past-end code offset of the resident window"),
    VmField("x64_callouts", "int x64_callouts", 4, 4,
            "DVM_CALL_IMPORT enable for x64-context runs"),
    VmField("x64_context", "uint64_t x64_context", 8, 8,
            "DaedalusX64Context pointer, or zero"),
    VmField("context", "int context", 4, 4,
            "DVM_CONTEXT_* opcode allowlist selector"),
    VmField("env_word", "uint64_t env_word", 8, 8,
            "environment measurement folded into every envelope key"),
)

CANONICAL_LAYOUT_MASTER = b"daedalus-canonical-fragment-layout-v1"

SPINE_OFFSET_NAMES: tuple[tuple[str, str], ...] = (
    ("VM_PC", "pc"),
    ("VM_SPINE_WINDOW", "spine_window"),
    ("VM_SPINE_TABLE", "spine_table"),
    ("VM_SPINE_BASE", "spine_base"),
    ("VM_SPINE_END", "spine_end"),
)

# Configuration-gated state follows the generated unconditional core.  The
# exact offsets of these members are deliberately not consumed by generated
# assembly, so the same spine constants remain valid in every configuration.
CONDITIONAL_SECTIONS: tuple[ConditionalSection, ...] = (
    ConditionalSection(
        "DVM_PAGED_RUNTIME",
        (
            VmField("paged", "int paged", None, 4,
                    "authenticated paging enable"),
            VmField("page_cache", "DvmPageCache page_cache", None, 8,
                    "single resident authenticated page"),
            VmField("fetch_window", "uint8_t fetch_window[9]", None, 1,
                    "cross-page instruction assembly window"),
        ),
        "authenticated page-envelope runtime"),
    ConditionalSection(
        "DVM_BLOCK_RUNTIME",
        (
            VmField("blocks", "int blocks", None, 4,
                    "'DVSB' block-envelope enable"),
            VmField("block_cache", "DvmBlockCache block_cache", None, 8,
                    "single resident authenticated basic block"),
            VmField("tape", "uint64_t tape", None, 8,
                    "per-run block-attestation tape"),
        ),
        "authenticated block-envelope runtime"),
    ConditionalSection(
        "DVM_ROLLING",
        (
            VmField("rolling", "int rolling", None, 4,
                    "rolling-container enable"),
            VmField("roll", "VvmRolling roll", None, 8,
                    "history-keyed runtime decoder state"),
        ),
        "rolling-bytecode runtime"),
)


def _rng(master: object, purpose: str) -> random.Random:
    subseed = metamorph_seed.MetamorphSeed(master).subseed(
        f"{metamorph_seed.DOMAIN_STATE_LAYOUT}/{purpose}")
    return random.Random(int.from_bytes(subseed, "big"))


def _permuted_alignment_groups(fields: list[VmField],
                               rng: random.Random) -> list[list[VmField]]:
    """Alignment classes, shuffled across classes and within each class."""
    grouped: dict[int, list[VmField]] = {}
    for field in fields:
        grouped.setdefault(field.align, []).append(field)
    groups = list(grouped.values())
    for group in groups:
        rng.shuffle(group)
    rng.shuffle(groups)
    return groups


def _layout_fingerprint(entries: tuple[VmField | VmPad, ...],
                        offsets: dict[str, int],
                        conditional_sections: tuple[ConditionalSection, ...],
                        canonical: bool) -> str:
    rows: list[object] = [{"canonical": canonical}]
    rows += [
        {"pad": entry.name, "size": entry.size}
        if isinstance(entry, VmPad)
        else {"field": entry.name, "offset": offsets[entry.name]}
        for entry in entries
    ]
    rows += [
        {
            "guard": section.guard,
            "entries": [entry.name for entry in section.entries],
        }
        for section in conditional_sections
    ]
    return hashlib.sha256(
        json.dumps(rows, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def generate_layout(master: object, *, canonical: bool = False) -> VmLayout:
    """Generate the deterministic layout for one build master seed.

    ``canonical`` pins the operand stack at offset zero for the legacy
    underflow box used by canonical/spine-off harnesses.  Production layouts
    leave every core field, including ``stack``, subject to permutation.
    """
    rng = _rng(master, "core")
    fields = list(CORE_FIELDS)
    entries: list[VmField | VmPad] = []
    offsets: dict[str, int] = {}
    cursor = 0
    pad_bytes = 0

    if canonical:
        stack = next(field for field in fields if field.name == "stack")
        fields.remove(stack)
        entries.append(stack)
        offsets[stack.name] = 0
        cursor = stack.size or 0

    groups = _permuted_alignment_groups(fields, rng)
    pad_index = 0
    for group_index, group in enumerate(groups):
        alignment = group[0].align
        if group_index:
            # Explicit padding both decouples adjacent alignment groups and
            # carries the implicit gap, so the next group's first field still
            # starts exactly where the model says it does.
            gap = (-cursor) % alignment
            pad = gap + alignment * rng.randrange(4)
            if pad:
                pad_field = VmPad(f"dvm_layout_pad_{pad_index}", pad)
                entries.append(pad_field)
                cursor += pad
                pad_bytes += pad
                pad_index += 1
            cursor += (-cursor) % alignment
        for field in group:
            assert field.size is not None
            if cursor % field.align:
                raise AssertionError(
                    f"layout model lost alignment for {field.name}")
            offsets[field.name] = cursor
            entries.append(field)
            cursor += field.size

    cfg_rng = _rng(master, "configuration")
    section_order = list(CONDITIONAL_SECTIONS)
    cfg_rng.shuffle(section_order)
    conditional_sections: list[ConditionalSection] = []
    cfg_pad_index = 0
    for section in section_order:
        permuted: list[VmField | VmPad] = []
        for group in _permuted_alignment_groups(list(section.entries), cfg_rng):
            for field in group:
                permuted.append(field)
            pad_size = cfg_rng.randrange(17)
            if pad_size:
                permuted.append(
                    VmPad(f"dvm_layout_cfg_pad_{cfg_pad_index}", pad_size))
                cfg_pad_index += 1
        conditional_sections.append(
            ConditionalSection(section.guard, tuple(permuted),
                               section.comment))

    frozen_entries = tuple(entries)
    frozen_sections = tuple(conditional_sections)
    fingerprint = _layout_fingerprint(
        frozen_entries, offsets, frozen_sections, canonical)
    return VmLayout(frozen_entries, offsets, cursor, pad_bytes,
                    frozen_sections, fingerprint)


def canonical_layout(master: object) -> VmLayout:
    """The deterministic layout used by canonical-map/native-test harnesses."""
    return generate_layout(master, canonical=True)


def _emit_entry(entry: VmField | VmPad) -> list[str]:
    if isinstance(entry, VmPad):
        return [f"    uint8_t {entry.name}[{entry.size}];"]
    suffix = f"  /* {entry.comment} */" if entry.comment else ""
    return [f"    {entry.declaration};{suffix}"]


def emit_header(layout: VmLayout, *, canonical: bool,
                generator: str = "daedalus/vm_layout.py") -> str:
    """Emit the generated DaedalusVM struct body and spine-offset contract."""
    mode = "canonical harness seed" if canonical else "build seed"
    lines = [
        f"/* daedalus_vm_layout{'_canonical' if canonical else ''}.h -- "
        f"generated by {generator}",
        " * DO NOT EDIT.",
        " *",
        " * Per-build DaedalusVM state layout (docs/VM_REDESIGN.md, Decision",
        " * 3): fields are grouped by alignment, groups and members are",
        " * permuted under 'state-layout/v1', and generated padding separates",
        " * the groups.  The unconditional core precedes every",
        " * configuration-gated cache section, so the VM_* offsets below are",
        " * stable across DVM_PAGED_RUNTIME / DVM_BLOCK_RUNTIME / DVM_ROLLING.",
        f" * Seed source: {mode}. */",
        "#pragma once",
        "",
    ]
    for asm_name, field_name in SPINE_OFFSET_NAMES:
        lines.append(
            f"#define DVM_{asm_name}_OFFSET {layout.offsets[field_name]}u")
    lines += [
        f"#define DVM_VM_LAYOUT_CORE_SIZE {layout.core_size}u",
        f"#define DVM_VM_LAYOUT_PAD_BYTES {layout.pad_bytes}u",
        f"#define DVM_VM_LAYOUT_SHA256 \"{layout.sha256}\"",
        "",
        "typedef struct DaedalusVM {",
    ]
    for entry in layout.entries:
        lines += _emit_entry(entry)
    lines.append("")
    for section_index, section in enumerate(layout.conditional_sections):
        if section.comment:
            lines.append(f"    /* {section.comment} */")
        lines.append(f"#ifdef {section.guard}")
        for entry in section.entries:
            lines += _emit_entry(entry)
        lines.append("#endif")
        if section_index + 1 < len(layout.conditional_sections):
            lines.append("")
    lines += ["} DaedalusVM;", ""]
    return "\n".join(lines)


def _master_from_args(args: argparse.Namespace) -> object:
    if args.canonical:
        return CANONICAL_LAYOUT_MASTER
    try:
        master = bytes.fromhex(args.seed)
    except ValueError:
        raise SystemExit("error: --seed must be a valid hex string")
    if not master:
        raise SystemExit("error: --seed must not be empty")
    return master


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seed", help="hex build master seed")
    mode.add_argument("--canonical", action="store_true",
                      help="use the fixed canonical harness seed")
    parser.add_argument("--output", type=Path, required=True,
                        help="path to write the generated layout header")
    parser.add_argument("--print-map", action="store_true",
                        help="print field offsets after generation")
    args = parser.parse_args()

    master = _master_from_args(args)
    layout = generate_layout(master, canonical=args.canonical)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        emit_header(layout, canonical=args.canonical),
        encoding="utf-8", newline="\n")
    print(f"vm_layout: wrote {args.output} "
          f"({'canonical' if args.canonical else 'seeded'} layout)")
    if args.print_map:
        for entry in layout.entries:
            if isinstance(entry, VmField):
                print(f"{entry.name:32} {layout.offsets[entry.name]:6}")
            else:
                print(f"{entry.name:32} pad={entry.size}")
        print(f"core_size={layout.core_size} pad_bytes={layout.pad_bytes} "
              f"sha256={layout.sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
