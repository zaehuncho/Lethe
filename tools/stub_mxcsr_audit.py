#!/usr/bin/env python3
"""Find every instruction in a stub image that touches MXCSR or does FP math.

Lifted scalar-double code runs the host CPU's own instruction under the
thread's live MXCSR, and nothing saves or restores MXCSR around the
interpreter. That is exact only while the stub itself never changes MXCSR
between guest instructions: no LDMXCSR/FXRSTOR/XRSTOR, and no SSE/AVX
floating-point arithmetic, compare or conversion of its own (those set sticky
status flags and would raise under a guest's unmasked exceptions). The only
such instructions allowed are the one-instruction leaves of
stub/src/daedalus_fp64.asm.

`audit(path)` decodes every function the image describes in .pdata, plus the
frameless leaf routines those functions call or jump to directly, and returns
the offending instructions. That reachable decode is authoritative. A second,
purely linear sweep of each executable section is reported separately as
advisory: it also walks jump tables and padding that are not code, so it can
show instructions that are never executed.

Run it on every stub that is promoted, including clang-cl and obfuscating
compiler builds:

    uv run python tools/stub_mxcsr_audit.py stub/build/Release/lethe_stub_x64.dll

Exit status 0 means the reachable decode found exactly the daedalus_fp64
leaves and nothing that writes MXCSR.
"""
from __future__ import annotations

import argparse
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from iced_x86 import (
    Decoder, FlowControl, Formatter, FormatterSyntax, Mnemonic, OpKind, Register,
)

_NAME = {value: name for name, value in vars(Mnemonic).items()
         if isinstance(value, int)}

_WRITER = re.compile(r"^V?LDMXCSR$|^FXRSTOR(64)?$|^XRSTORS?(64)?$")
_READER = re.compile(r"^V?STMXCSR$|^FXSAVE(64)?$|^XSAVE(C|S|OPT)?(64)?$")
_FP = re.compile(
    r"^V?(ADD|SUB|MUL|DIV|MAX|MIN|SQRT|CMP|COMI|UCOMI|ROUND|DP|HADD|HSUB|ADDSUB"
    r"|RCP|RSQRT|RCP14|RSQRT14|RANGE|REDUCE|SCALEF|GETEXP|GETMANT|FIXUPIMM"
    r"|RNDSCALE)(SS|SD|PS|PD|SH|PH)$"
    r"|^V?CVT"
    r"|^VF(N)?M(ADD|SUB|ADDSUB|SUBADD)\d*(SS|SD|PS|PD|SH|PH)$"
)

#: The host instruction each daedalus_fp64.asm leaf is allowed to contain.
ALLOWED_LEAVES = (
    "ADDSD", "SUBSD", "MULSD", "DIVSD", "MAXSD", "MINSD", "SQRTSD",
    "COMISD", "UCOMISD", "CVTSI2SD", "CVTTSD2SI", "CVTTSD2SI", "CVTSS2SD", "CVTSD2SS",
)


@dataclass(frozen=True)
class Finding:
    rva: int
    kind: str          # "writer", "reader" or "fp"
    mnemonic: str
    text: str
    raw: bytes
    root: int = 0      # start RVA of the routine it was reached in (0: sweep)


@dataclass(frozen=True)
class Report:
    reachable: tuple[Finding, ...]
    advisory: tuple[Finding, ...]      # linear-sweep only, not proven code
    instructions: int                  # decoded on the reachable pass

    @property
    def writers(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.reachable if f.kind == "writer")

    @property
    def fp(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.reachable if f.kind == "fp")


def classify(instruction) -> str | None:
    """"writer", "reader", "fp" or None for one decoded instruction."""
    name = _NAME.get(instruction.mnemonic, "")
    if _WRITER.match(name):
        return "writer"
    if _READER.match(name):
        return "reader"
    if _FP.match(name):
        # The string compare CMPSD (A7) shares its mnemonic with SSE2 CMPSD,
        # which always carries an immediate predicate as a third operand.
        if name == "CMPSD" and instruction.op_count != 3:
            return None
        return "fp"
    return None


class _Image:
    def __init__(self, blob: bytes) -> None:
        self.blob = blob
        pe = struct.unpack_from("<I", blob, 0x3C)[0]
        if blob[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE image")
        machine, section_count = struct.unpack_from("<HH", blob, pe + 4)
        optional_size = struct.unpack_from("<H", blob, pe + 20)[0]
        optional = pe + 24
        if machine != 0x8664 or struct.unpack_from("<H", blob, optional)[0] != 0x20B:
            raise ValueError("not an x64 PE32+ image")
        directories = optional + 112
        self.exception_rva, self.exception_size = struct.unpack_from(
            "<II", blob, directories + 3 * 8)
        self.sections = []
        table = optional + optional_size
        for index in range(section_count):
            entry = table + 40 * index
            virtual_size, rva, raw_size, raw_offset = struct.unpack_from(
                "<IIII", blob, entry + 8)
            characteristics = struct.unpack_from("<I", blob, entry + 36)[0]
            self.sections.append(
                (rva, max(virtual_size, raw_size), raw_offset, raw_size,
                 characteristics))

    def executable_sections(self):
        return [s for s in self.sections if s[4] & 0x20000000]

    def read(self, rva: int, size: int) -> bytes:
        for start, span, raw_offset, raw_size, _flags in self.sections:
            if start <= rva < start + span:
                offset = rva - start
                available = max(0, min(size, raw_size - offset))
                data = self.blob[raw_offset + offset:raw_offset + offset + available]
                return data + bytes(size - len(data))
        raise ValueError(f"RVA 0x{rva:X} is outside every section")

    def is_code(self, rva: int) -> bool:
        return any(start <= rva < start + span
                   for start, span, _o, _r, _f in self.executable_sections())

    def functions(self) -> list[tuple[int, int]]:
        """(begin, end) RVAs of every RUNTIME_FUNCTION."""
        if not self.exception_size:
            return []
        table = self.read(self.exception_rva, self.exception_size)
        out = []
        for offset in range(0, len(table) - 11, 12):
            begin, end, _unwind = struct.unpack_from("<III", table, offset)
            if begin and end > begin:
                out.append((begin, end))
        return out


def _finding(instruction, kind: str, image: _Image, formatter,
             root: int = 0) -> Finding:
    return Finding(
        rva=instruction.ip, kind=kind,
        mnemonic=_NAME.get(instruction.mnemonic, "?"),
        text=formatter.format(instruction),
        raw=image.read(instruction.ip, instruction.len), root=root)


def routine_text(blob: bytes, start: int, limit: int = 64) -> list[str]:
    """Disassemble the straight-line routine at RVA `start` up to its RET."""
    image = _Image(blob)
    formatter = Formatter(FormatterSyntax.INTEL)
    lines = []
    for instruction in Decoder(64, image.read(start, 256), ip=start):
        lines.append(formatter.format(instruction))
        if instruction.flow_control != FlowControl.NEXT or len(lines) >= limit:
            break
    return lines


def _function_instructions(image: "_Image", begin: int, end: int):
    """Decode one .pdata function, without its embedded switch tables.

    MSVC places a function's jump tables (dword RVAs) and index tables (bytes)
    after its code but inside its .pdata range, and reads them with
    ``[imagebase + index*scale + table_rva]``. Decoding those bytes as code
    finds whatever the current layout happens to spell (once a
    ``ucomiss xmm0,[rcx]``). So the linear decode stops at the first table a
    decoded instruction indexes, and resumes only at direct branch targets
    past it that are not inside a table.
    """
    blob = image.read(begin, end - begin)
    tables: set[int] = set()

    def note_tables(instruction) -> None:
        for index in range(instruction.op_count):
            if (instruction.op_kind(index) == OpKind.MEMORY
                    and instruction.memory_index != Register.NONE
                    and instruction.memory_base not in (Register.NONE, Register.RIP)):
                rva = instruction.memory_displacement & 0xFFFFFFFFFFFFFFFF
                if instruction.next_ip <= rva < end:
                    tables.add(rva)

    cut = end
    targets: list[int] = []
    for instruction in Decoder(64, blob, ip=begin):
        if instruction.ip >= cut:
            break
        note_tables(instruction)
        if tables:
            cut = min(cut, min(tables))
        if instruction.next_ip > cut:
            break                                  # straddles a table: data
        if instruction.op_count and instruction.op_kind(0) == OpKind.NEAR_BRANCH64:
            targets.append(instruction.near_branch_target)
        yield instruction
    # Code a direct branch reaches past the first table (rare; MSVC keeps
    # tables last). Decode it up to the next table or a terminator.
    done: set[int] = set()
    while targets:
        start = targets.pop()
        if not cut <= start < end or start in done or start in tables:
            continue
        done.add(start)
        limit = min([t for t in tables if t > start] + [end])
        for instruction in Decoder(64, image.read(start, limit - start), ip=start):
            if instruction.is_invalid or instruction.next_ip > limit:
                break
            note_tables(instruction)
            if instruction.op_count and instruction.op_kind(0) == OpKind.NEAR_BRANCH64:
                targets.append(instruction.near_branch_target)
            yield instruction
            if instruction.flow_control in (FlowControl.RETURN,
                                            FlowControl.UNCONDITIONAL_BRANCH,
                                            FlowControl.INDIRECT_BRANCH,
                                            FlowControl.INTERRUPT):
                break


def audit_bytes(blob: bytes) -> Report:
    image = _Image(blob)
    formatter = Formatter(FormatterSyntax.INTEL)
    functions = image.functions()
    covered = sorted(functions)

    def in_function(rva: int) -> bool:
        return any(begin <= rva < end for begin, end in covered)

    reachable: dict[int, Finding] = {}
    decoded = 0
    leaf_starts: set[int] = set()
    for begin, end in functions:
        for instruction in _function_instructions(image, begin, end):
            decoded += 1
            kind = classify(instruction)
            if kind:
                reachable[instruction.ip] = _finding(
                    instruction, kind, image, formatter, begin)
            if (instruction.op_count and instruction.op_kind(0) == OpKind.NEAR_BRANCH64):
                target = instruction.near_branch_target
                if image.is_code(target) and not in_function(target):
                    leaf_starts.add(target)
    # Frameless leaves have no RUNTIME_FUNCTION; follow them from their callers.
    pending, seen = sorted(leaf_starts), set()
    while pending:
        start = pending.pop()
        if start in seen or in_function(start) or not image.is_code(start):
            continue
        seen.add(start)
        for instruction in Decoder(64, image.read(start, 4096), ip=start):
            if instruction.is_invalid or in_function(instruction.ip):
                break
            decoded += 1
            kind = classify(instruction)
            if kind:
                reachable[instruction.ip] = _finding(
                    instruction, kind, image, formatter, start)
            flow = instruction.flow_control
            if (instruction.op_count and instruction.op_kind(0) == OpKind.NEAR_BRANCH64):
                pending.append(instruction.near_branch_target)
            if flow in (FlowControl.RETURN, FlowControl.UNCONDITIONAL_BRANCH,
                        FlowControl.INDIRECT_BRANCH, FlowControl.INTERRUPT,
                        FlowControl.EXCEPTION):
                break

    advisory: dict[int, Finding] = {}
    for start, span, _offset, _raw, _flags in image.executable_sections():
        for instruction in Decoder(64, image.read(start, span), ip=start):
            kind = classify(instruction)
            if kind and instruction.ip not in reachable:
                advisory[instruction.ip] = _finding(instruction, kind, image, formatter)
    return Report(
        reachable=tuple(reachable[rva] for rva in sorted(reachable)),
        advisory=tuple(advisory[rva] for rva in sorted(advisory)),
        instructions=decoded)


def audit(path: str | Path) -> Report:
    return audit_bytes(Path(path).read_bytes())


def violations(report: Report) -> list[str]:
    """Why the image breaks the MXCSR contract; empty when it holds."""
    problems = [
        f"0x{f.rva:X}: {f.text} writes MXCSR" for f in report.writers]
    found = sorted(f.mnemonic for f in report.fp)
    if found != sorted(ALLOWED_LEAVES):
        extra = list(found)
        for name in ALLOWED_LEAVES:
            if name in extra:
                extra.remove(name)
        missing = list(ALLOWED_LEAVES)
        for name in found:
            if name in missing:
                missing.remove(name)
        if extra:
            problems.append(
                "floating-point instructions outside the daedalus_fp64 leaves: "
                + ", ".join(f"0x{f.rva:X} {f.text}" for f in report.fp
                            if f.mnemonic in extra))
        if missing:
            problems.append("daedalus_fp64 leaves not found: " + ", ".join(missing))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image", type=Path)
    args = parser.parse_args(argv)
    report = audit(args.image)
    print(f"{args.image}: {report.instructions} instructions on the reachable decode")
    for finding in report.reachable:
        print(f"  reachable {finding.kind:6s} 0x{finding.rva:08X}  {finding.text}")
    for finding in report.advisory:
        print(f"  advisory  {finding.kind:6s} 0x{finding.rva:08X}  {finding.text}"
              "   (linear sweep only)")
    problems = violations(report)
    for problem in problems:
        print("VIOLATION: " + problem)
    if not problems:
        print("MXCSR contract holds: only the daedalus_fp64 leaves touch "
              "floating-point state.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
