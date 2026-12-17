"""Conservative direct control-transfer analysis for whole-function selection.

The pass proves only properties of direct x64 control transfers found in
strictly decoded AMD64 runtime-function ranges.  It intentionally does not
claim that address-taken or indirect targets are closed.  Executable bytes
outside runtime-function records are surfaced as explicit coverage gaps; the
default production mode rejects every gap unless the caller acknowledges its
exact range and records a rationale.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from iced_x86 import (
    Decoder, FlowControl, InstructionInfoFactory, MemorySizeExt, Mnemonic,
    OpAccess, OpKind, Register, RegisterExt,
)


IMAGE_SCN_MEM_EXECUTE = 0x20000000
PROOF_VERSION = 1
_RVA_LIMIT = 0x1_0000_0000
_NEAR_BRANCH_KINDS = {
    OpKind.NEAR_BRANCH16,
    OpKind.NEAR_BRANCH32,
    OpKind.NEAR_BRANCH64,
}
_LOOP_MNEMONICS = {
    Mnemonic.LOOP,
    Mnemonic.LOOPE,
    Mnemonic.LOOPNE,
    Mnemonic.JCXZ,
    Mnemonic.JECXZ,
    Mnemonic.JRCXZ,
}
_INDIRECT_LIMITATION = (
    "Indirect and address-taken target closure is unproven; this pass only "
    "classifies direct control transfers in decoded runtime-function ranges."
)
_COVERAGE_LIMITATION = (
    "Executable bytes outside decoded runtime-function and selected ranges may "
    "contain code or embedded data and are not linear-swept by this pass."
)


class DirectControlFlowError(ValueError):
    """A malformed image or unsafe direct control-flow edge was rejected."""


class CoverageGapError(DirectControlFlowError):
    """Production analysis found executable coverage without acknowledgement."""

    lethe_error_code = "virtualization_coverage_gap"

    def __init__(self, gaps: Sequence["CoverageGap"], reason: str) -> None:
        self.gaps = tuple(gaps)
        super().__init__(reason)


@dataclass(frozen=True, order=True)
class SelectedFunctionRange:
    """One logical selected function and all of its owned byte ranges.

    ``rva``/``size`` are the primary entry range. ``ranges`` contains sorted
    ``(rva, size)`` pairs and always includes that primary range; ordinary
    functions have exactly one.
    """

    name: str
    rva: int
    size: int
    ranges: tuple[tuple[int, int], ...] = ()

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        try:
            normalized = tuple(sorted((rva, size) for rva, size in ranges))
        except (TypeError, ValueError):
            normalized = tuple(ranges) if isinstance(ranges, tuple) else ranges
        object.__setattr__(self, "ranges", normalized)

    @property
    def end_rva(self) -> int:
        return self.rva + self.size

    @property
    def range_bounds(self) -> tuple[tuple[int, int], ...]:
        return tuple((rva, rva + size) for rva, size in self.ranges)

    def contains(self, rva: int) -> bool:
        return any(begin <= rva < end for begin, end in self.range_bounds)


@dataclass(frozen=True, order=True)
class CoverageGap:
    rva: int
    size: int
    section_name: str

    @property
    def end_rva(self) -> int:
        return self.rva + self.size


@dataclass(frozen=True, order=True)
class CoverageGapAcknowledgement:
    rva: int
    size: int
    rationale: str


@dataclass(frozen=True, order=True)
class TailExitApproval:
    """Approval for one exact reachable unconditional direct JMP edge."""

    function_rva: int
    instruction_rva: int
    target_rva: int
    rationale: str


@dataclass(frozen=True)
class TailExitPolicy:
    approvals: tuple[TailExitApproval, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.approvals, tuple):
            raise DirectControlFlowError("tail-exit approvals must be an immutable tuple")
        seen = set()
        for approval in self.approvals:
            if not isinstance(approval, TailExitApproval):
                raise DirectControlFlowError(
                    "tail-exit policy entries must be TailExitApproval"
                )
            _validate_range(approval.function_rva, 1, "tail-exit function")
            _validate_range(approval.instruction_rva, 1, "tail-exit instruction")
            _validate_range(approval.target_rva, 1, "tail-exit target")
            if (
                not isinstance(approval.rationale, str)
                or not approval.rationale.strip()
                or "\0" in approval.rationale
            ):
                raise DirectControlFlowError(
                    "tail-exit approval requires a non-NUL rationale"
                )
            identity = (
                approval.function_rva,
                approval.instruction_rva,
                approval.target_rva,
            )
            if identity in seen:
                raise DirectControlFlowError("duplicate tail-exit approval")
            seen.add(identity)


@dataclass(frozen=True)
class DecodedRuntimeFunction:
    begin_rva: int
    end_rva: int
    instruction_count: int


@dataclass(frozen=True)
class DirectControlTransfer:
    source_rva: int
    source_range_begin_rva: int
    source_has_runtime_function: bool
    kind: str
    target_rva: int
    source_selected_name: str | None
    target_selected_name: str | None
    target_is_selected_entry: bool
    reachable_from_selected_entry: bool


@dataclass(frozen=True)
class IndirectControlTransfer:
    source_rva: int
    source_range_begin_rva: int
    source_has_runtime_function: bool
    kind: str
    source_selected_name: str | None
    reachable_from_selected_entry: bool


@dataclass(frozen=True)
class SelectedFunctionFlow:
    name: str
    rva: int
    size: int
    reachable_instruction_rvas: tuple[int, ...]
    approved_tail_exits: tuple[TailExitApproval, ...]


@dataclass(frozen=True)
class DirectControlFlowProof:
    version: int
    selected_functions: tuple[SelectedFunctionRange, ...]
    decoded_runtime_functions: tuple[DecodedRuntimeFunction, ...]
    direct_transfers: tuple[DirectControlTransfer, ...]
    indirect_transfers: tuple[IndirectControlTransfer, ...]
    selected_flows: tuple[SelectedFunctionFlow, ...]
    coverage_gaps: tuple[CoverageGap, ...]
    acknowledged_coverage_gaps: tuple[CoverageGapAcknowledgement, ...]
    direct_runtime_coverage_complete: bool
    direct_reference_gate_passed: bool
    indirect_target_closure_proven: bool
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class _Section:
    name: str
    rva: int
    virtual_size: int
    raw: bytes
    characteristics: int

    @property
    def mapped_end(self) -> int:
        return self.rva + max(self.virtual_size, len(self.raw))

    @property
    def raw_end(self) -> int:
        return self.rva + len(self.raw)


@dataclass(frozen=True)
class _RuntimeDecode:
    begin_rva: int
    end_rva: int
    instructions: tuple[Any, ...]
    starts: frozenset[int]


def _validate_range(rva: int, size: int, label: str) -> None:
    if type(rva) is not int or type(size) is not int:
        raise DirectControlFlowError(f"{label} RVA and size must be integers")
    end = rva + size
    if rva <= 0 or size <= 0 or end > _RVA_LIMIT:
        raise DirectControlFlowError(
            f"{label} has invalid RVA range 0x{rva:X}+0x{size:X}"
        )


def _normalize_sections(parsed: Any) -> tuple[_Section, ...]:
    try:
        source = tuple(parsed.sections)
    except (AttributeError, TypeError) as exc:
        raise DirectControlFlowError("ParsedPE sections are required") from exc
    if not source:
        raise DirectControlFlowError("ParsedPE must contain sections")

    sections = []
    for item in source:
        try:
            name = item.name
            rva = item.rva
            virtual_size = item.virtual_size
            raw = item.raw
            characteristics = item.characteristics
        except AttributeError as exc:
            raise DirectControlFlowError("invalid ParsedPE section record") from exc
        if (
            not isinstance(name, str)
            or type(rva) is not int
            or type(virtual_size) is not int
            or not isinstance(raw, (bytes, bytearray, memoryview))
            or type(characteristics) is not int
        ):
            raise DirectControlFlowError("invalid ParsedPE section record")
        try:
            section = _Section(
                name=name,
                rva=rva,
                virtual_size=virtual_size,
                raw=bytes(raw),
                characteristics=characteristics,
            )
        except (TypeError, ValueError) as exc:
            raise DirectControlFlowError("invalid ParsedPE section record") from exc
        if section.virtual_size < 0:
            raise DirectControlFlowError(
                f"section {section.name!r} has negative virtual size"
            )
        _validate_range(
            section.rva,
            max(section.virtual_size, len(section.raw)),
            f"section {section.name!r}",
        )
        sections.append(section)
    sections.sort(key=lambda item: item.rva)
    for previous, current in zip(sections, sections[1:]):
        if current.rva < previous.mapped_end:
            raise DirectControlFlowError(
                f"sections {previous.name!r} and {current.name!r} overlap"
            )
    return tuple(sections)


def _normalize_selected(specs: Sequence[Any]) -> tuple[SelectedFunctionRange, ...]:
    if not specs:
        raise DirectControlFlowError("at least one selected function is required")
    normalized = []
    for spec in specs:
        try:
            name = spec.name
            rva = spec.rva
            size = spec.size
        except AttributeError as exc:
            raise DirectControlFlowError("invalid selected function record") from exc
        if (
            not isinstance(name, str)
            or type(rva) is not int
            or type(size) is not int
        ):
            raise DirectControlFlowError("invalid selected function record")
        ranges = getattr(spec, "ranges", ()) or ((rva, size),)
        if not isinstance(ranges, tuple):
            raise DirectControlFlowError("invalid selected function ranges")
        normalized_ranges = []
        for item in ranges:
            if (
                not isinstance(item, tuple)
                or len(item) != 2
                or type(item[0]) is not int
                or type(item[1]) is not int
            ):
                raise DirectControlFlowError("invalid selected function ranges")
            _validate_range(item[0], item[1], f"function {name!r} range")
            normalized_ranges.append(item)
        normalized_ranges.sort()
        if normalized_ranges != list(ranges):
            raise DirectControlFlowError("selected function ranges are not canonical")
        if (rva, size) not in normalized_ranges:
            raise DirectControlFlowError(
                "selected function primary RVA/size is not one of its ranges"
            )
        for previous_range, current_range in zip(
                normalized_ranges, normalized_ranges[1:]):
            if current_range[0] < previous_range[0] + previous_range[1]:
                raise DirectControlFlowError("selected function ranges overlap")
        try:
            selected = SelectedFunctionRange(
                name=name,
                rva=rva,
                size=size,
                ranges=tuple(normalized_ranges),
            )
        except (TypeError, ValueError) as exc:
            raise DirectControlFlowError("invalid selected function record") from exc
        if not selected.name or len(selected.name) > 128 or "\0" in selected.name:
            raise DirectControlFlowError(
                "selected function name must be 1..128 non-NUL characters"
            )
        _validate_range(selected.rva, selected.size, f"function {selected.name!r}")
        normalized.append(selected)
    normalized.sort(key=lambda item: (item.rva, item.size, item.name))
    owned = sorted(
        (rva, size, spec)
        for spec in normalized
        for rva, size in spec.ranges
    )
    for previous, current in zip(owned, owned[1:]):
        if current[0] < previous[0] + previous[1]:
            raise DirectControlFlowError(
                f"selected functions {previous[2].name!r} and {current[2].name!r} overlap"
            )
    return tuple(normalized)


def _normalize_runtime_functions(parsed: Any) -> tuple[tuple[int, int], ...]:
    try:
        source = tuple(parsed.runtime_functions)
    except (AttributeError, TypeError) as exc:
        raise DirectControlFlowError(
            "ParsedPE runtime_functions inventory is required"
        ) from exc
    ranges = []
    for item in source:
        try:
            begin = item.begin_rva
            end = item.end_rva
        except AttributeError as exc:
            raise DirectControlFlowError("invalid runtime-function record") from exc
        if type(begin) is not int or type(end) is not int:
            raise DirectControlFlowError("invalid runtime-function record")
        _validate_range(begin, end - begin, "runtime function")
        ranges.append((begin, end))
    ranges.sort()
    for previous, current in zip(ranges, ranges[1:]):
        if current[0] < previous[1]:
            raise DirectControlFlowError("runtime-function ranges overlap")
    return tuple(ranges)


def _read_executable(
    sections: Sequence[_Section], rva: int, size: int, label: str
) -> bytes:
    end = rva + size
    owner = next(
        (
            section
            for section in sections
            if section.rva <= rva and end <= section.mapped_end
        ),
        None,
    )
    if owner is None:
        raise DirectControlFlowError(
            f"{label} is not wholly contained in one section"
        )
    if not owner.characteristics & IMAGE_SCN_MEM_EXECUTE:
        raise DirectControlFlowError(
            f"{label} is in non-executable section {owner.name!r}"
        )
    if end > owner.raw_end:
        raise DirectControlFlowError(
            f"{label} reaches non-file-backed bytes in section {owner.name!r}"
        )
    offset = rva - owner.rva
    result = owner.raw[offset : offset + size]
    if len(result) != size:
        raise DirectControlFlowError(f"{label} read was truncated")
    return result


_TABLE_LIMIT = 4096
_INFO_FACTORY = InstructionInfoFactory()
_WRITE_ACCESS = frozenset({
    OpAccess.WRITE, OpAccess.COND_WRITE, OpAccess.READ_WRITE,
    OpAccess.READ_COND_WRITE,
})
_BOUND_IMMEDIATES = frozenset({
    OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE8TO64,
    OpKind.IMMEDIATE32, OpKind.IMMEDIATE32TO64,
})


def _writes_full_register(instruction: Any, register: Any) -> bool:
    info = _INFO_FACTORY.info(instruction)
    return any(
        used.access in _WRITE_ACCESS
        and RegisterExt.full_register(used.register) == register
        for used in info.used_registers()
    )


def _jump_table_blob_ranges(
        code: bytes, begin: int,
        range_blobs: Sequence[tuple[int, int, bytes]] | None,
) -> tuple[tuple[int, int, bytes], ...]:
    if range_blobs is None:
        return ((begin, begin + len(code), code),)
    return tuple(range_blobs)


def _read_blob_range(
        ranges: Sequence[tuple[int, int, bytes]], rva: int, size: int) -> bytes | None:
    for begin, end, blob in ranges:
        if begin <= rva and rva + size <= end:
            return blob[rva - begin:rva - begin + size]
    return None


def _in_blob_ranges(ranges: Sequence[tuple[int, int, bytes]], rva: int) -> bool:
    return any(begin <= rva < end for begin, end, _blob in ranges)


def _recognize_jump_table(
        run: Sequence[Any], code: bytes, begin: int, end: int, *,
        range_blobs: Sequence[tuple[int, int, bytes]] | None = None):
    """Match an MSVC x64 dense switch dispatch ending at ``run[-1]``:

        cmp   idx, N                    ; ja/jae default (proves the bound)
        [movsxd idx', idx32 | mov idx'32, idx32]
        lea   base, [rip+...]           ; resolves to __ImageBase (RVA 0)
        [movzx idx'', byte [base + idx' + BYTES]]   ; optional index table
        mov   r32, [base + idx*4 + TABLE]
        add   r64, base
        jmp   r64

    Returns (targets, data_regions) or None. Every register in the chain must
    stay unwritten between its definition and its use, the guard must bound the
    exact register feeding the table index, and every table must lie inside the
    runtime function. A byte index table bounds the dword table by its largest
    entry.
    """
    blob_ranges = _jump_table_blob_ranges(code, begin, range_blobs)
    jump = run[-1]
    dispatch = RegisterExt.full_register(jump.op_register(0))
    position = len(run) - 2
    add_base = None
    while position >= 0:
        item = run[position]
        if (item.mnemonic == Mnemonic.ADD and item.op_count == 2
                and item.op_kind(0) == OpKind.REGISTER
                and item.op_kind(1) == OpKind.REGISTER
                and RegisterExt.full_register(item.op_register(0)) == dispatch):
            add_base = RegisterExt.full_register(item.op_register(1))
            break
        if _writes_full_register(item, dispatch):
            return None
        position -= 1
    if add_base is None:
        return None
    position -= 1
    load_position = None
    while position >= 0:
        item = run[position]
        if _writes_full_register(item, dispatch):
            if (item.mnemonic == Mnemonic.MOV and item.op_count == 2
                    and item.op_kind(1) == OpKind.MEMORY
                    and int(MemorySizeExt.size(item.memory_size)) == 4
                    and RegisterExt.full_register(item.memory_base) == add_base
                    and item.memory_index != Register.NONE
                    and item.memory_index_scale == 4
                    and item.segment_prefix == Register.NONE
                    and _in_blob_ranges(blob_ranges, item.memory_displacement)):
                load_position = position
            break
        if _writes_full_register(item, add_base):
            return None
        position -= 1
    if load_position is None:
        return None
    load = run[load_position]
    index = RegisterExt.full_register(load.memory_index)
    table = load.memory_displacement
    byte_table = None
    base_set = False
    bound = None
    position = load_position - 1
    while position >= 0:
        item = run[position]
        if item.mnemonic in (Mnemonic.JA, Mnemonic.JAE) and position > 0:
            compare = run[position - 1]
            if (compare.mnemonic != Mnemonic.CMP or compare.op_count != 2
                    or compare.op_kind(0) != OpKind.REGISTER
                    or RegisterExt.full_register(compare.op_register(0)) != index
                    or compare.op_kind(1) not in _BOUND_IMMEDIATES):
                return None
            limit = compare.immediate(1) & 0xFFFFFFFF
            bound = limit + 1 if item.mnemonic == Mnemonic.JA else limit
            break
        if _writes_full_register(item, add_base):
            if (base_set or item.mnemonic != Mnemonic.LEA
                    or item.memory_base != Register.RIP
                    or item.memory_index != Register.NONE
                    or item.memory_displacement != 0):
                return None
            base_set = True
        if _writes_full_register(item, index):
            source = None
            if (item.mnemonic in (Mnemonic.MOVSXD, Mnemonic.MOV)
                    and item.op_count == 2 and item.op_kind(1) == OpKind.REGISTER
                    and RegisterExt.size(item.op_register(1)) == 4):
                source = item.op_register(1)    # zero/sign extension of a 32-bit index
            elif (byte_table is None and item.mnemonic == Mnemonic.MOVZX
                    and item.op_count == 2 and item.op_kind(1) == OpKind.MEMORY
                    and int(MemorySizeExt.size(item.memory_size)) == 1
                    and RegisterExt.full_register(item.memory_base) == add_base
                    and item.memory_index != Register.NONE
                    and item.memory_index_scale == 1
                    and item.segment_prefix == Register.NONE
                    and _in_blob_ranges(blob_ranges, item.memory_displacement)):
                if base_set:
                    # Walking backward, the base `lea` must come later: it has
                    # to precede this byte-table read in program order.
                    return None
                byte_table = item.memory_displacement
                source = item.memory_index
            if source is None:
                return None
            index = RegisterExt.full_register(source)
        position -= 1
    if not base_set or bound is None or not 0 < bound <= _TABLE_LIMIT:
        return None
    regions = []
    if byte_table is not None:
        entries = _read_blob_range(blob_ranges, byte_table, bound)
        if entries is None or len(entries) != bound:
            return None
        regions.append((byte_table, bound))
        dword_count = max(entries) + 1
    else:
        dword_count = bound
    table_bytes = _read_blob_range(blob_ranges, table, 4 * dword_count)
    if table_bytes is None or len(table_bytes) != 4 * dword_count:
        return None
    regions.append((table, 4 * dword_count))
    targets = [
        int.from_bytes(table_bytes[4 * slot:4 * slot + 4], "little")
        for slot in range(dword_count)
    ]
    return targets, regions


def decode_with_embedded_jump_tables(
    code: bytes, begin: int, *,
    range_blobs: Sequence[tuple[int, int, bytes]] | None = None,
) -> tuple[tuple[Any, ...], tuple[tuple[int, int], ...]]:
    """Recursive-descent decode of one runtime function whose range embeds
    MSVC x64 dense switch tables (see `_recognize_jump_table`).

    Every byte of the range must be explained: code reachable from the entry
    (following fall-through, in-range direct branches and recognized jump-table
    entries), a jump table whose entry count is proven by its bounds check, or
    INT3/NOP padding. Anything else -- an unrecognized indirect jump, a table or
    target leaving the function, overlapping instructions, code overlapping a
    table, an unexplained byte -- raises DirectControlFlowError, like the strict
    linear decoder. Returns (instructions sorted by address,
    ((table_rva, table_bytes), ...)) for every dword or byte-index table.
    """
    end = begin + len(code)
    blob_ranges = _jump_table_blob_ranges(code, begin, range_blobs)
    decoded: dict[int, Any] = {}
    covered = bytearray(len(code))           # 1 = code, 2 = table data
    tables: dict[int, int] = {}
    pending = [begin]

    while pending:
        ip = pending.pop()
        run: list[Any] = []
        while ip not in decoded:
            if not begin <= ip < end:
                raise DirectControlFlowError(
                    f"runtime function 0x{begin:X} flows outside its range"
                )
            instruction = next(iter(Decoder(64, code[ip - begin:], ip=ip)))
            if instruction.code == 0 or instruction.len <= 0 or ip + instruction.len > end:
                raise DirectControlFlowError(
                    f"undecodable runtime function at RVA 0x{ip:X}"
                )
            span = range(ip - begin, ip - begin + instruction.len)
            if any(covered[offset] for offset in span):
                raise DirectControlFlowError(
                    f"runtime function 0x{begin:X} has overlapping code or "
                    f"table bytes at RVA 0x{ip:X}"
                )
            for offset in span:
                covered[offset] = 1
            decoded[ip] = instruction
            run.append(instruction)
            flow = instruction.flow_control
            if flow in (FlowControl.RETURN, FlowControl.INTERRUPT,
                        FlowControl.EXCEPTION):
                break
            if flow in (FlowControl.UNCONDITIONAL_BRANCH,
                        FlowControl.CONDITIONAL_BRANCH):
                if instruction.op_kind(0) in _NEAR_BRANCH_KINDS:
                    target = instruction.near_branch_target
                    if begin <= target < end:
                        pending.append(target)
                if flow == FlowControl.UNCONDITIONAL_BRANCH:
                    break
            elif flow == FlowControl.INDIRECT_BRANCH:
                if instruction.op_kind(0) != OpKind.REGISTER:
                    break                      # jmp [mem]: leaves the function
                recognized = _recognize_jump_table(
                    run, code, begin, end, range_blobs=blob_ranges
                )
                if recognized is None:
                    raise DirectControlFlowError(
                        f"runtime function 0x{begin:X} has an unrecognized "
                        f"indirect jump at RVA 0x{ip:X}"
                    )
                targets, regions = recognized
                for table, size in regions:
                    if begin <= table and table + size <= end:
                        for offset in range(table - begin, table - begin + size):
                            if covered[offset] == 1:
                                raise DirectControlFlowError(
                                    f"runtime function 0x{begin:X} has code overlapping "
                                    f"the jump table at RVA 0x{table:X}"
                                )
                            covered[offset] = 2
                    tables[table] = max(tables.get(table, 0), size)
                for target in targets:
                    if not _in_blob_ranges(blob_ranges, target):
                        raise DirectControlFlowError(
                            f"runtime function 0x{begin:X} jump-table entry "
                            f"0x{target:X} leaves its range"
                        )
                    if begin <= target < end:
                        pending.append(target)
                break
            ip = ip + instruction.len

    # Bytes outside reachable code and tables must be alignment padding: the
    # whole uncovered run must decode exactly as NOP (any length) / INT3.
    offset = 0
    while offset < len(code):
        if covered[offset]:
            offset += 1
            continue
        stop = offset
        while stop < len(code) and not covered[stop]:
            stop += 1
        cursor = begin + offset
        for filler in Decoder(64, code[offset:stop], ip=cursor):
            if (filler.ip != cursor or filler.code == 0 or filler.len <= 0
                    or filler.mnemonic not in (Mnemonic.NOP, Mnemonic.INT3)):
                raise DirectControlFlowError(
                    f"runtime function 0x{begin:X} has unexplained bytes at RVA "
                    f"0x{cursor:X}"
                )
            cursor += filler.len
        if cursor != begin + stop:
            raise DirectControlFlowError(
                f"runtime function 0x{begin:X} has unexplained bytes at RVA "
                f"0x{cursor:X}"
            )
        offset = stop
    return (
        tuple(decoded[ip] for ip in sorted(decoded)),
        tuple(sorted(tables.items())),
    )


def _decode_runtime(
    sections: Sequence[_Section], begin: int, end: int, *,
    range_blobs: Sequence[tuple[int, int, bytes]] | None = None,
) -> _RuntimeDecode:
    code = _read_executable(
        sections, begin, end - begin, f"runtime function 0x{begin:X}"
    )
    instructions = decode_runtime_instructions(
        code, begin, range_blobs=range_blobs
    )
    return _RuntimeDecode(
        begin, end, instructions,
        frozenset(instruction.ip for instruction in instructions),
    )


def decode_runtime_instructions(
        code: bytes, begin: int, *,
        range_blobs: Sequence[tuple[int, int, bytes]] | None = None) -> tuple[Any, ...]:
    """Decode one runtime function for direct-edge analysis.

    A clean linear decode is used unless the function dispatches through a
    register JMP: then table bytes may have decoded as bogus instructions, so
    the proven recursive-descent decode (every byte explained) is preferred
    when it succeeds. If the linear decode fails, the descent must succeed.
    """
    end = begin + len(code)
    try:
        linear = _decode_runtime_linear(code, begin, end).instructions
    except DirectControlFlowError:
        instructions, _tables = decode_with_embedded_jump_tables(
            code, begin, range_blobs=range_blobs
        )
        return instructions
    if any(
        instruction.flow_control == FlowControl.INDIRECT_BRANCH
        and instruction.op_kind(0) == OpKind.REGISTER
        for instruction in linear
    ):
        try:
            instructions, _tables = decode_with_embedded_jump_tables(
                code, begin, range_blobs=range_blobs
            )
            return instructions
        except DirectControlFlowError:
            pass
    return linear


def _decode_runtime_linear(code: bytes, begin: int, end: int) -> _RuntimeDecode:
    instructions = tuple(Decoder(64, code, ip=begin))
    if not instructions:
        raise DirectControlFlowError(
            f"runtime function 0x{begin:X} contains no instructions"
        )
    cursor = begin
    starts = set()
    for instruction in instructions:
        if instruction.ip != cursor or instruction.code == 0 or instruction.len <= 0:
            raise DirectControlFlowError(
                f"undecodable runtime function at RVA 0x{cursor:X}"
            )
        starts.add(instruction.ip)
        cursor += instruction.len
    if cursor != end:
        raise DirectControlFlowError(
            f"runtime function 0x{begin:X} decoder consumed 0x{cursor - begin:X} "
            f"bytes, expected 0x{end - begin:X}"
        )
    return _RuntimeDecode(begin, end, instructions, frozenset(starts))


def _selected_owner(
    selected: Sequence[SelectedFunctionRange], rva: int
) -> SelectedFunctionRange | None:
    return next((item for item in selected if item.contains(rva)), None)


def _direct_kind(instruction: Any) -> str | None:
    flow = instruction.flow_control
    if flow == FlowControl.CALL:
        return "call"
    if flow == FlowControl.UNCONDITIONAL_BRANCH:
        return "jump"
    if flow == FlowControl.CONDITIONAL_BRANCH:
        return (
            "loop"
            if instruction.mnemonic in _LOOP_MNEMONICS
            else "conditional_jump"
        )
    return None


def _direct_target(instruction: Any, kind: str) -> int:
    if instruction.op_count < 1 or instruction.op_kind(0) not in _NEAR_BRANCH_KINDS:
        raise DirectControlFlowError(
            f"unsupported non-near direct {kind} at RVA 0x{instruction.ip:X}"
        )
    target = int(instruction.near_branch_target)
    _validate_range(target, 1, f"direct {kind} target")
    return target


def _compute_coverage_gaps(
    sections: Sequence[_Section], runtime_ranges: Sequence[tuple[int, int]]
) -> tuple[CoverageGap, ...]:
    gaps = []
    for section in sections:
        if not section.characteristics & IMAGE_SCN_MEM_EXECUTE or not section.raw:
            continue
        start = section.rva
        end = section.mapped_end
        covered = []
        for begin, finish in runtime_ranges:
            overlap_start = max(start, begin)
            overlap_end = min(end, finish)
            if overlap_start < overlap_end:
                covered.append((overlap_start, overlap_end))
        cursor = start
        for begin, finish in covered:
            if cursor < begin:
                gaps.append(CoverageGap(cursor, begin - cursor, section.name))
            cursor = max(cursor, finish)
        if cursor < end:
            gaps.append(CoverageGap(cursor, end - cursor, section.name))
    return tuple(gaps)


def _validate_acknowledgements(
    gaps: Sequence[CoverageGap],
    acknowledgements: Sequence[CoverageGapAcknowledgement],
) -> tuple[CoverageGapAcknowledgement, ...]:
    normalized = []
    identities = set()
    for acknowledgement in acknowledgements:
        if not isinstance(acknowledgement, CoverageGapAcknowledgement):
            raise DirectControlFlowError(
                "coverage acknowledgements must be CoverageGapAcknowledgement"
            )
        _validate_range(
            acknowledgement.rva,
            acknowledgement.size,
            "coverage acknowledgement",
        )
        if (
            not isinstance(acknowledgement.rationale, str)
            or not acknowledgement.rationale.strip()
            or "\0" in acknowledgement.rationale
        ):
            raise DirectControlFlowError(
                "coverage acknowledgement requires a non-NUL rationale"
            )
        identity = (acknowledgement.rva, acknowledgement.size)
        if identity in identities:
            raise DirectControlFlowError("duplicate coverage acknowledgement")
        identities.add(identity)
        normalized.append(acknowledgement)
    gap_identities = {(gap.rva, gap.size) for gap in gaps}
    stale = identities - gap_identities
    if stale:
        rva, size = sorted(stale)[0]
        raise DirectControlFlowError(
            f"coverage acknowledgement 0x{rva:X}+0x{size:X} does not match an exact gap"
        )
    return tuple(sorted(normalized))


def _forwarding_stub_checker(sections, decoded_entries: frozenset[int]):
    """A tail target without its own runtime record is accepted only when it
    is a pdata-less forwarding stub: a single `jmp rel` (chains of up to four)
    ending at a decoded runtime-range entry, or `jmp qword ptr [rip+disp]`
    (an import thunk). Linker-generated `operator delete` / CRT forwarders
    have exactly this shape."""

    def instruction_at(rva: int):
        for size in (6, 5, 2):
            try:
                code = _read_executable(sections, rva, size, f"tail target 0x{rva:X}")
            except DirectControlFlowError:
                continue
            instruction = next(iter(Decoder(64, code, ip=rva)))
            if instruction.code != 0 and instruction.len <= len(code):
                return instruction
        return None

    def check(target: int) -> bool:
        for _ in range(4):
            if target in decoded_entries:
                return True
            instruction = instruction_at(target)
            if instruction is None or instruction.mnemonic != Mnemonic.JMP:
                return False
            if instruction.op_kind(0) in _NEAR_BRANCH_KINDS:
                target = instruction.near_branch_target
                continue
            return (instruction.op_kind(0) == OpKind.MEMORY
                    and instruction.memory_base == Register.RIP
                    and instruction.memory_index == Register.NONE)
        return False

    return check


def _reachable_selected(
    spec: SelectedFunctionRange,
    decoded: _RuntimeDecode,
    policy: TailExitPolicy,
    decoded_entries: frozenset[int],
    forwarding_stub=None,
) -> tuple[frozenset[int], tuple[TailExitApproval, ...]]:
    instruction_by_rva = {instruction.ip: instruction for instruction in decoded.instructions}
    range_ends = frozenset(end for _begin, end in spec.range_bounds)
    previous_by_rva = {
        current.ip: previous
        for previous, current in zip(decoded.instructions, decoded.instructions[1:])
    }
    pending = [spec.rva]
    reachable = set()
    used_approvals = []
    approval_by_edge = {
        (item.function_rva, item.instruction_rva, item.target_rva): item
        for item in policy.approvals
    }

    def enqueue_fallthrough(instruction: Any) -> None:
        next_rva = instruction.ip + instruction.len
        if next_rva not in instruction_by_rva:
            raise DirectControlFlowError(
                f"selected function {spec.name!r} has reachable fallthrough "
                f"outside its extent at RVA 0x{instruction.ip:X}"
            )
        pending.append(next_rva)

    while pending:
        rva = pending.pop()
        if rva in reachable:
            continue
        instruction = instruction_by_rva.get(rva)
        if instruction is None:
            raise DirectControlFlowError(
                f"selected function {spec.name!r} reaches non-instruction RVA 0x{rva:X}"
            )
        reachable.add(rva)
        flow = instruction.flow_control
        kind = _direct_kind(instruction)
        if kind == "call":
            target = _direct_target(instruction, kind)
            if spec.contains(target):
                pending.append(target)
            enqueue_fallthrough(instruction)
        elif kind == "jump":
            target = _direct_target(instruction, kind)
            if spec.contains(target):
                pending.append(target)
                continue
            approval = approval_by_edge.get((spec.rva, instruction.ip, target))
            if approval is None:
                raise DirectControlFlowError(
                    f"selected function {spec.name!r} has unapproved direct tail exit "
                    f"at RVA 0x{instruction.ip:X} to RVA 0x{target:X}"
                )
            if target not in decoded_entries and not (
                    forwarding_stub is not None and forwarding_stub(target)):
                raise DirectControlFlowError(
                    f"approved tail exit for {spec.name!r} does not target a known "
                    "decoded range entry"
                )
            used_approvals.append(approval)
        elif kind in {"conditional_jump", "loop"}:
            target = _direct_target(instruction, kind)
            if not spec.contains(target):
                raise DirectControlFlowError(
                    f"selected function {spec.name!r} has reachable {kind} exit "
                    f"at RVA 0x{instruction.ip:X} to RVA 0x{target:X}"
                )
            pending.append(target)
            enqueue_fallthrough(instruction)
        elif flow == FlowControl.INDIRECT_CALL:
            enqueue_fallthrough(instruction)
        elif flow == FlowControl.INDIRECT_BRANCH:
            pass
        elif flow == FlowControl.RETURN:
            pass
        elif flow == FlowControl.NEXT:
            previous = previous_by_rva.get(instruction.ip)
            if (instruction.mnemonic == Mnemonic.NOP
                    and instruction.ip + instruction.len in range_ends
                    and instruction.ip + instruction.len not in instruction_by_rva
                    and previous is not None
                    and previous.mnemonic == Mnemonic.CALL
                    and previous.ip + previous.len == instruction.ip):
                # Final `call <no-return>; nop`: the lift turns this NOP into
                # a fail-fast trap, like INT3 call padding.
                continue
            enqueue_fallthrough(instruction)
        elif flow in {FlowControl.EXCEPTION, FlowControl.INTERRUPT}:
            pass
        else:
            raise DirectControlFlowError(
                f"selected function {spec.name!r} uses unsupported control flow "
                f"at RVA 0x{instruction.ip:X}"
            )
    return frozenset(reachable), tuple(sorted(set(used_approvals)))


def _validate_direct_targets(
    decodes: Sequence[_RuntimeDecode],
    selected: Sequence[SelectedFunctionRange],
) -> None:
    """Reject every decoded direct edge that violates entry boundaries."""

    all_instruction_starts = {
        instruction.ip
        for decoded in decodes
        for instruction in decoded.instructions
    }
    for decoded in decodes:
        for instruction in decoded.instructions:
            kind = _direct_kind(instruction)
            if kind is None:
                continue
            target = _direct_target(instruction, kind)
            source_selected = _selected_owner(selected, instruction.ip)
            target_selected = _selected_owner(selected, target)
            same_selected = (
                source_selected is not None
                and target_selected is not None
                and source_selected is target_selected
            )
            if (
                target_selected is not None
                and target != target_selected.rva
                and not same_selected
            ):
                raise DirectControlFlowError(
                    f"direct {kind} at RVA 0x{instruction.ip:X} enters selected "
                    f"function {target_selected.name!r} at interior RVA 0x{target:X}"
                )
            target_runtime = next(
                (
                    item
                    for item in decodes
                    if item.begin_rva <= target < item.end_rva
                ),
                None,
            )
            if target_runtime is not None and target not in all_instruction_starts:
                raise DirectControlFlowError(
                    f"direct {kind} at RVA 0x{instruction.ip:X} targets "
                    f"non-instruction RVA 0x{target:X}"
                )


def analyze_direct_control_flow(
    parsed: Any,
    selected_specs: Sequence[Any],
    *,
    tail_exit_policy: TailExitPolicy = TailExitPolicy(),
    coverage_acknowledgements: Sequence[CoverageGapAcknowledgement] = (),
    production: bool = True,
) -> DirectControlFlowProof:
    """Analyze direct x64 transfers that could bypass selected entry patches.

    ``selected_specs`` accepts :class:`SelectedFunctionRange` or structural
    records such as ``virtualization_plan.FunctionSpec``.  Production mode
    rejects unacknowledged executable coverage gaps.  Exact acknowledgements
    waive that gate but remain visible and never turn coverage into a proof.
    """

    if not isinstance(tail_exit_policy, TailExitPolicy):
        raise DirectControlFlowError("tail_exit_policy must be TailExitPolicy")
    sections = _normalize_sections(parsed)
    selected = _normalize_selected(selected_specs)
    runtime_ranges = _normalize_runtime_functions(parsed)

    exact_runtime = set(runtime_ranges)
    extra_selected_ranges = []
    for spec in selected:
        for range_rva, range_size in spec.ranges:
            range_end = range_rva + range_size
            if (range_rva, range_end) in exact_runtime:
                continue
            for begin, end in runtime_ranges:
                if begin < range_end and range_rva < end:
                    raise DirectControlFlowError(
                        f"selected function {spec.name!r} partially overlaps runtime "
                        f"function 0x{begin:X}..0x{end:X}"
                    )
            extra_selected_ranges.append((range_rva, range_end))

    def jump_table_context(begin: int, end: int):
        owner = next(
            (
                spec for spec in selected
                if (begin, end) in spec.range_bounds
            ),
            None,
        )
        if owner is None or len(owner.ranges) == 1:
            return None
        return tuple(
            (
                range_rva,
                range_rva + range_size,
                _read_executable(
                    sections, range_rva, range_size,
                    f"selected function {owner.name!r} range",
                ),
            )
            for range_rva, range_size in owner.ranges
        )

    runtime_decodes = tuple(
        _decode_runtime(
            sections, begin, end, range_blobs=jump_table_context(begin, end)
        )
        for begin, end in runtime_ranges
    )
    extra_selected_ranges = tuple(extra_selected_ranges)
    selected_decodes = tuple(
        _decode_runtime(sections, begin, end)
        for begin, end in extra_selected_ranges
    )
    decodes = tuple(
        sorted((*runtime_decodes, *selected_decodes), key=lambda item: item.begin_rva)
    )
    _validate_direct_targets(decodes, selected)
    decoded_by_begin = {item.begin_rva: item for item in decodes}
    decoded_entries = frozenset(decoded_by_begin)

    def selected_decode(spec: SelectedFunctionRange) -> _RuntimeDecode:
        instructions = tuple(sorted(
            (
                instruction
                for range_rva, _range_size in spec.ranges
                for instruction in decoded_by_begin[range_rva].instructions
            ),
            key=lambda instruction: instruction.ip,
        ))
        return _RuntimeDecode(
            spec.rva,
            spec.end_rva,
            instructions,
            frozenset(instruction.ip for instruction in instructions),
        )

    selected_reachable = {}
    selected_flows = []
    used_approvals = set()
    forwarding_stub = _forwarding_stub_checker(sections, decoded_entries)
    for spec in selected:
        reachable, approvals = _reachable_selected(
            spec, selected_decode(spec), tail_exit_policy, decoded_entries,
            forwarding_stub,
        )
        selected_reachable[spec.rva] = reachable
        used_approvals.update(approvals)
        selected_flows.append(
            SelectedFunctionFlow(
                spec.name,
                spec.rva,
                spec.size,
                tuple(sorted(reachable)),
                approvals,
            )
        )
    stale_approvals = set(tail_exit_policy.approvals) - used_approvals
    if stale_approvals:
        stale = sorted(stale_approvals)[0]
        raise DirectControlFlowError(
            f"tail-exit approval at RVA 0x{stale.instruction_rva:X} was not "
            "consumed by a reachable exact edge"
        )

    direct = []
    indirect = []
    runtime_range_set = set(runtime_ranges)
    for decoded in decodes:
        for instruction in decoded.instructions:
            source_selected = _selected_owner(selected, instruction.ip)
            reachable = bool(
                source_selected
                and instruction.ip in selected_reachable[source_selected.rva]
            )
            kind = _direct_kind(instruction)
            if kind is not None:
                target = _direct_target(instruction, kind)
                target_selected = _selected_owner(selected, target)
                direct.append(
                    DirectControlTransfer(
                        source_rva=instruction.ip,
                        source_range_begin_rva=decoded.begin_rva,
                        source_has_runtime_function=(
                            (decoded.begin_rva, decoded.end_rva)
                            in runtime_range_set
                        ),
                        kind=kind,
                        target_rva=target,
                        source_selected_name=(
                            source_selected.name if source_selected else None
                        ),
                        target_selected_name=(
                            target_selected.name if target_selected else None
                        ),
                        target_is_selected_entry=bool(
                            target_selected and target == target_selected.rva
                        ),
                        reachable_from_selected_entry=reachable,
                    )
                )
            elif instruction.flow_control in {
                FlowControl.INDIRECT_CALL,
                FlowControl.INDIRECT_BRANCH,
            }:
                indirect.append(
                    IndirectControlTransfer(
                        source_rva=instruction.ip,
                        source_range_begin_rva=decoded.begin_rva,
                        source_has_runtime_function=(
                            (decoded.begin_rva, decoded.end_rva)
                            in runtime_range_set
                        ),
                        kind=(
                            "indirect_call"
                            if instruction.flow_control == FlowControl.INDIRECT_CALL
                            else "indirect_jump"
                        ),
                        source_selected_name=(
                            source_selected.name if source_selected else None
                        ),
                        reachable_from_selected_entry=reachable,
                    )
                )

    decoded_ranges = tuple(
        (item.begin_rva, item.end_rva) for item in decodes
    )
    gaps = _compute_coverage_gaps(sections, decoded_ranges)
    acknowledgements = _validate_acknowledgements(
        gaps, coverage_acknowledgements
    )
    acknowledged_ids = {(item.rva, item.size) for item in acknowledgements}
    unacknowledged = tuple(
        gap for gap in gaps if (gap.rva, gap.size) not in acknowledged_ids
    )
    if production and unacknowledged:
        first = unacknowledged[0]
        flags = " ".join(
            f"--virtualization-gap 0x{gap.rva:X}:0x{gap.size:X}:REASON"
            for gap in unacknowledged)
        raise CoverageGapError(
            unacknowledged,
            f"production direct-control analysis has unacknowledged executable "
            f"coverage gap 0x{first.rva:X}+0x{first.size:X}: "
            f"{len(unacknowledged)} executable region(s) have no unwind records "
            "and need your acknowledgement that nothing enters a virtualized "
            f"function through them. Replace REASON and add: {flags}",
        )

    limitations = [_INDIRECT_LIMITATION]
    if gaps:
        limitations.append(_COVERAGE_LIMITATION)
    return DirectControlFlowProof(
        version=PROOF_VERSION,
        selected_functions=selected,
        decoded_runtime_functions=tuple(
            DecodedRuntimeFunction(
                item.begin_rva, item.end_rva, len(item.instructions)
            )
            for item in runtime_decodes
        ),
        direct_transfers=tuple(direct),
        indirect_transfers=tuple(indirect),
        selected_flows=tuple(selected_flows),
        coverage_gaps=gaps,
        acknowledged_coverage_gaps=acknowledgements,
        direct_runtime_coverage_complete=not gaps,
        direct_reference_gate_passed=not unacknowledged,
        indirect_target_closure_proven=False,
        limitations=tuple(limitations),
    )


__all__ = [
    "CoverageGap",
    "CoverageGapAcknowledgement",
    "CoverageGapError",
    "DecodedRuntimeFunction",
    "DirectControlFlowError",
    "DirectControlFlowProof",
    "DirectControlTransfer",
    "IndirectControlTransfer",
    "SelectedFunctionFlow",
    "SelectedFunctionRange",
    "TailExitApproval",
    "TailExitPolicy",
    "analyze_direct_control_flow",
]
