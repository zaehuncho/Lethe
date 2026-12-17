"""Read-only discovery and lift-coverage reporting for x64 PE functions.

Candidate extents come from validated AMD64 runtime-function records. Exported
leaf functions without unwind metadata get one deliberately narrow exception:
they may be decoded linearly through a plain ``RET`` under a small byte cap and
are always labelled heuristic. This module never mutates a PE or invokes the
packer pipeline.
"""
from __future__ import annotations

import bisect
import json
import os
import re
import struct
from dataclasses import dataclass
from typing import Any, Sequence

from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind

try:
    from . import direct_control_flow, exception_policy, x64_lifter
except ImportError:  # standalone tools/tests
    import direct_control_flow  # type: ignore
    import exception_policy  # type: ignore
    import x64_lifter  # type: ignore

try:
    from daedalus import daedalus_asm
except ImportError:  # standalone tests
    import daedalus_asm  # type: ignore


REPORT_SCHEMA = "lethe.virtualization-report"
REPORT_VERSION = 1
SELECTION_SCHEMA = "lethe.virtualization-selection"
SELECTION_VERSION = 1
DEFAULT_LEAF_CAP = 64
MAX_LEAF_CAP = 256
IMAGE_SCN_MEM_EXECUTE = 0x20000000
_RVA_LIMIT = 0x1_0000_0000
_MAX_EXPORTS = 1_000_000
_MAX_EXPORT_NAME = 4096
_MAP_ENTRY = re.compile(
    r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}\s+"
    r"(?P<name>\S+)\s+(?P<va>[0-9A-Fa-f]{8,16})(?P<tail>.*)$"
)
_MAP_ADDRESS_PREFIX = re.compile(r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}\b")
_MAP_CATCH_LABEL = re.compile(r"^__catch\$.+\$[0-9]+$")
_UNWIND_FLAG_NAMES = (
    (0x1, "EHANDLER"),
    (0x2, "UHANDLER"),
    (0x4, "CHAININFO"),
    (0x8, "LARGE_PROLOG_V3"),
)


class FunctionDiscoveryError(ValueError):
    """Input metadata cannot support a deterministic read-only report."""


@dataclass(frozen=True, order=True)
class ExportSymbol:
    name: str
    ordinal: int
    rva: int


@dataclass(frozen=True, order=True)
class MapSymbol:
    name: str
    rva: int
    module: str = ""
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class UnsupportedInstruction:
    rva: int
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {"rva": self.rva, "text": self.text}


@dataclass(frozen=True, order=True)
class CoverageGap:
    rva: int
    size: int
    section_name: str

    def to_dict(self) -> dict[str, Any]:
        return {"rva": self.rva, "section": self.section_name, "size": self.size}


@dataclass(frozen=True)
class FunctionCandidate:
    name: str
    source: str
    rva: int
    size: int
    extent_kind: str
    exact_extent: bool
    heuristic: bool
    unwind_flags: int
    unwind_flag_names: tuple[str, ...]
    liftable: bool
    rejection_reason: str | None
    first_unsupported_instruction: UnsupportedInstruction | None
    direct_control_proof_status: str
    direct_control_rejection_reason: str | None
    direct_reference_gate_passed: bool
    executable_coverage_gaps: tuple[CoverageGap, ...]
    indirect_target_closure_proven: bool
    internal_direct_call_count: int = 0
    max_internal_call_depth: int = 0
    native_call_count: int = 0
    module: str = ""
    aliases: tuple[str, ...] = ()
    ranges: tuple[tuple[int, int], ...] = ()

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        object.__setattr__(self, "ranges", tuple(sorted(ranges)))

    @property
    def code_size(self) -> int:
        return sum(size for _rva, size in self.ranges)

    def to_dict(self) -> dict[str, Any]:
        return {
            "aliases": list(self.aliases),
            "native_call_count": self.native_call_count,
            "direct_control_proof_status": self.direct_control_proof_status,
            "direct_control_rejection_reason": self.direct_control_rejection_reason,
            "direct_reference_gate_passed": self.direct_reference_gate_passed,
            "exact_extent": self.exact_extent,
            "executable_coverage_gaps": [
                gap.to_dict() for gap in self.executable_coverage_gaps
            ],
            "extent_kind": self.extent_kind,
            "first_unsupported_instruction": (
                self.first_unsupported_instruction.to_dict()
                if self.first_unsupported_instruction else None
            ),
            "heuristic": self.heuristic,
            "indirect_target_closure_proven": self.indirect_target_closure_proven,
            "internal_direct_call_count": self.internal_direct_call_count,
            "liftable": self.liftable,
            "max_internal_call_depth": self.max_internal_call_depth,
            "module": self.module,
            "name": self.name,
            "rejection_reason": self.rejection_reason,
            "rva": self.rva,
            "size": self.size,
            "source": self.source,
            "unwind_flag_names": list(self.unwind_flag_names),
            "unwind_flags": self.unwind_flags,
            **(
                {"ranges": [
                    {"rva": rva, "size": size} for rva, size in self.ranges
                ]}
                if len(self.ranges) > 1 else {}
            ),
        }


@dataclass(frozen=True)
class FunctionDiscoveryReport:
    image_path: str
    image_base: int
    size_of_image: int
    candidates: tuple[FunctionCandidate, ...]
    executable_coverage_gaps: tuple[CoverageGap, ...]
    direct_control_analysis_status: str
    direct_control_analysis_error: str | None
    indirect_target_closure_proven: bool = False
    schema: str = REPORT_SCHEMA
    version: int = REPORT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "direct_control_analysis_error": self.direct_control_analysis_error,
            "direct_control_analysis_status": self.direct_control_analysis_status,
            "executable_coverage_gaps": [
                gap.to_dict() for gap in self.executable_coverage_gaps
            ],
            "image": {
                "image_base": self.image_base,
                "path": self.image_path,
                "size_of_image": self.size_of_image,
            },
            "indirect_target_closure_proven": self.indirect_target_closure_proven,
            "schema": self.schema,
            "version": self.version,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def starter_selection_manifest(self) -> dict[str, Any]:
        functions = [
            {
                "name": item.name,
                "rva": item.rva,
                "size": item.size,
                **(
                    {"ranges": [
                        {"rva": rva, "size": size} for rva, size in item.ranges
                    ]}
                    if len(item.ranges) > 1 else {}
                ),
            }
            for item in self.candidates
            if (
                item.exact_extent
                and item.liftable
                and item.direct_control_proof_status == "passed"
            )
        ]
        return {
            "functions": functions,
            "schema": SELECTION_SCHEMA,
            "source_image": self.image_path,
            "version": SELECTION_VERSION,
        }


@dataclass(frozen=True)
class _RuntimeRange:
    begin: int
    end: int
    unwind_flags: int
    unwind_info_rva: int = 0
    chain_parent: tuple[int, int, int] | None = None


@dataclass(frozen=True)
class _Extent:
    name: str
    source: str
    rva: int
    size: int
    extent_kind: str
    exact: bool
    heuristic: bool
    unwind_flags: int
    unresolved_reason: str | None = None
    unwind_info_rva: int = 0
    module: str = ""
    aliases: tuple[str, ...] = ()
    ranges: tuple[tuple[int, int], ...] = ()
    # (begin, end, unwind_info_rva) of every RUNTIME_FUNCTION behind `ranges`.
    range_records: tuple[tuple[int, int, int], ...] = ()

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        object.__setattr__(self, "ranges", tuple(sorted(ranges)))


@dataclass(frozen=True)
class _DirectEdge:
    source_rva: int
    target_rva: int
    kind: str


def _validate_image(parsed: Any) -> tuple[Any, ...]:
    try:
        image_base = parsed.image_base
        size_of_image = parsed.size_of_image
        sections = tuple(parsed.sections)
    except (AttributeError, TypeError) as exc:
        raise FunctionDiscoveryError("ParsedPE image metadata is required") from exc
    if (type(image_base) is not int or image_base < 0
            or type(size_of_image) is not int or not 0 < size_of_image <= _RVA_LIMIT):
        raise FunctionDiscoveryError("invalid ParsedPE image geometry")
    if not sections:
        raise FunctionDiscoveryError("ParsedPE must contain sections")
    ordered = sorted(sections, key=lambda item: item.rva)
    previous_end = 0
    for section in ordered:
        try:
            name = section.name
            rva = section.rva
            virtual_size = section.virtual_size
            raw = section.raw
            characteristics = section.characteristics
        except AttributeError as exc:
            raise FunctionDiscoveryError("invalid ParsedPE section record") from exc
        if (not isinstance(name, str) or type(rva) is not int
                or type(virtual_size) is not int or virtual_size < 0
                or not isinstance(raw, (bytes, bytearray, memoryview))
                or type(characteristics) is not int):
            raise FunctionDiscoveryError("invalid ParsedPE section record")
        mapped_size = max(virtual_size, len(raw))
        end = rva + mapped_size
        if rva <= 0 or mapped_size <= 0 or end > size_of_image or end > _RVA_LIMIT:
            raise FunctionDiscoveryError(f"invalid section range for {name!r}")
        if rva < previous_end:
            raise FunctionDiscoveryError("ParsedPE sections overlap")
        previous_end = end
    return tuple(ordered)


def _runtime_ranges(parsed: Any, sections: Sequence[Any]) -> tuple[_RuntimeRange, ...]:
    try:
        records = tuple(parsed.runtime_functions)
        pdata_count = parsed.pdata_count
        pdata_rva = parsed.pdata_rva
    except (AttributeError, TypeError) as exc:
        raise FunctionDiscoveryError(
            "strict runtime-function inventory is required") from exc
    if type(pdata_count) is not int or pdata_count != len(records):
        raise FunctionDiscoveryError("runtime-function count does not match inventory")
    if records and (type(pdata_rva) is not int or pdata_rva <= 0):
        raise FunctionDiscoveryError("nonempty runtime-function inventory lacks pdata RVA")
    if not records and pdata_rva != 0:
        raise FunctionDiscoveryError("empty runtime-function inventory must use pdata RVA zero")

    result = []
    previous_end = 0
    for record in records:
        try:
            begin = record.begin_rva
            end = record.end_rva
            flags = record.unwind_flags
        except AttributeError as exc:
            raise FunctionDiscoveryError("invalid runtime-function record") from exc
        if (type(begin) is not int or type(end) is not int or type(flags) is not int
                or begin <= 0 or end <= begin or end > parsed.size_of_image
                or flags < 0 or flags & ~0xF):
            raise FunctionDiscoveryError("invalid runtime-function record")
        if begin < previous_end:
            raise FunctionDiscoveryError("runtime-function ranges overlap or are unsorted")
        _read_executable(sections, begin, end - begin, "runtime function")
        parent = getattr(record, "chain_parent", None)
        parent_identity = None
        if parent is not None:
            parent_identity = (
                parent.begin_rva, parent.end_rva, parent.unwind_info_rva,
            )
        result.append(_RuntimeRange(
            begin, end, flags, int(getattr(record, "unwind_info_rva", 0) or 0),
            parent_identity))
        previous_end = end
    return tuple(result)


def stack_probe_rvas(sections: Sequence[Any], code: bytes, base: int,
                     ranges) -> frozenset[int]:
    """Direct callees of ``code`` that are byte-exact MSVC ``__chkstk``."""
    return x64_lifter.stack_probe_targets(
        code, base,
        lambda rva, size: _read_executable(sections, rva, size, "stack probe"),
        ranges=ranges,
    )


def _read_executable(
        sections: Sequence[Any], rva: int, size: int, label: str) -> bytes:
    if type(rva) is not int or type(size) is not int or rva <= 0 or size <= 0:
        raise FunctionDiscoveryError(f"invalid {label} range")
    end = rva + size
    owner = next(
        (section for section in sections
         if section.rva <= rva
         and end <= section.rva + max(section.virtual_size, len(section.raw))),
        None,
    )
    if owner is None:
        raise FunctionDiscoveryError(f"{label} is not contained in one section")
    if not owner.characteristics & IMAGE_SCN_MEM_EXECUTE:
        raise FunctionDiscoveryError(f"{label} is not executable")
    if end > owner.rva + len(owner.raw):
        raise FunctionDiscoveryError(f"{label} is not fully file-backed")
    offset = rva - owner.rva
    return bytes(owner.raw[offset:offset + size])


def _slice_at_rva(sections: Sequence[Any], rva: int, size: int, label: str) -> bytes:
    if rva <= 0 or size <= 0 or rva + size > _RVA_LIMIT:
        raise FunctionDiscoveryError(f"invalid {label} range")
    cursor = rva
    end = rva + size
    output = bytearray()
    while cursor < end:
        owner = next(
            (section for section in sections
             if section.rva <= cursor < section.rva + len(section.raw)),
            None,
        )
        if owner is None:
            raise FunctionDiscoveryError(f"{label} is not fully file-backed")
        take = min(end - cursor, owner.rva + len(owner.raw) - cursor)
        offset = cursor - owner.rva
        output += bytes(owner.raw[offset:offset + take])
        cursor += take
    return bytes(output)


def _read_c_string(sections: Sequence[Any], rva: int, label: str) -> str:
    data = bytearray()
    for offset in range(_MAX_EXPORT_NAME + 1):
        byte = _slice_at_rva(sections, rva + offset, 1, label)[0]
        if byte == 0:
            if not data:
                raise FunctionDiscoveryError(f"{label} is empty")
            try:
                return data.decode("ascii")
            except UnicodeDecodeError as exc:
                raise FunctionDiscoveryError(f"{label} is not ASCII") from exc
        data.append(byte)
    raise FunctionDiscoveryError(f"{label} exceeds {_MAX_EXPORT_NAME} bytes")


def parse_pe_exports(parsed: Any) -> tuple[ExportSymbol, ...]:
    """Strictly read the PE export directory named and ordinal entries."""
    sections = _validate_image(parsed)
    path = getattr(parsed, "path", None)
    if not isinstance(path, str) or not path or not os.path.isfile(path):
        raise FunctionDiscoveryError("ParsedPE path is required to read exports")
    try:
        with open(path, "rb") as stream:
            image = stream.read()
        if len(image) < 0x40 or image[:2] != b"MZ":
            raise FunctionDiscoveryError("input lacks a DOS header")
        e_lfanew, = struct.unpack_from("<I", image, 0x3C)
        if e_lfanew + 24 > len(image) or image[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise FunctionDiscoveryError("input lacks a PE header")
        file_header = e_lfanew + 4
        optional = file_header + 20
        optional_size, = struct.unpack_from("<H", image, file_header + 16)
        if optional + optional_size > len(image) or optional_size < 0x78:
            raise FunctionDiscoveryError("input has a truncated optional header")
        if struct.unpack_from("<H", image, file_header)[0] != 0x8664:
            raise FunctionDiscoveryError("input is not AMD64")
        if struct.unpack_from("<H", image, optional)[0] != 0x20B:
            raise FunctionDiscoveryError("input is not PE32+")
        directory_count, = struct.unpack_from("<I", image, optional + 0x6C)
        if directory_count == 0:
            return ()
        if optional + 0x78 > optional + optional_size:
            raise FunctionDiscoveryError("input lacks an export directory slot")
        export_rva, export_size = struct.unpack_from("<II", image, optional + 0x70)
    except (OSError, struct.error) as exc:
        raise FunctionDiscoveryError(f"cannot read PE export directory: {exc}") from exc

    if export_rva == 0 and export_size == 0:
        return ()
    if export_rva <= 0 or export_size < 40 or export_rva + export_size > parsed.size_of_image:
        raise FunctionDiscoveryError("malformed PE export-directory range")
    directory = _slice_at_rva(sections, export_rva, 40, "export directory")
    (_characteristics, _timestamp, _major, _minor, _dll_name_rva, ordinal_base,
     function_count, name_count, functions_rva, names_rva,
     ordinals_rva) = struct.unpack("<IIHHIIIIIII", directory)
    if function_count > _MAX_EXPORTS or name_count > function_count:
        raise FunctionDiscoveryError("malformed PE export-table counts")
    if function_count == 0:
        if name_count:
            raise FunctionDiscoveryError("named exports exist without function slots")
        return ()
    if functions_rva == 0 or (name_count and (names_rva == 0 or ordinals_rva == 0)):
        raise FunctionDiscoveryError("malformed PE export-table pointers")
    functions = struct.unpack(
        f"<{function_count}I",
        _slice_at_rva(sections, functions_rva, function_count * 4, "export address table"),
    )
    names_by_index: dict[int, str] = {}
    seen_names: set[str] = set()
    if name_count:
        name_rvas = struct.unpack(
            f"<{name_count}I",
            _slice_at_rva(sections, names_rva, name_count * 4, "export name table"),
        )
        ordinals = struct.unpack(
            f"<{name_count}H",
            _slice_at_rva(sections, ordinals_rva, name_count * 2, "export ordinal table"),
        )
        for index, name_rva in zip(ordinals, name_rvas):
            if index >= function_count or index in names_by_index:
                raise FunctionDiscoveryError("ambiguous PE export ordinal binding")
            name = _read_c_string(sections, name_rva, "export name")
            if name in seen_names:
                raise FunctionDiscoveryError(f"duplicate PE export name {name!r}")
            names_by_index[index] = name
            seen_names.add(name)

    exports = []
    seen_rvas: dict[int, str] = {}
    for index, target_rva in enumerate(functions):
        if target_rva == 0:
            continue
        name = names_by_index.get(index, f"ordinal_{ordinal_base + index}")
        if export_rva <= target_rva < export_rva + export_size:
            _read_c_string(sections, target_rva, f"forwarder for {name!r}")
            continue
        if target_rva >= parsed.size_of_image:
            raise FunctionDiscoveryError(f"export {name!r} target is outside SizeOfImage")
        previous = seen_rvas.get(target_rva)
        if previous is not None:
            raise FunctionDiscoveryError(
                f"ambiguous export aliases {previous!r} and {name!r} at RVA "
                f"0x{target_rva:X}")
        seen_rvas[target_rva] = name
        exports.append(ExportSymbol(name, ordinal_base + index, target_rva))
    return tuple(sorted(exports, key=lambda item: (item.rva, item.name, item.ordinal)))


def parse_msvc_map(
        text: str, *, image_base: int,
        runtime_ranges: Sequence[_RuntimeRange]) -> tuple[MapSymbol, ...]:
    """Bind MSVC MAP ``f`` symbols only to exact runtime-function starts."""
    if not isinstance(text, str):
        raise FunctionDiscoveryError("MSVC MAP text must be a string")
    if "Publics by Value" not in text and "Static symbols" not in text:
        raise FunctionDiscoveryError("MSVC MAP lacks a symbol table header")
    by_begin = {record.begin: record for record in runtime_ranges}
    bindings: dict[int, MapSymbol] = {}
    names: dict[str, int] = {}
    in_symbols = False
    for line_number, line in enumerate(text.splitlines(), 1):
        if "Publics by Value" in line or "Static symbols" in line:
            in_symbols = True
            continue
        if not in_symbols:
            continue
        match = _MAP_ENTRY.match(line)
        if match is None:
            if _MAP_ADDRESS_PREFIX.match(line):
                raise FunctionDiscoveryError(
                    f"malformed MSVC MAP symbol line {line_number}")
            continue
        tail_tokens = match.group("tail").split()
        if "f" not in tail_tokens:
            continue
        name = match.group("name")
        module = tail_tokens[-1] if tail_tokens[-1] not in {"f", "i"} else ""
        va = int(match.group("va"), 16)
        if va < image_base or va - image_base >= _RVA_LIMIT:
            raise FunctionDiscoveryError(
                f"MSVC MAP function {name!r} has an invalid Rva+Base value")
        rva = va - image_base
        if rva in by_begin:
            previous = bindings.get(rva)
            prior_rva = names.get(name)
            if prior_rva is not None and prior_rva != rva:
                raise FunctionDiscoveryError(
                    f"ambiguous MSVC MAP symbol {name!r} binds multiple RVAs")
            if previous is None:
                bindings[rva] = MapSymbol(name, rva, module)
            else:
                same_module = (
                    previous.module and module
                    and previous.module.casefold() == module.casefold()
                )
                if previous.module and module and not same_module:
                    raise FunctionDiscoveryError(
                        f"ambiguous MSVC MAP modules for {name!r} at RVA 0x{rva:X}")
                if name not in (previous.name, *previous.aliases) and not same_module:
                    raise FunctionDiscoveryError(
                        f"ambiguous MSVC MAP symbols {previous.name!r} and {name!r} "
                        f"at RVA 0x{rva:X}")
                aliases = tuple(sorted({*previous.aliases, name} - {previous.name}))
                bindings[rva] = MapSymbol(previous.name, rva, previous.module or module, aliases)
            names[name] = rva
            continue
        interior = next(
            (record for record in runtime_ranges if record.begin < rva < record.end),
            None,
        )
        if interior is not None:
            # MSVC can publish a catch funclet label after the native prolog.
            # It is an interior label and never a separately selectable extent.
            if module and _MAP_CATCH_LABEL.fullmatch(name):
                continue
            raise FunctionDiscoveryError(
                f"MSVC MAP function {name!r} points inside runtime function "
                f"0x{interior.begin:X}..0x{interior.end:X}")
    return tuple(bindings[rva] for rva in sorted(bindings))


def _heuristic_leaf_extent(
        sections: Sequence[Any], rva: int, cap: int) -> tuple[int, str | None]:
    owner = next(
        (section for section in sections
         if section.rva <= rva < section.rva + len(section.raw)),
        None,
    )
    if owner is None or not owner.characteristics & IMAGE_SCN_MEM_EXECUTE:
        return 0, "export entry is not file-backed executable code"
    available = min(cap, owner.rva + len(owner.raw) - rva)
    code = bytes(owner.raw[rva - owner.rva:rva - owner.rva + available])
    cursor = rva
    for instruction in Decoder(64, code, ip=rva):
        if instruction.ip != cursor or instruction.code == 0 or instruction.len <= 0:
            return 0, f"invalid instruction at RVA 0x{cursor:X}"
        cursor += instruction.len
        if instruction.flow_control == FlowControl.RETURN:
            if instruction.mnemonic != Mnemonic.RET or instruction.op_count != 0:
                return 0, f"non-plain RET at RVA 0x{instruction.ip:X}"
            return cursor - rva, None
        if instruction.flow_control != FlowControl.NEXT:
            return 0, (
                f"control transfer {instruction} before plain RET at RVA "
                f"0x{instruction.ip:X}"
            )
        if cursor - rva >= cap:
            break
    return 0, f"no plain RET within {cap}-byte heuristic cap"


def _flag_names(flags: int) -> tuple[str, ...]:
    return tuple(name for bit, name in _UNWIND_FLAG_NAMES if flags & bit)


def _strict_decode(
        code: bytes, rva: int,
        ranges: tuple[tuple[int, int], ...] | None = None,
) -> tuple[tuple[Any, ...], str | None, UnsupportedInstruction | None]:
    ranges = ranges or ((rva, len(code)),)
    instructions = []
    starts = set()
    finals = []
    offset = 0
    for begin, size in ranges:
        fragment = tuple(Decoder(64, code[offset:offset + size], ip=begin))
        if not fragment:
            return (), "declared extent contains no instructions", None
        cursor = begin
        for instruction in fragment:
            if instruction.ip != cursor or instruction.code == 0 or instruction.len <= 0:
                return (
                    tuple(instructions),
                    f"invalid instruction at RVA 0x{cursor:X}",
                    UnsupportedInstruction(instruction.ip, str(instruction)),
                )
            starts.add(instruction.ip)
            cursor += instruction.len
        if cursor != begin + size:
            return (
                tuple(instructions),
                f"decoder consumed 0x{cursor - begin:X} bytes, expected 0x{size:X}",
                None,
            )
        instructions.extend(fragment)
        finals.append((begin + size, fragment[-1], fragment[-2] if len(fragment) > 1 else None))
        offset += size
    instructions = tuple(instructions)

    def owned(target: int) -> bool:
        return any(begin <= target < begin + size for begin, size in ranges)
    for instruction in instructions:
        if instruction.mnemonic == Mnemonic.JMP:
            # A top-level tail jump to another function (direct, or through
            # an image pointer slot): the lift proves the frame is torn down
            # and the direct-control proof requires an approved target.
            try:
                if x64_lifter._tail_exit_kind(
                        instruction, rva, rva + len(code), contains=owned):
                    continue
            except x64_lifter.LiftUnsupported as exc:
                return (
                    instructions, str(exc),
                    UnsupportedInstruction(instruction.ip, str(instruction)),
                )
        if instruction.mnemonic == Mnemonic.JMP or instruction.mnemonic in x64_lifter._CC:
            if instruction.op_kind(0) != OpKind.NEAR_BRANCH64:
                return (
                    instructions,
                    f"indirect or non-near branch at RVA 0x{instruction.ip:X}",
                    UnsupportedInstruction(instruction.ip, str(instruction)),
                )
            target = instruction.near_branch_target
            if not owned(target):
                # A tail jump to another function or a jump into a separate
                # (chained) fragment of this one: the extent is not closed.
                kind = "jump" if instruction.mnemonic == Mnemonic.JMP else "conditional jump"
                return (
                    instructions,
                    f"branch target RVA 0x{target:X} is not an instruction "
                    f"boundary of the declared extent: the {kind} leaves it",
                    UnsupportedInstruction(instruction.ip, str(instruction)),
                )
            if target not in starts:
                return (
                    instructions,
                    f"branch target RVA 0x{target:X} is "
                    "not an instruction boundary",
                    UnsupportedInstruction(instruction.ip, str(instruction)),
                )
    range_starts = {begin for begin, _size in ranges}
    for end, final, previous in finals:
        if end in range_starts:
            continue
        if not x64_lifter.is_closed_terminator(final, previous):
            return (
                instructions,
                "declared extent must end in a plain RET, an in-extent near JMP, "
                "or INT3 padding after a CALL",
                UnsupportedInstruction(final.ip, str(final)),
            )
    return instructions, None, None


def _traceback_instruction(exc: BaseException) -> UnsupportedInstruction | None:
    traceback = exc.__traceback__
    while traceback is not None:
        instruction = traceback.tb_frame.f_locals.get("instr")
        if instruction is not None and hasattr(instruction, "ip"):
            return UnsupportedInstruction(int(instruction.ip), str(instruction))
        traceback = traceback.tb_next
    return None


def _lift_status(
        extent: _Extent, sections: Sequence[Any], policy: Any = None,
) -> tuple[bool, str | None, UnsupportedInstruction | None]:
    if extent.unresolved_reason:
        return False, extent.unresolved_reason, None
    if extent.unwind_flags:
        verdict = None
        if policy is not None and extent.unwind_info_rva:
            read, names, identifier = policy
            verdict = exception_policy.classify_unwind(
                read, extent.unwind_info_rva, names, identifier)
        if verdict is None or not verdict.accepted:
            # Early out before the (expensive) lift; tier1_rejection below
            # re-applies the same verdict after the lift.
            return False, (
                "source runtime-function uses unsupported unwind flags "
                + "|".join(_flag_names(extent.unwind_flags))
                + (f": {verdict.reason}" if verdict is not None else "")
            ), None
    if extent.size < 5:
        return False, "function is too small for a five-byte near-JMP entry patch", None
    try:
        code = b"".join(
            _read_executable(sections, range_rva, range_size, "candidate")
            for range_rva, range_size in extent.ranges
        )
    except FunctionDiscoveryError as exc:
        return False, str(exc), None
    _instructions, decode_error, decode_instruction = _strict_decode(
        code, extent.rva, extent.ranges
    )
    if decode_error:
        return False, decode_error, decode_instruction
    try:
        probes = stack_probe_rvas(sections, code, extent.rva, extent.ranges)
        analysis = x64_lifter.analyze_internal_calls(
            code, base=extent.rva, ranges=extent.ranges, stack_probe_rvas=probes
        )
        assembly = x64_lifter.lift_function(
            code, base=extent.rva, strict_frame=True, ranges=extent.ranges,
            stack_probe_rvas=probes,
        )
        daedalus_asm.assemble(assembly)
        if policy is not None:
            read, names, identifier = policy
            reason = exception_policy.tier1_rejection(
                read, names, identifier, extent.rva, extent.unwind_info_rva,
                extent.unwind_flags, analysis, _instructions,
                extent.range_records or None)
            if reason:
                raise x64_lifter.LiftUnsupported(reason)
    except (x64_lifter.LiftUnsupported, SyntaxError, ValueError) as exc:
        first = _traceback_instruction(exc)
        reason = f"whole-function lift rejected: {exc}"
        if first is not None:
            if f"0x{first.rva:X}" not in reason:
                reason += f" at RVA 0x{first.rva:X}"
            if first.text not in reason:
                reason += f" ({first.text})"
        return False, reason, first
    return True, None, None


def _coverage_gaps(
        sections: Sequence[Any], ranges: Sequence[tuple[int, int]]) -> tuple[CoverageGap, ...]:
    gaps = []
    for section in sections:
        if not section.characteristics & IMAGE_SCN_MEM_EXECUTE:
            continue
        start = section.rva
        end = section.rva + max(section.virtual_size, len(section.raw))
        covered = sorted(
            (max(start, begin), min(end, finish))
            for begin, finish in ranges
            if max(start, begin) < min(end, finish)
        )
        cursor = start
        for begin, finish in covered:
            if cursor < begin:
                gaps.append(CoverageGap(cursor, begin - cursor, section.name))
            cursor = max(cursor, finish)
        if cursor < end:
            gaps.append(CoverageGap(cursor, end - cursor, section.name))
    return tuple(gaps)


def _scan_direct_control(
        sections: Sequence[Any], runtime: Sequence[_RuntimeRange]
) -> tuple[_DirectEdge, ...]:
    """Decode the runtime inventory once and record all near direct edges."""
    decoded = []
    instruction_starts = set()
    for record in runtime:
        code = _read_executable(
            sections, record.begin, record.end - record.begin, "runtime function"
        )
        # MSVC can place a dense switch's jump table inside the function's own
        # range; its bytes either fail a linear decode or decode as bogus
        # instructions. Share the production decoder: recursive descent with
        # proven table bounds where needed, every byte explained.
        try:
            instructions = direct_control_flow.decode_runtime_instructions(
                code, record.begin
            )
        except direct_control_flow.DirectControlFlowError as exc:
            raise FunctionDiscoveryError(str(exc)) from exc
        instruction_starts.update(instruction.ip for instruction in instructions)
        decoded.extend(instructions)

    edges = []
    near_kinds = {OpKind.NEAR_BRANCH16, OpKind.NEAR_BRANCH32, OpKind.NEAR_BRANCH64}
    for instruction in decoded:
        if instruction.flow_control == FlowControl.CALL:
            kind = "call"
        elif instruction.flow_control == FlowControl.UNCONDITIONAL_BRANCH:
            kind = "jump"
        elif instruction.flow_control == FlowControl.CONDITIONAL_BRANCH:
            kind = "conditional_jump"
        else:
            continue
        if instruction.op_count < 1 or instruction.op_kind(0) not in near_kinds:
            raise FunctionDiscoveryError(
                f"unsupported non-near direct {kind} at RVA 0x{instruction.ip:X}"
            )
        target = int(instruction.near_branch_target)
        if target <= 0 or target >= _RVA_LIMIT:
            raise FunctionDiscoveryError(
                f"direct {kind} at RVA 0x{instruction.ip:X} has an invalid "
                f"target 0x{target:X}"
            )
        owner = next(
            (record for record in runtime if record.begin <= target < record.end), None
        )
        if owner is not None and target not in instruction_starts:
            raise FunctionDiscoveryError(
                f"direct {kind} at RVA 0x{instruction.ip:X} targets "
                f"non-instruction RVA 0x{target:X}"
            )
        edges.append(_DirectEdge(instruction.ip, target, kind))
    return tuple(edges)


def _build_extents(
        parsed: Any, sections: Sequence[Any], runtime: Sequence[_RuntimeRange],
        exports: Sequence[ExportSymbol], maps: Sequence[MapSymbol], leaf_cap: int,
) -> tuple[_Extent, ...]:
    exports_by_rva: dict[int, ExportSymbol] = {}
    export_names: set[str] = set()
    for symbol in exports:
        if not isinstance(symbol, ExportSymbol):
            raise FunctionDiscoveryError("exports must contain ExportSymbol records")
        if (not symbol.name or "\0" in symbol.name or type(symbol.rva) is not int
                or symbol.rva <= 0 or symbol.rva >= parsed.size_of_image):
            raise FunctionDiscoveryError("invalid export symbol")
        if symbol.name in export_names or symbol.rva in exports_by_rva:
            raise FunctionDiscoveryError("duplicate or ambiguous export symbol")
        interior = next(
            (item for item in runtime if item.begin < symbol.rva < item.end), None
        )
        if interior is not None:
            raise FunctionDiscoveryError(
                f"export {symbol.name!r} enters runtime-function interior")
        export_names.add(symbol.name)
        exports_by_rva[symbol.rva] = symbol

    maps_by_rva = {item.rva: item for item in maps}
    if len(maps_by_rva) != len(maps):
        raise FunctionDiscoveryError("duplicate or ambiguous MSVC MAP binding")
    used_names: dict[str, int] = {}
    extents = []

    def identity(record: _RuntimeRange) -> tuple[int, int, int]:
        return (record.begin, record.end, record.unwind_info_rva)

    by_identity = {identity(record): record for record in runtime}
    if len(by_identity) != len(runtime):
        raise FunctionDiscoveryError("duplicate runtime-function identity")
    grouped: dict[tuple[int, int, int], list[_RuntimeRange]] = {}
    for record in runtime:
        current = record
        seen = {identity(record)}
        while current.unwind_flags & 0x4:  # UNW_FLAG_CHAININFO
            parent = current.chain_parent
            if parent is None or parent not in by_identity:
                raise FunctionDiscoveryError(
                    "runtime-function CHAININFO parent is missing")
            if parent in seen:
                raise FunctionDiscoveryError("runtime-function CHAININFO is cyclic")
            seen.add(parent)
            current = by_identity[parent]
        grouped.setdefault(identity(current), []).append(record)

    for terminal_id, members in sorted(
            grouped.items(), key=lambda item: item[0][0]):
        members = sorted(members, key=lambda item: item.begin)
        primary = by_identity[terminal_id]
        symbols = []
        for member in members:
            export = exports_by_rva.pop(member.begin, None)
            mapped = maps_by_rva.get(member.begin)
            if export is not None or mapped is not None:
                symbols.append((member.begin, export, mapped))
        if len(symbols) > 1:
            raise FunctionDiscoveryError(
                "ambiguous symbols across chained runtime-function fragments")
        export = symbols[0][1] if symbols else None
        mapped = symbols[0][2] if symbols else None
        mapped_names = (mapped.name, *mapped.aliases) if mapped else ()
        if export and mapped and export.name not in mapped_names:
            raise FunctionDiscoveryError(
                f"ambiguous export/MAP names at RVA 0x{symbols[0][0]:X}: "
                + ", ".join(sorted((export.name, *mapped_names)))
            )
        name = export.name if export else mapped.name if mapped else f"sub_{primary.begin:08X}"
        source_parts = []
        if export:
            source_parts.append("export")
        if mapped:
            source_parts.append("map")
        source_parts.append("pdata")
        extents.append(_Extent(
            name, "+".join(source_parts), primary.begin, primary.end - primary.begin,
            "runtime_function", True, False, primary.unwind_flags,
            unwind_info_rva=primary.unwind_info_rva,
            module=mapped.module if mapped else "",
            aliases=tuple(alias for alias in mapped_names if alias != name),
            ranges=tuple(
                sorted((member.begin, member.end - member.begin) for member in members)
            ),
            range_records=tuple(sorted(
                (member.begin, member.end, member.unwind_info_rva)
                for member in members
            )),
        ))

    for symbol in exports_by_rva.values():
        size, reason = _heuristic_leaf_extent(sections, symbol.rva, leaf_cap)
        extents.append(_Extent(
            symbol.name,
            "export-heuristic" if size else "export-unresolved",
            symbol.rva,
            size,
            "heuristic_plain_ret" if size else "unresolved",
            False,
            bool(size),
            0,
            None if size else (
                "export has no exact runtime range; conservative leaf extent "
                f"rejected: {reason}"
            ),
        ))

    extents.sort(key=lambda item: (item.rva, item.size, item.name))
    for extent in extents:
        for name in (extent.name, *extent.aliases):
            prior = used_names.get(name)
            if prior is not None and prior != extent.rva:
                raise FunctionDiscoveryError(
                    f"ambiguous symbol name {name!r} binds multiple RVAs")
            used_names[name] = extent.rva
    resolved = [item for item in extents if item.size]
    for previous, current in zip(resolved, resolved[1:]):
        if current.rva < previous.rva + previous.size:
            raise FunctionDiscoveryError(
                f"candidate extents {previous.name!r} and {current.name!r} overlap")
    return tuple(extents)


def discover_functions(
        parsed: Any, *, map_text: str | None = None,
        exports: Sequence[ExportSymbol] | None = None,
        leaf_cap: int = DEFAULT_LEAF_CAP) -> FunctionDiscoveryReport:
    """Create a deterministic report without mutating or packing the image."""
    if type(leaf_cap) is not int or not 1 <= leaf_cap <= MAX_LEAF_CAP:
        raise FunctionDiscoveryError(
            f"leaf_cap must be an integer from 1 through {MAX_LEAF_CAP}")
    sections = _validate_image(parsed)
    runtime = _runtime_ranges(parsed, sections)
    export_records = (
        parse_pe_exports(parsed) if exports is None else tuple(exports)
    )
    map_records = (
        parse_msvc_map(
            map_text, image_base=parsed.image_base, runtime_ranges=runtime
        )
        if map_text is not None else ()
    )
    extents = _build_extents(
        parsed, sections, runtime, export_records, map_records, leaf_cap
    )

    runtime_pairs = tuple((item.begin, item.end) for item in runtime)
    global_gaps = _coverage_gaps(sections, runtime_pairs)
    direct_error = None
    direct_transfers = ()
    try:
        direct_transfers = _scan_direct_control(sections, runtime)
        direct_status = "passed"
    except FunctionDiscoveryError as exc:
        direct_status = "rejected"
        direct_error = str(exc)

    # Index direct transfers by target so each candidate inspects only the
    # transfers that land strictly inside it; a linear scan per candidate was
    # quadratic on large inputs.
    indexed_targets = sorted((t.target_rva, idx) for idx, t in enumerate(direct_transfers))
    target_keys = [target for target, _ in indexed_targets]

    read = exception_policy.image_reader(sections)
    names = exception_policy.import_names_of(parsed)
    policy = (read, names, exception_policy.identifier_for(read, names))
    candidates = []
    for extent in extents:
        liftable, rejection, first = _lift_status(extent, sections, policy)
        internal_call_count = 0
        max_internal_call_depth = 0
        native_call_count = 0
        if liftable:
            code = b"".join(
                _read_executable(sections, range_rva, range_size, "candidate")
                for range_rva, range_size in extent.ranges
            )
            call_analysis = x64_lifter.analyze_internal_calls(
                code, base=extent.rva, ranges=extent.ranges,
                stack_probe_rvas=stack_probe_rvas(
                    sections, code, extent.rva, extent.ranges),
            )
            internal_call_count = len(call_analysis.internal_call_rvas)
            max_internal_call_depth = call_analysis.max_call_depth
            native_call_count = len(call_analysis.external_calls)
        candidate_gaps = global_gaps
        if extent.heuristic:
            candidate_gaps = _coverage_gaps(
                sections, (
                    *runtime_pairs,
                    *((begin, begin + size) for begin, size in extent.ranges),
                )
            )
        control_reason = None
        control_status = "not_run" if extent.size == 0 else "passed"
        if extent.size and direct_error is not None:
            control_status = "rejected"
            control_reason = "global direct-control analysis rejected: " + direct_error
        elif extent.size:
            entering = []
            for range_rva, range_size in extent.ranges:
                end = range_rva + range_size
                lo = bisect.bisect_right(target_keys, range_rva)
                hi = bisect.bisect_left(target_keys, end)
                entering.extend(
                    idx for _, idx in indexed_targets[lo:hi]
                    if not any(
                        begin <= direct_transfers[idx].source_rva < begin + size
                        for begin, size in extent.ranges
                    )
                )
            if entering:
                transfer = direct_transfers[min(entering)]
                control_status = "rejected"
                control_reason = (
                    f"direct {transfer.kind} at RVA 0x{transfer.source_rva:X} "
                    f"enters candidate interior RVA 0x{transfer.target_rva:X}"
                )
        candidates.append(FunctionCandidate(
            name=extent.name,
            source=extent.source,
            rva=extent.rva,
            size=extent.size,
            extent_kind=extent.extent_kind,
            exact_extent=extent.exact,
            heuristic=extent.heuristic,
            unwind_flags=extent.unwind_flags,
            unwind_flag_names=_flag_names(extent.unwind_flags),
            liftable=liftable,
            rejection_reason=rejection,
            first_unsupported_instruction=first,
            direct_control_proof_status=control_status,
            direct_control_rejection_reason=control_reason,
            direct_reference_gate_passed=(
                control_status == "passed" and not candidate_gaps
            ),
            executable_coverage_gaps=candidate_gaps,
            indirect_target_closure_proven=False,
            internal_direct_call_count=internal_call_count,
            max_internal_call_depth=max_internal_call_depth,
            native_call_count=native_call_count,
            module=extent.module,
            aliases=extent.aliases,
            ranges=extent.ranges,
        ))

    return FunctionDiscoveryReport(
        image_path=str(getattr(parsed, "path", "")),
        image_base=parsed.image_base,
        size_of_image=parsed.size_of_image,
        candidates=tuple(candidates),
        executable_coverage_gaps=global_gaps,
        direct_control_analysis_status=direct_status,
        direct_control_analysis_error=direct_error,
    )


def render_table(report: FunctionDiscoveryReport) -> str:
    """Render a compact deterministic human report."""
    headers = ("RVA", "SIZE", "FLAGS", "LIFT", "CALLS", "DIRECT", "SOURCE", "NAME")
    rows = []
    for item in report.candidates:
        rows.append((
            f"0x{item.rva:08X}",
            f"0x{item.size:X}" if item.size else "?",
            "|".join(item.unwind_flag_names) or "none",
            "yes" if item.liftable else "no",
            f"{item.internal_direct_call_count}/{item.max_internal_call_depth}",
            item.direct_control_proof_status,
            item.source,
            item.name,
        ))
    widths = [len(value) for value in headers]
    for row in rows:
        widths = [max(width, len(value)) for width, value in zip(widths, row)]
    lines = ["  ".join(value.ljust(width) for value, width in zip(headers, widths))]
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(
        "  ".join(value.ljust(width) for value, width in zip(row, widths))
        for row in rows
    )
    lines.append("")
    lines.append(
        f"Candidates: {len(rows)} | coverage gaps: "
        f"{len(report.executable_coverage_gaps)} | indirect closure: unproven"
    )
    rejected = [item for item in report.candidates if not item.liftable]
    for item in rejected:
        lines.append(f"- {item.name}: {item.rejection_reason}")
    for item in report.candidates:
        if item.direct_control_rejection_reason:
            lines.append(
                f"- {item.name} direct proof: "
                f"{item.direct_control_rejection_reason}"
            )
    for gap in report.executable_coverage_gaps:
        lines.append(
            f"- coverage gap {gap.section_name}: "
            f"0x{gap.rva:08X}+0x{gap.size:X}"
        )
    return "\n".join(lines) + "\n"


__all__ = [
    "CoverageGap",
    "DEFAULT_LEAF_CAP",
    "ExportSymbol",
    "FunctionCandidate",
    "FunctionDiscoveryError",
    "FunctionDiscoveryReport",
    "MapSymbol",
    "UnsupportedInstruction",
    "discover_functions",
    "parse_msvc_map",
    "parse_pe_exports",
    "render_table",
]
