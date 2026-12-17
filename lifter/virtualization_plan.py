"""Strict builder-side planning for explicitly selected x64 functions.

This module does not discover functions and does not mutate a PE. It turns an
explicit first-party ``(name, RVA, size)`` allowlist plus a strict executable
byte reader into a deterministic artifact manifest that a later packer stage
can place and relocate atomically.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from iced_x86 import Decoder, Mnemonic, OpKind

try:  # package import
    from . import unwind_epilogue, win64_thunk, x64_lifter
except ImportError:  # standalone tests/tools
    import unwind_epilogue  # type: ignore
    import win64_thunk  # type: ignore
    import x64_lifter  # type: ignore

try:
    from daedalus import daedalus_asm, daedalus_rolling
except ImportError:  # standalone tests put daedalus/ directly on sys.path
    import daedalus_asm  # type: ignore
    import daedalus_rolling  # type: ignore


IMAGE_SCN_MEM_EXECUTE = 0x20000000
MANIFEST_VERSION = 1
DESCRIPTOR_VERSION_PLAIN = 3
DESCRIPTOR_VERSION_PAGED = 4
# 'DVSB' block envelopes share the v4 descriptor layout; version 5 selects
# daedalus_vm_exec_x64_blocks in the common bridge.
DESCRIPTOR_VERSION_BLOCK = 5
TARGET_ENTRY_PATCH_SIZE = 5
_RVA_LIMIT = 0x1_0000_0000
_NAME_LIMIT = 128
_SYMBOL_SAFE = re.compile(r"[^A-Za-z0-9_]")
EXTERNAL_ENTRY_ASSUMPTION = (
    "No external control-flow edge may enter the selected function at any RVA "
    "after its first byte; every external caller or branch must enter at the "
    "declared target RVA so the five-byte entry JMP cannot be bypassed."
)
STUB_COMMON_ENTRY_EXPORT = "daedalus_x64_enter_common"
#: The large-reservation entry for functions with a proven probed frame
#: deeper than x64_lifter.GUEST_STACK_BYTES (x64_lifter.GUEST_STACK_BYTES_LARGE).
STUB_COMMON_LARGE_ENTRY_EXPORT = "daedalus_x64_enter_common_large"
STUB_OPCODE_HASH_EXPORT = "daedalus_opcode_mapping_sha256"
STUB_HANDLER_VARIANT_HASH_EXPORT = "daedalus_handler_variant_sha256"
TARGET_TOMBSTONE_POLICY = (
    "Replace the entire selected extent: E9 rel32 at the entry followed by "
    "one-byte INT3 (0xCC) tombstones at every remaining RVA."
)
TARGET_TOMBSTONE_POLICY_PRESERVED = (
    "Replace the selected extent: E9 rel32 at the entry followed by one-byte "
    "INT3 (0xCC) tombstones at every remaining RVA outside the listed "
    "preserved_native_ranges, which keep their original bytes."
)
TARGET_PRESERVED_EPILOGUE_POLICY = (
    "Each preserved range is the original add rsp / pop / ret epilogue at the "
    "return address of a native call in a function that keeps its language "
    "handler. The x64 unwinder decodes those bytes to see that the frame is "
    "already exiting, exactly as in the source image; they are never executed."
)
UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4
_RUNTIME_FUNCTION_SIZE = 12


class VirtualizationPlanError(ValueError):
    """A strict input, lift, or generated-layout contract was rejected."""


class FunctionRejected(VirtualizationPlanError):
    """One selected function failed whole-function validation or lifting."""

    def __init__(self, spec: "FunctionSpec", reason: str) -> None:
        self.spec = spec
        self.reason = reason
        super().__init__(f"function {spec.name!r} at RVA 0x{spec.rva:X}: {reason}")


@dataclass(frozen=True)
class FunctionSpec:
    """One selected logical function.

    ``rva``/``size`` remain the primary (entry) range for compatibility.
    ``ranges`` is a sorted immutable tuple of ``(rva, size)`` pairs and always
    contains the primary range; chained-unwind fragments add further disjoint
    ranges. For an ordinary function ``ranges == ((rva, size),)``.
    """

    name: str
    rva: int
    size: int
    ranges: tuple[tuple[int, int], ...] = ()

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        try:
            normalized = tuple(sorted(
                (rva, size) for rva, size in ranges
            ))
        except (TypeError, ValueError):
            normalized = tuple(ranges) if isinstance(ranges, tuple) else ranges
        object.__setattr__(self, "ranges", normalized)

    @property
    def range_bounds(self) -> tuple[tuple[int, int], ...]:
        return tuple((rva, rva + size) for rva, size in self.ranges)

    @property
    def primary_end_rva(self) -> int:
        return self.rva + self.size

    @property
    def code_size(self) -> int:
        return sum(size for _rva, size in self.ranges)

    def owns_rva(self, rva: int) -> bool:
        return any(begin <= rva < end for begin, end in self.range_bounds)


@dataclass(frozen=True)
class OpcodeTable:
    """Immutable, validated mnemonic-to-wire mapping for one stub build.

    ``mask_entries`` carries the build's operand wire masks
    (docs/VM_REDESIGN.md, Decision 4 operand encoding) as sorted
    (name, nonzero-value) pairs over exactly the five names
    {'label32','imm8','imm16','imm32','imm64'}; None is the unmasked
    canonical encoding. Production planning requires them alongside the
    shuffled opcode numbering: both are seeded per build and both ride
    the same manifest provenance chain.
    """

    identity: str
    entries: tuple[tuple[str, int, int, str], ...]
    mask_entries: tuple[tuple[str, int], ...] | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.identity, str)
            or not self.identity
            or len(self.identity) > _NAME_LIMIT
            or "\0" in self.identity
        ):
            raise VirtualizationPlanError(
                "opcode mapping identity must be 1..128 non-NUL characters"
            )
        if not isinstance(self.entries, tuple):
            raise VirtualizationPlanError("opcode mapping entries must be immutable")

        canonical = daedalus_asm.OPCODES
        names = set()
        wires = set()
        for entry in self.entries:
            if not isinstance(entry, tuple) or len(entry) != 4:
                raise VirtualizationPlanError("invalid opcode mapping entry")
            mnemonic, wire, width, kind = entry
            if (
                not isinstance(mnemonic, str)
                or mnemonic not in canonical
                or mnemonic in names
            ):
                raise VirtualizationPlanError(
                    f"opcode mapping has unknown or duplicate mnemonic {mnemonic!r}"
                )
            canonical_width, canonical_kind = canonical[mnemonic][1:]
            if width != canonical_width or kind != canonical_kind:
                raise VirtualizationPlanError(
                    f"opcode mapping changes operand ABI for {mnemonic!r}"
                )
            if not isinstance(wire, int) or not 0 <= wire <= 0xFF or wire in wires:
                raise VirtualizationPlanError(
                    f"opcode mapping has invalid or duplicate wire byte for {mnemonic!r}"
                )
            names.add(mnemonic)
            wires.add(wire)
        if self.entries != tuple(sorted(self.entries)):
            raise VirtualizationPlanError(
                "opcode mapping entries must use deterministic mnemonic order"
            )
        if names != set(canonical):
            missing = sorted(set(canonical) - names)
            raise VirtualizationPlanError(
                "opcode mapping is incomplete; missing " + ", ".join(missing)
            )

        if self.mask_entries is not None:
            if not isinstance(self.mask_entries, tuple):
                raise VirtualizationPlanError(
                    "operand mask entries must be immutable"
                )
            widths = {"label32": 32, "imm8": 8, "imm16": 16, "imm32": 32, "imm64": 64}
            seen: dict[str, int] = {}
            for entry in self.mask_entries:
                if not isinstance(entry, tuple) or len(entry) != 2:
                    raise VirtualizationPlanError("invalid operand mask entry")
                name, value = entry
                if (
                    not isinstance(name, str)
                    or name not in widths
                    or name in seen
                    or not isinstance(value, int)
                    or not 0 < value < (1 << widths[name])
                ):
                    raise VirtualizationPlanError(
                        f"operand mask {name!r} must be a nonzero in-width integer"
                    )
                seen[name] = value
            if set(seen) != set(widths):
                raise VirtualizationPlanError(
                    "operand mask table is incomplete; expected "
                    + ", ".join(sorted(widths))
                )
            if self.mask_entries != tuple(sorted(self.mask_entries)):
                raise VirtualizationPlanError(
                    "operand mask entries must use deterministic name order"
                )

    @classmethod
    def canonical(cls) -> "OpcodeTable":
        return cls.from_mapping(daedalus_asm.OPCODES, identity="canonical")

    @classmethod
    def from_mapping(
        cls,
        mapping: Mapping[str, tuple[int, int, str]],
        *,
        identity: str,
        operand_masks: Mapping[str, int] | None = None,
    ) -> "OpcodeTable":
        try:
            entries = tuple(
                sorted(
                    (
                        str(mnemonic),
                        int(spec[0]),
                        int(spec[1]),
                        str(spec[2]),
                    )
                    for mnemonic, spec in mapping.items()
                )
            )
        except (AttributeError, IndexError, TypeError, ValueError) as exc:
            raise VirtualizationPlanError("invalid opcode mapping") from exc
        mask_entries = None
        if operand_masks is not None:
            try:
                mask_entries = tuple(
                    sorted(
                        (str(name), int(value))
                        for name, value in operand_masks.items()
                    )
                )
            except (AttributeError, TypeError, ValueError) as exc:
                raise VirtualizationPlanError("invalid operand mask table") from exc
        return cls(identity=identity, entries=entries, mask_entries=mask_entries)

    @property
    def sha256(self) -> str:
        wire_identity = json.dumps(
            self.entries, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        return hashlib.sha256(wire_identity).hexdigest()

    @property
    def is_canonical(self) -> bool:
        return self.entries == OpcodeTable.canonical().entries

    def assembler_mapping(self) -> Mapping[str, tuple[int, int, str]]:
        return MappingProxyType(
            {
                mnemonic: (wire, width, kind)
                for mnemonic, wire, width, kind in self.entries
            }
        )

    def decoder_mapping(self) -> Mapping[int, tuple[str, int, str]]:
        return MappingProxyType(
            {
                wire: (mnemonic, width, kind)
                for mnemonic, wire, width, kind in self.entries
            }
        )

    def operand_masks_dict(self) -> dict[str, int] | None:
        """The operand wire-mask table as the mutable dict the assembler,
        RefVM, and rolling codec consume; None for the canonical unmasked
        encoding."""
        if self.mask_entries is None:
            return None
        return dict(self.mask_entries)


@dataclass(frozen=True)
class SectionBytes:
    name: str
    rva: int
    virtual_size: int
    raw: bytes
    characteristics: int


class ExecutableReader(Protocol):
    def read_file_backed_executable(self, rva: int, size: int) -> bytes:
        """Return exactly size bytes or raise VirtualizationPlanError."""


class SectionImage:
    """Strict reader over PE-like section records.

    A selected function must fit in one section's actual raw bytes. Virtual
    zero-fill, adjacent sections, and executable-looking mapped padding never
    count as file-backed code.
    """

    def __init__(self, sections: Iterable[SectionBytes]) -> None:
        normalized = tuple(sorted(sections, key=lambda section: section.rva))
        if not normalized:
            raise VirtualizationPlanError("at least one section is required")
        previous_end = 0
        previous_name = ""
        for section in normalized:
            if section.rva <= 0 or section.rva >= _RVA_LIMIT:
                raise VirtualizationPlanError(
                    f"section {section.name!r} has invalid RVA 0x{section.rva:X}"
                )
            if section.virtual_size < 0:
                raise VirtualizationPlanError(
                    f"section {section.name!r} has negative virtual size"
                )
            raw = bytes(section.raw)
            mapped_size = max(section.virtual_size, len(raw))
            end = section.rva + mapped_size
            if mapped_size <= 0 or end > _RVA_LIMIT:
                raise VirtualizationPlanError(
                    f"section {section.name!r} has invalid mapped range"
                )
            if section.rva < previous_end:
                raise VirtualizationPlanError(
                    f"sections {previous_name!r} and {section.name!r} overlap"
                )
            previous_end = end
            previous_name = section.name
        self.sections = normalized

    @classmethod
    def from_parsed_sections(cls, sections: Iterable[Any]) -> "SectionImage":
        return cls(
            SectionBytes(
                name=str(section.name),
                rva=int(section.rva),
                virtual_size=int(section.virtual_size),
                raw=bytes(section.raw),
                characteristics=int(section.characteristics),
            )
            for section in sections
        )

    def read_file_backed_executable(self, rva: int, size: int) -> bytes:
        _validate_rva_range(rva, size, "selected function")
        end = rva + size
        owner = next(
            (
                section
                for section in self.sections
                if section.rva <= rva
                and end <= section.rva + max(section.virtual_size, len(section.raw))
            ),
            None,
        )
        if owner is None:
            raise VirtualizationPlanError(
                f"RVA range 0x{rva:X}..0x{end:X} is not wholly in one section"
            )
        if not (owner.characteristics & IMAGE_SCN_MEM_EXECUTE):
            raise VirtualizationPlanError(
                f"section {owner.name!r} is not executable"
            )
        raw_end = owner.rva + len(owner.raw)
        if end > raw_end:
            raise VirtualizationPlanError(
                f"RVA range reaches non-file-backed bytes in section {owner.name!r}"
            )
        offset = rva - owner.rva
        result = bytes(owner.raw[offset : offset + size])
        if len(result) != size:
            raise VirtualizationPlanError("strict section reader returned truncated data")
        return result


@dataclass(frozen=True)
class RelocationRequirement:
    kind: str
    patch_rva: int
    target_rva: int | None = None
    target_symbol: str | None = None
    add_image_base: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "patch_rva": self.patch_rva,
            "target_rva": self.target_rva,
            "target_symbol": self.target_symbol,
            "add_image_base": self.add_image_base,
        }


@dataclass(frozen=True)
class TargetFragmentPatch:
    """INT3 tombstone for one non-primary fragment; gaps are never touched."""

    patch_rva: int
    patch: bytes
    original_extent_size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "patch_rva": self.patch_rva,
            "patch_size": len(self.patch),
            "patch_hex": self.patch.hex(),
            "patch_sha256": hashlib.sha256(self.patch).hexdigest(),
            "original_extent_size": self.original_extent_size,
        }


@dataclass(frozen=True)
class PreservedNativeRange:
    """Original bytes `[rva, rva + size)` left in the protected image: the
    epilogue at the return address of the native call at `call_rva`."""

    rva: int
    size: int
    sha256: str
    call_rva: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rva": self.rva,
            "size": self.size,
            "sha256": self.sha256,
            "call_rva": self.call_rva,
        }


@dataclass(frozen=True)
class TargetEntryPatch:
    patch_rva: int
    destination_rva: int
    displacement: int
    patch: bytes
    original_extent_size: int
    external_entry_assumption: str = EXTERNAL_ENTRY_ASSUMPTION
    tombstone_policy: str = TARGET_TOMBSTONE_POLICY
    fragment_patches: tuple[TargetFragmentPatch, ...] = ()
    preserved_native_ranges: tuple[PreservedNativeRange, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        encoded = {
            "patch_rva": self.patch_rva,
            "destination_rva": self.destination_rva,
            "displacement": self.displacement,
            "patch_size": len(self.patch),
            "patch_hex": self.patch.hex(),
            "patch_sha256": hashlib.sha256(self.patch).hexdigest(),
            "original_extent_size": self.original_extent_size,
            "external_entry_assumption": self.external_entry_assumption,
            "tombstone_policy": self.tombstone_policy,
        }
        if self.fragment_patches:
            encoded["fragment_patches"] = [
                fragment.to_dict() for fragment in self.fragment_patches
            ]
        if self.preserved_native_ranges:
            encoded["preserved_native_ranges"] = [
                item.to_dict() for item in self.preserved_native_ranges
            ]
            encoded["preserved_native_policy"] = TARGET_PRESERVED_EPILOGUE_POLICY
        return encoded


@dataclass(frozen=True, order=True)
class SourceDir64Relocation:
    """One source image DIR64 relocation target (the eight-byte patch site)."""

    target_rva: int

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "DIR64", "target_rva": self.target_rva, "size": 8}


@dataclass(frozen=True)
class SourceRuntimeFunction:
    begin_rva: int
    end_rva: int
    unwind_info_rva: int
    unwind_flags: int = 0
    chain_parent: tuple[int, int, int] | None = None

    @property
    def identity(self) -> tuple[int, int, int]:
        return (self.begin_rva, self.end_rva, self.unwind_info_rva)


@dataclass(frozen=True)
class SourceExceptionMetadata:
    """Complete source AMD64 exception directory metadata in on-disk order."""

    table_rva: int
    records: tuple[SourceRuntimeFunction, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.records, tuple):
            raise VirtualizationPlanError(
                "source exception records must be an immutable tuple"
            )


@dataclass(frozen=True)
class PlannedRuntimeFunction:
    origin: str
    begin_rva: int
    end_rva: int
    unwind_info_rva: int
    unwind_flags: int
    record_rva: int | None
    source_record_rva: int | None = None
    function_name: str | None = None

    @property
    def packed(self) -> bytes:
        return struct.pack(
            "<III", self.begin_rva, self.end_rva, self.unwind_info_rva
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "begin_rva": self.begin_rva,
            "end_rva": self.end_rva,
            "unwind_info_rva": self.unwind_info_rva,
            "unwind_flags": self.unwind_flags,
            "record_rva": self.record_rva,
            "source_record_rva": self.source_record_rva,
            "function_name": self.function_name,
            "record_hex": self.packed.hex(),
        }


@dataclass(frozen=True)
class ExceptionTablePlan:
    source_table_rva: int | None
    source_table_size: int
    output_table_rva: int
    output_table_size: int
    retained: tuple[PlannedRuntimeFunction, ...]
    removed: tuple[PlannedRuntimeFunction, ...]
    generated: tuple[PlannedRuntimeFunction, ...]
    merged: tuple[PlannedRuntimeFunction, ...]
    table: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_table_rva": self.source_table_rva,
            "source_table_size": self.source_table_size,
            "output_table_rva": self.output_table_rva,
            "output_table_size": self.output_table_size,
            "table_hex": self.table.hex(),
            "table_sha256": hashlib.sha256(self.table).hexdigest(),
            "retained": [record.to_dict() for record in self.retained],
            "removed": [record.to_dict() for record in self.removed],
            "generated": [record.to_dict() for record in self.generated],
            "merged": [record.to_dict() for record in self.merged],
        }


@dataclass(frozen=True)
class GeneratedExecutableRange:
    symbol: str
    rva: int
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {"symbol": self.symbol, "rva": self.rva, "size": self.size}


@dataclass(frozen=True)
class UnwindPlan:
    begin_rva: int
    end_rva: int
    unwind_info_rva: int
    unwind_info: bytes
    runtime_function: bytes
    runtime_function_rva: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "begin_rva": self.begin_rva,
            "end_rva": self.end_rva,
            "unwind_info_rva": self.unwind_info_rva,
            "unwind_info_hex": self.unwind_info.hex(),
            "runtime_function_hex": self.runtime_function.hex(),
            "runtime_function_rva": self.runtime_function_rva,
        }


@dataclass(frozen=True)
class VirtualizedFunction:
    name: str
    target_rva: int
    target_size: int
    original_sha256: str
    target_entry_patch: TargetEntryPatch
    program_format: str
    program: bytes
    program_sha256: str
    program_id: bytes
    program_rva: int
    thunk_symbol: str
    descriptor_symbol: str
    thunk_asm: str
    thunk_template: bytes
    thunk_sha256: str
    descriptor_rva: int
    descriptor_data: bytes
    required_relocations: tuple[RelocationRequirement, ...]
    generated_executable_ranges: tuple[GeneratedExecutableRange, ...]
    cfg_target_rvas: tuple[int, ...]
    unwind: UnwindPlan
    capabilities: dict[str, bool]
    internal_call_rvas: tuple[int, ...]
    max_internal_call_depth: int
    target_ranges: tuple[tuple[int, int], ...] = ()
    # The bridge reservation the shim's entry provides (x64_lifter
    # GUEST_STACK_BYTES, or GUEST_STACK_BYTES_LARGE for the large entry).
    guest_stack_bytes: int = x64_lifter.GUEST_STACK_BYTES

    def __post_init__(self) -> None:
        ranges = self.target_ranges or ((self.target_rva, self.target_size),)
        object.__setattr__(self, "target_ranges", tuple(sorted(ranges)))

    def to_dict(self) -> dict[str, Any]:
        encoded = {
            "name": self.name,
            "target_rva": self.target_rva,
            "target_size": self.target_size,
            "original_sha256": self.original_sha256,
            "target_entry_patch": self.target_entry_patch.to_dict(),
            "program_format": self.program_format,
            "program_hex": self.program.hex(),
            "program_sha256": self.program_sha256,
            "program_id_hex": self.program_id.hex(),
            "program_rva": self.program_rva,
            "thunk_symbol": self.thunk_symbol,
            "descriptor_symbol": self.descriptor_symbol,
            "thunk_asm": self.thunk_asm,
            "thunk_template_hex": self.thunk_template.hex(),
            "thunk_sha256": self.thunk_sha256,
            "descriptor_rva": self.descriptor_rva,
            "descriptor_data_hex": self.descriptor_data.hex(),
            "required_relocations": [
                relocation.to_dict() for relocation in self.required_relocations
            ],
            "generated_executable_ranges": [
                generated.to_dict()
                for generated in self.generated_executable_ranges
            ],
            "cfg_target_rvas": list(self.cfg_target_rvas),
            "unwind": self.unwind.to_dict(),
            "capabilities": dict(sorted(self.capabilities.items())),
            "internal_call_rvas": list(self.internal_call_rvas),
            "max_internal_call_depth": self.max_internal_call_depth,
            "guest_stack_bytes": self.guest_stack_bytes,
        }
        if len(self.target_ranges) > 1:
            encoded["target_ranges"] = [
                {"rva": rva, "size": size} for rva, size in self.target_ranges
            ]
        return encoded


@dataclass(frozen=True)
class VirtualizationManifest:
    version: int
    generated_text_rva: int
    generated_text_size: int
    generated_data_rva: int
    generated_data_size: int
    opcode_mapping_identity: str
    opcode_mapping_sha256: str
    runtime_common_rva: int | None
    source_relocation_metadata_complete: bool
    checked_source_dir64_relocations: tuple[SourceDir64Relocation, ...]
    source_exception_metadata_complete: bool
    exception_table: ExceptionTablePlan
    functions: tuple[VirtualizedFunction, ...]
    runtime_common_large_rva: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "generated_text_rva": self.generated_text_rva,
            "generated_text_size": self.generated_text_size,
            "generated_data_rva": self.generated_data_rva,
            "generated_data_size": self.generated_data_size,
            "opcode_mapping_identity": self.opcode_mapping_identity,
            "opcode_mapping_sha256": self.opcode_mapping_sha256,
            "opcode_mapping_provenance_export": STUB_OPCODE_HASH_EXPORT,
            "runtime_common_entry_export": STUB_COMMON_ENTRY_EXPORT,
            "runtime_common_rva": self.runtime_common_rva,
            "runtime_common_large_entry_export": STUB_COMMON_LARGE_ENTRY_EXPORT,
            "runtime_common_large_rva": self.runtime_common_large_rva,
            "source_relocation_metadata_complete": (
                self.source_relocation_metadata_complete
            ),
            "checked_source_dir64_relocations": [
                relocation.to_dict()
                for relocation in self.checked_source_dir64_relocations
            ],
            "source_exception_metadata_complete": (
                self.source_exception_metadata_complete
            ),
            "exception_table": self.exception_table.to_dict(),
            "external_entry_assumption": EXTERNAL_ENTRY_ASSUMPTION,
            "functions": [function.to_dict() for function in self.functions],
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            indent=indent,
            separators=(",", ":") if indent is None else None,
        )


@dataclass(frozen=True)
class _Compiled:
    spec: FunctionSpec
    original: bytes
    program: bytes
    program_format: str
    thunk_symbol: str
    descriptor_symbol: str
    thunk_asm: str
    call_analysis: x64_lifter.InternalCallAnalysis
    program_id: bytes = b""
    preserved: tuple[PreservedNativeRange, ...] = ()
    # Code-offset basic-block leaders for 'DVSB' sealing; empty for every
    # other program format.
    leaders: tuple[int, ...] = ()


def _validate_rva_range(rva: int, size: int, label: str) -> None:
    if not isinstance(rva, int) or not isinstance(size, int):
        raise VirtualizationPlanError(f"{label} RVA and size must be integers")
    end = rva + size
    if rva <= 0 or size <= 0 or rva >= _RVA_LIMIT or end > _RVA_LIMIT:
        raise VirtualizationPlanError(
            f"{label} has invalid RVA range 0x{rva:X}+0x{size:X}"
        )


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _symbol_stem(spec: FunctionSpec) -> str:
    safe = _SYMBOL_SAFE.sub("_", spec.name).strip("_") or "function"
    if safe[0].isdigit():
        safe = "f_" + safe
    safe = safe[:40]
    identity = f"{spec.name}\0{spec.rva:08X}\0{spec.size:X}".encode("utf-8")
    suffix = hashlib.sha256(identity).hexdigest()[:10]
    return f"lethe_vfn_{spec.rva:08X}_{safe}_{suffix}"


def _validate_spec_ranges(spec: FunctionSpec) -> None:
    if not isinstance(spec.ranges, tuple) or not spec.ranges:
        raise VirtualizationPlanError(
            f"function {spec.name!r} must have at least one selected range"
        )
    normalized = []
    for item in spec.ranges:
        if (
            not isinstance(item, tuple)
            or len(item) != 2
            or type(item[0]) is not int
            or type(item[1]) is not int
        ):
            raise VirtualizationPlanError(
                f"function {spec.name!r} has an invalid selected range"
            )
        rva, size = item
        _validate_rva_range(rva, size, f"function {spec.name!r} range")
        normalized.append((rva, size))
    normalized.sort()
    if normalized != list(spec.ranges):
        raise VirtualizationPlanError(
            f"function {spec.name!r} ranges are not in canonical order"
        )
    if (spec.rva, spec.size) not in normalized:
        raise VirtualizationPlanError(
            f"function {spec.name!r} primary RVA/size is not one of its ranges"
        )
    for previous, current in zip(normalized, normalized[1:]):
        if current[0] < previous[0] + previous[1]:
            raise VirtualizationPlanError(
                f"function {spec.name!r} selected ranges overlap"
            )


def _validate_specs(specs: Sequence[FunctionSpec]) -> tuple[FunctionSpec, ...]:
    if not specs:
        raise VirtualizationPlanError("at least one explicit function is required")
    ordered = []
    for spec in specs:
        if not isinstance(spec, FunctionSpec):
            raise VirtualizationPlanError("all function entries must be FunctionSpec")
        if not spec.name or len(spec.name) > _NAME_LIMIT or "\0" in spec.name:
            raise VirtualizationPlanError("function name must be 1..128 non-NUL characters")
        _validate_rva_range(spec.rva, spec.size, f"function {spec.name!r}")
        _validate_spec_ranges(spec)
        if spec.size < TARGET_ENTRY_PATCH_SIZE:
            raise VirtualizationPlanError(
                f"function {spec.name!r} is too small for a five-byte near-JMP entry patch"
            )
        ordered.append(spec)
    ordered.sort(key=lambda item: (item.rva, item.size, item.name))
    owned = sorted(
        (rva, size, spec)
        for spec in ordered
        for rva, size in spec.ranges
    )
    for previous, current in zip(owned, owned[1:]):
        if current[0] < previous[0] + previous[1]:
            raise VirtualizationPlanError(
                f"selected functions {previous[2].name!r} and {current[2].name!r} overlap"
            )
    return tuple(ordered)


def _validate_source_relocations(
    relocations: Sequence[SourceDir64Relocation] | None,
    specs: Sequence[FunctionSpec],
    *,
    required: bool,
) -> tuple[SourceDir64Relocation, ...]:
    if relocations is None:
        if required:
            raise VirtualizationPlanError(
                "production planning requires explicit source DIR64 relocation metadata"
            )
        return ()

    normalized = []
    seen = set()
    for relocation in relocations:
        if not isinstance(relocation, SourceDir64Relocation):
            raise VirtualizationPlanError(
                "all source relocation entries must be SourceDir64Relocation"
            )
        _validate_rva_range(
            relocation.target_rva, 8, "source DIR64 relocation target"
        )
        if relocation.target_rva in seen:
            raise VirtualizationPlanError(
                f"duplicate source DIR64 relocation target RVA 0x{relocation.target_rva:X}"
            )
        seen.add(relocation.target_rva)
        normalized.append(relocation)
    normalized.sort()

    for relocation in normalized:
        relocation_end = relocation.target_rva + 8
        for spec in specs:
            for range_rva, range_size in spec.ranges:
                if relocation.target_rva < range_rva + range_size and range_rva < relocation_end:
                    raise FunctionRejected(
                        spec,
                        f"source DIR64 relocation target at RVA 0x{relocation.target_rva:X} overlaps the selected extent",
                    )
    return tuple(normalized)


def _unwind_flag_names(flags: int) -> str:
    names = []
    if flags & UNW_FLAG_EHANDLER:
        names.append("EHANDLER")
    if flags & UNW_FLAG_UHANDLER:
        names.append("UHANDLER")
    if flags & UNW_FLAG_CHAININFO:
        names.append("CHAININFO")
    return "|".join(names) or "none"


def _validate_source_exceptions(
    metadata: SourceExceptionMetadata | None,
    specs: Sequence[FunctionSpec],
    *,
    required: bool,
    allow_handlers: bool = False,
) -> tuple[
    tuple[PlannedRuntimeFunction, ...],
    tuple[PlannedRuntimeFunction, ...],
]:
    if metadata is None:
        if required:
            raise VirtualizationPlanError(
                "production planning requires complete source exception metadata"
            )
        return (), ()
    if not isinstance(metadata, SourceExceptionMetadata):
        raise VirtualizationPlanError(
            "source_exception_metadata must be SourceExceptionMetadata"
        )
    if metadata.records:
        _validate_rva_range(
            metadata.table_rva,
            len(metadata.records) * _RUNTIME_FUNCTION_SIZE,
            "source exception table",
        )
        if metadata.table_rva % 4:
            raise VirtualizationPlanError(
                "source exception table RVA must be four-byte aligned"
            )
    elif metadata.table_rva != 0:
        raise VirtualizationPlanError(
            "an empty source exception table must use RVA zero"
        )

    retained = []
    removed = []
    selected_by_spec: dict[str, list[SourceRuntimeFunction]] = {
        spec.name: [] for spec in specs
    }
    exact_range_records: dict[str, set[tuple[int, int]]] = {
        spec.name: set() for spec in specs
    }
    previous: SourceRuntimeFunction | None = None
    for index, record in enumerate(metadata.records):
        if not isinstance(record, SourceRuntimeFunction):
            raise VirtualizationPlanError(
                "all source exception records must be SourceRuntimeFunction"
            )
        _validate_rva_range(
            record.begin_rva,
            record.end_rva - record.begin_rva,
            "source runtime-function range",
        )
        _validate_rva_range(
            record.unwind_info_rva, 1, "source unwind-info RVA"
        )
        if record.unwind_info_rva % 4:
            raise VirtualizationPlanError(
                "source unwind-info RVA must be four-byte aligned"
            )
        if (
            not isinstance(record.unwind_flags, int)
            or record.unwind_flags < 0
            or record.unwind_flags
            & ~(UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO)
        ):
            raise VirtualizationPlanError(
                "source runtime-function has invalid unwind flags"
            )
        if previous is not None:
            if record.begin_rva < previous.begin_rva:
                raise VirtualizationPlanError(
                    "source runtime-function ranges are not sorted by BeginAddress"
                )
            if record.begin_rva < previous.end_rva:
                raise VirtualizationPlanError(
                    "source runtime-function ranges overlap"
                )
        previous = record

        source_record_rva = (
            metadata.table_rva + index * _RUNTIME_FUNCTION_SIZE
        )
        planned = PlannedRuntimeFunction(
            origin="source",
            begin_rva=record.begin_rva,
            end_rva=record.end_rva,
            unwind_info_rva=record.unwind_info_rva,
            unwind_flags=record.unwind_flags,
            record_rva=None,
            source_record_rva=source_record_rva,
        )
        selected = None
        exact_range = None
        for spec in specs:
            for range_rva, range_size in spec.ranges:
                if record.begin_rva < range_rva + range_size and range_rva < record.end_rva:
                    selected = spec
                    if (record.begin_rva, record.end_rva) == (
                            range_rva, range_rva + range_size):
                        exact_range = (range_rva, range_size)
                    break
            if selected is not None:
                break
        if selected is None:
            retained.append(planned)
            continue
        if exact_range is None:
            raise FunctionRejected(
                selected,
                "source runtime-function only partially matches the selected extent",
            )
        if record.unwind_flags and not allow_handlers:
            raise FunctionRejected(
                selected,
                "source runtime-function uses unsupported unwind flags "
                + _unwind_flag_names(record.unwind_flags),
            )
        selected_by_spec[selected.name].append(record)
        exact_range_records[selected.name].add(exact_range)
        removed.append(replace(planned, function_name=selected.name))

    by_identity = {record.identity: record for record in metadata.records}
    if len(by_identity) != len(metadata.records):
        raise VirtualizationPlanError("duplicate source runtime-function identity")
    terminal_by_identity = {}
    children_by_terminal: dict[tuple[int, int, int], list[tuple[int, int, int]]] = {}
    for record in metadata.records:
        identity = record.identity
        seen = set()
        current = record
        while current.unwind_flags & UNW_FLAG_CHAININFO:
            parent = current.chain_parent
            if parent is None or parent not in by_identity:
                raise VirtualizationPlanError(
                    "source CHAININFO parent is missing from the runtime-function inventory"
                )
            if parent in seen or parent == identity:
                raise VirtualizationPlanError("source CHAININFO linkage is cyclic")
            seen.add(parent)
            current = by_identity[parent]
        terminal = current.identity
        terminal_by_identity[identity] = terminal
        children_by_terminal.setdefault(terminal, []).append(identity)

    specs_by_name = {spec.name: spec for spec in specs}
    for name, records in selected_by_spec.items():
        spec = specs_by_name[name]
        if len(spec.ranges) > 1:
            missing_exact = set(spec.ranges) - exact_range_records[name]
            if missing_exact:
                rva, _size = sorted(missing_exact)[0]
                raise FunctionRejected(
                    spec,
                    "multi-range selection requires every fragment to match an "
                    f"exact source RUNTIME_FUNCTION (missing RVA 0x{rva:X})",
                )
        if not records:
            continue
        terminals = {terminal_by_identity[record.identity] for record in records}
        if len(terminals) != 1:
            raise FunctionRejected(
                spec, "selected ranges mix independent exception/unwind chains"
            )
        terminal = next(iter(terminals))
        required = set(children_by_terminal.get(terminal, ()))
        present = {record.identity for record in records}
        if required != present:
            raise FunctionRejected(
                spec,
                "CHAININFO fragments must be selected and retained as one whole chain",
            )
        terminal_record = by_identity[terminal]
        if ((terminal_record.begin_rva, terminal_record.end_rva)
                != (spec.rva, spec.rva + spec.size)):
            raise FunctionRejected(
                spec,
                "the primary selected range must be the terminal CHAININFO fragment",
            )
    return tuple(retained), tuple(removed)


def _allocate_exception_table(
    retained: Sequence[PlannedRuntimeFunction],
    removed: Sequence[PlannedRuntimeFunction],
    functions: Sequence[VirtualizedFunction],
    *,
    output_table_rva: int,
    source_table_rva: int | None,
    source_table_size: int,
) -> tuple[ExceptionTablePlan, tuple[VirtualizedFunction, ...]]:
    generated_drafts = tuple(
        PlannedRuntimeFunction(
            origin="generated",
            begin_rva=function.unwind.begin_rva,
            end_rva=function.unwind.end_rva,
            unwind_info_rva=function.unwind.unwind_info_rva,
            unwind_flags=0,
            record_rva=None,
            function_name=function.name,
        )
        for function in functions
    )
    merged_drafts = sorted(
        (*retained, *generated_drafts),
        key=lambda record: (
            record.begin_rva,
            record.end_rva,
            record.unwind_info_rva,
            record.origin,
        ),
    )
    for previous, current in zip(merged_drafts, merged_drafts[1:]):
        if current.begin_rva < previous.end_rva:
            raise VirtualizationPlanError(
                "retained and generated runtime-function ranges overlap"
            )

    allocated = tuple(
        replace(
            record,
            record_rva=output_table_rva + index * _RUNTIME_FUNCTION_SIZE,
        )
        for index, record in enumerate(merged_drafts)
    )
    retained_allocated = tuple(
        record for record in allocated if record.origin == "source"
    )
    generated_allocated = tuple(
        record for record in allocated if record.origin == "generated"
    )
    generated_by_begin = {
        record.begin_rva: record for record in generated_allocated
    }
    updated_functions = tuple(
        replace(
            function,
            unwind=replace(
                function.unwind,
                runtime_function_rva=generated_by_begin[
                    function.unwind.begin_rva
                ].record_rva,
            ),
        )
        for function in functions
    )
    table = b"".join(record.packed for record in allocated)
    return (
        ExceptionTablePlan(
            source_table_rva=source_table_rva,
            source_table_size=source_table_size,
            output_table_rva=output_table_rva,
            output_table_size=len(table),
            retained=retained_allocated,
            removed=tuple(removed),
            generated=generated_allocated,
            merged=allocated,
            table=table,
        ),
        updated_functions,
    )


def _decode_exact(spec: FunctionSpec, code: bytes):
    instructions = []
    starts = set()
    fragment_finals = []
    offset = 0
    for range_rva, range_size in spec.ranges:
        fragment_code = code[offset:offset + range_size]
        fragment = list(Decoder(64, fragment_code, ip=range_rva))
        if not fragment:
            raise FunctionRejected(spec, "declared extent contains no instructions")
        cursor = range_rva
        for instruction in fragment:
            if instruction.ip != cursor or instruction.code == 0 or instruction.len <= 0:
                raise FunctionRejected(spec, f"invalid instruction at RVA 0x{cursor:X}")
            starts.add(instruction.ip)
            cursor += instruction.len
        if cursor != range_rva + range_size:
            raise FunctionRejected(
                spec,
                f"decoder consumed 0x{cursor - range_rva:X} bytes, expected 0x{range_size:X}",
            )
        instructions.extend(fragment)
        fragment_finals.append((range_rva + range_size, fragment[-1],
                                fragment[-2] if len(fragment) > 1 else None))
        offset += range_size
    if offset != len(code):
        raise FunctionRejected(spec, "range layout sizes do not match the selected bytes")
    for instruction in instructions:
        if instruction.mnemonic == Mnemonic.JMP:
            # Top-level tail exit (validated by the lift and by the
            # direct-control proof's tail-exit approvals).
            try:
                if x64_lifter._tail_exit_kind(
                        instruction, spec.rva, spec.primary_end_rva,
                        contains=spec.owns_rva):
                    continue
            except x64_lifter.LiftUnsupported as exc:
                raise FunctionRejected(spec, str(exc)) from exc
        if instruction.mnemonic == Mnemonic.JMP or instruction.mnemonic in x64_lifter._CC:
            if instruction.op_kind(0) != OpKind.NEAR_BRANCH64:
                raise FunctionRejected(spec, "indirect or non-near branch")
            target = instruction.near_branch_target
            if not spec.owns_rva(target):
                kind = "jump" if instruction.mnemonic == Mnemonic.JMP else "conditional jump"
                raise FunctionRejected(
                    spec,
                    f"branch target RVA 0x{target:X} is not an instruction "
                    f"boundary of the declared extent: the {kind} leaves it",
                )
            if target not in starts:
                raise FunctionRejected(
                    spec,
                    f"branch target RVA 0x{target:X} is not an instruction boundary",
                )
    range_starts = {rva for rva, _size in spec.ranges}
    for range_end, final, previous in fragment_finals:
        if range_end in range_starts:
            # Adjacent runtime records remain physically contiguous; falling
            # through that boundary is ordinary intra-function control flow.
            continue
        # No fall-through off a non-adjacent fragment: a plain RET, a terminal
        # unconditional near JMP whose in-extent target was proven above, or
        # padding lifted as a fail-fast HALT.
        if not x64_lifter.is_closed_terminator(final, previous):
            raise FunctionRejected(
                spec,
                "declared extent must end in a plain RET, an in-extent near JMP, "
                "or INT3 padding after a CALL",
            )
    return instructions


def _range_layout(spec: FunctionSpec) -> tuple[tuple[int, int, int], ...]:
    """(range RVA, range size, offset of the range in the concatenated bytes)."""
    layout = []
    offset = 0
    for range_rva, range_size in spec.ranges:
        layout.append((range_rva, range_size, offset))
        offset += range_size
    return tuple(layout)


def _validate_preserved(
    spec: FunctionSpec,
    original: bytes,
    preserved: Iterable[Any],
    call_analysis: x64_lifter.InternalCallAnalysis,
) -> tuple[PreservedNativeRange, ...]:
    """Admit kept-native ranges independently of whoever proposed them.

    Each must be exactly one `add rsp / pop / ret` epilogue of the original
    bytes (lifter/unwind_epilogue.py), start at the return address of the
    native call it names, end in a top-level return of the function, lie
    inside one range of the function clear of the entry patch, and the ranges
    must be sorted and disjoint. Nothing else in a selected function can stay
    native."""
    try:
        items = tuple(preserved)
    except TypeError as exc:
        raise FunctionRejected(spec, "preserved epilogues must be a sequence") from exc
    return_sites = {
        site.return_rva: site.rva for site in call_analysis.external_calls
    }
    top_level_returns = frozenset(call_analysis.top_level_return_rvas)
    layout = _range_layout(spec)
    validated = []
    previous_end = 0
    for item in items:
        rva = getattr(item, "rva", None)
        size = getattr(item, "size", None)
        call_rva = getattr(item, "call_rva", None)
        if type(rva) is not int or type(size) is not int or type(call_rva) is not int:
            raise FunctionRejected(spec, "preserved epilogue has an invalid shape")
        label = f"preserved epilogue at RVA 0x{rva:X}"
        if not 0 < size <= unwind_epilogue.MAX_PRESERVED_BYTES:
            raise FunctionRejected(spec, f"{label} has an invalid size {size}")
        if rva < previous_end:
            raise FunctionRejected(
                spec, f"{label} is out of order or overlaps the previous one")
        previous_end = rva + size
        owner = next(
            (entry for entry in layout
             if entry[0] <= rva and rva + size <= entry[0] + entry[1]),
            None,
        )
        if owner is None:
            raise FunctionRejected(
                spec, f"{label} is not inside one range of the function")
        if rva < spec.rva + TARGET_ENTRY_PATCH_SIZE and spec.rva < rva + size:
            raise FunctionRejected(
                spec, f"{label} overlaps the five-byte entry patch")
        range_rva, range_size, offset = owner
        range_bytes = original[offset:offset + range_size]
        if unwind_epilogue.strict_ret_epilogue(range_bytes, rva - range_rva) != size:
            raise FunctionRejected(
                spec, f"{label} is not exactly an add rsp / pop / ret epilogue")
        if return_sites.get(rva) != call_rva:
            raise FunctionRejected(
                spec,
                f"{label} does not start at the return address of the native "
                f"call at RVA 0x{call_rva:X}",
            )
        if rva + size - 1 not in top_level_returns:
            # An internal return hands the unwinder a PC inside the function.
            raise FunctionRejected(
                spec, f"{label} does not end in a top-level return of the function")
        local = rva - range_rva
        validated.append(PreservedNativeRange(
            rva=rva,
            size=size,
            sha256=hashlib.sha256(range_bytes[local:local + size]).hexdigest(),
            call_rva=call_rva,
        ))
    return tuple(validated)


def tombstone_patches(
    spec: FunctionSpec,
    original: bytes,
    entry_displacement: int,
    preserved: Sequence[PreservedNativeRange] = (),
) -> tuple[bytes, tuple[TargetFragmentPatch, ...]]:
    """The bytes that replace a selected function: INT3 everywhere, the
    original bytes in each preserved range, then `E9 rel32` at the entry.
    Returns the primary range's patch and one patch per further fragment."""
    primary = b""
    fragments = []
    for range_rva, range_size, offset in _range_layout(spec):
        patch = bytearray(b"\xCC" * range_size)
        for item in preserved:
            if range_rva <= item.rva and item.rva + item.size <= range_rva + range_size:
                local = item.rva - range_rva
                patch[local:local + item.size] = original[
                    offset + local:offset + local + item.size]
        if (range_rva, range_size) == (spec.rva, spec.size):
            patch[:TARGET_ENTRY_PATCH_SIZE] = (
                b"\xE9" + struct.pack("<i", entry_displacement))
            primary = bytes(patch)
        else:
            fragments.append(TargetFragmentPatch(
                patch_rva=range_rva,
                patch=bytes(patch),
                original_extent_size=range_size,
            ))
    return primary, tuple(fragments)


def _audit_entry_patch(
    spec: FunctionSpec,
    primary_patch: bytes,
    call_analysis: x64_lifter.InternalCallAnalysis,
) -> None:
    """Refuse a thunk placement whose entry jump could read as an epilogue at
    a PC the runtime presents inside it.

    A fault published at the second to fifth byte of a function is presented
    to the unwinder at a PC where the tombstone holds `rel32` displacement
    bytes instead of INT3. Its epilogue test decodes them, in the prolog too
    (lifter/unwind_epilogue.py). They are known only here, so every such PC is
    scanned for every frame register, with any jump out of the range counted
    as leaving the function. (An in-extent call cannot return there: it would
    have to straddle the function's first byte.)"""
    presented = {site.return_rva for site in call_analysis.external_calls}
    presented.update(call_analysis.published_fault_rvas)
    for rva in sorted(presented):
        offset = rva - spec.rva
        if not 0 < offset < TARGET_ENTRY_PATCH_SIZE:
            continue
        if any(
            unwind_epilogue.scan(
                primary_patch, offset, frame_register=register,
            ).in_epilogue is not False
            for register in range(16)
        ):
            raise FunctionRejected(
                spec,
                f"RVA 0x{rva:X} can be presented to the unwinder inside the "
                "entry jump, whose displacement bytes for this thunk placement "
                "read as an epilogue",
            )


def verify_target_patch(function: "VirtualizedFunction", original: bytes) -> None:
    """Recompute a function's tombstone from its original bytes and require
    the manifest's patch to be exactly that. Kept-native ranges are re-admitted
    from scratch (`_validate_preserved`), so a manifest cannot keep anything
    but return-site epilogues of the bytes actually being replaced."""
    spec = FunctionSpec(
        function.name, function.target_rva, function.target_size,
        function.target_ranges,
    )
    patch = function.target_entry_patch
    if len(original) != spec.code_size:
        raise VirtualizationPlanError(
            f"function {spec.name!r} original bytes do not match its ranges")
    preserved = tuple(patch.preserved_native_ranges)
    if preserved:
        try:
            analysis = x64_lifter.analyze_internal_calls(
                original, base=spec.rva, ranges=spec.ranges)
        except (x64_lifter.LiftUnsupported, SyntaxError, ValueError) as exc:
            raise FunctionRejected(spec, f"call analysis rejected: {exc}") from exc
        if _validate_preserved(spec, original, preserved, analysis) != preserved:
            raise FunctionRejected(
                spec, "preserved epilogue bytes differ from the source image")
    expected_policy = (
        TARGET_TOMBSTONE_POLICY_PRESERVED if preserved else TARGET_TOMBSTONE_POLICY
    )
    primary, fragments = tombstone_patches(
        spec, original, patch.displacement, preserved)
    if (
        patch.patch != primary
        or patch.fragment_patches != fragments
        or patch.tombstone_policy != expected_policy
    ):
        raise FunctionRejected(
            spec, "target patch is not the tombstone of its original bytes")


def _compile_one(
    spec: FunctionSpec,
    reader: ExecutableReader,
    *,
    rolling: bool,
    rolling_seed: bytes | None,
    opcode_table: OpcodeTable,
    mutate_level: int = 0,
    mutate_master: bytes | None = None,
    block_format: bool = False,
) -> _Compiled:
    pieces = []
    try:
        for range_rva, range_size in spec.ranges:
            pieces.append(bytes(
                reader.read_file_backed_executable(range_rva, range_size)
            ))
    except FunctionRejected:
        raise
    except (TypeError, ValueError, VirtualizationPlanError) as exc:
        raise FunctionRejected(spec, str(exc)) from exc
    original = b"".join(pieces)
    if len(original) != spec.code_size:
        raise FunctionRejected(
            spec,
            f"strict reader returned {len(original)} bytes, expected {spec.code_size}",
        )
    _decode_exact(spec, original)
    try:
        # A direct CALL to the CRT stack probe is recognized only by its
        # exact bytes in this image (x64_lifter.MSVC_CHKSTK_X64).
        stack_probe_rvas = x64_lifter.stack_probe_targets(
            original, spec.rva, reader.read_file_backed_executable,
            ranges=spec.ranges,
        )
        call_analysis = x64_lifter.analyze_internal_calls(
            original, base=spec.rva, ranges=spec.ranges,
            stack_probe_rvas=stack_probe_rvas,
        )
        assembly = x64_lifter.lift_function(
            original, base=spec.rva, strict_frame=True, ranges=spec.ranges,
            stack_probe_rvas=stack_probe_rvas,
        )
        # OPTIONAL, DEFAULT-OFF metamorphic mutation of the lifted .vasm between
        # lift and assembly. At mutate_level 0 (the default) the lifter/oracle
        # path is untouched and stays byte-identical/green; only an explicit
        # non-zero level engages the seeded, oracle-proven transformation engine.
        if mutate_level > 0:
            try:  # package import
                from daedalus import daedalus_mutate
                from daedalus.metamorph_seed import MetamorphSeed, DOMAIN_MBA
            except ImportError:  # standalone: daedalus/ on sys.path
                import daedalus_mutate  # type: ignore
                from metamorph_seed import MetamorphSeed, DOMAIN_MBA  # type: ignore
            master = (
                mutate_master
                if mutate_master is not None
                else (rolling_seed if rolling_seed is not None
                      else opcode_table.sha256.encode("ascii"))
            )
            fn_seed = MetamorphSeed(master).subseed_for_program(
                DOMAIN_MBA, spec.name
            )
            assembly = daedalus_mutate.mutate_source(
                assembly, seed=fn_seed, level=mutate_level
            )
        if block_format:
            # 'DVSB' sealing needs every basic-block leader; the assembler's
            # code labels are exactly that set (plus offset 0).
            program, leaders = daedalus_asm.assemble_with_labels(
                assembly,
                opcodes=opcode_table.assembler_mapping(),
                masks=opcode_table.operand_masks_dict(),
            )
            leaders = tuple(leaders)
        else:
            program = daedalus_asm.assemble(
                assembly,
                opcodes=opcode_table.assembler_mapping(),
                masks=opcode_table.operand_masks_dict(),
            )
            leaders = ()
    except (x64_lifter.LiftUnsupported, SyntaxError, ValueError) as exc:
        raise FunctionRejected(spec, f"whole-function lift rejected: {exc}") from exc

    program_format = "plain"
    if rolling:
        assert rolling_seed is not None
        function_seed = hashlib.sha256(
            b"Lethe-virtual-function\0"
            + rolling_seed
            + spec.name.encode("utf-8")
            + struct.pack("<II", spec.rva, spec.size)
        ).digest()[:16]
        program = daedalus_rolling.pack_rolling_blob(
            program,
            function_seed,
            optable=opcode_table.decoder_mapping(),
            masks=opcode_table.operand_masks_dict(),
        )
        program_format = "rolling"

    thunk_symbol = _symbol_stem(spec)
    descriptor_symbol = thunk_symbol + "_descriptor"
    return _Compiled(
        spec=spec,
        original=original,
        program=program,
        program_format=program_format,
        thunk_symbol=thunk_symbol,
        descriptor_symbol=descriptor_symbol,
        thunk_asm=win64_thunk.render_entry_thunk(
            thunk_symbol, descriptor_symbol,
            large_frame=(
                call_analysis.guest_stack_bytes > x64_lifter.GUEST_STACK_BYTES
            ),
        ),
        call_analysis=call_analysis,
        leaders=leaders,
    )


def compile_virtualization_manifest(
    specs: Sequence[FunctionSpec],
    reader: ExecutableReader,
    *,
    generated_text_rva: int,
    generated_data_rva: int,
    rolling: bool = False,
    rolling_seed: bytes | None = None,
    opcode_table: OpcodeTable | None = None,
    require_shuffled_opcodes: bool = False,
    expected_opcode_mapping_sha256: str | None = None,
    source_dir64_relocations: Sequence[SourceDir64Relocation] | None = None,
    require_source_relocation_metadata: bool = False,
    runtime_common_rva: int | None = None,
    runtime_common_large_rva: int | None = None,
    source_exception_metadata: SourceExceptionMetadata | None = None,
    require_source_exception_metadata: bool = False,
    program_sealer: Callable[[FunctionSpec, bytes], tuple[bytes, bytes]] | None = None,
    block_format: bool = False,
    mutate_level: int = 0,
    mutate_master: bytes | None = None,
    reserve_xfg_hash_slots: bool = False,
    source_policy: Callable[..., Any] | None = None,
) -> VirtualizationManifest:
    """Compile an all-or-nothing selected-function virtualization manifest.

    ``generated_text_rva`` and ``generated_data_rva`` are reservations supplied
    by a future packer placement stage. This function only plans bytes, ranges,
    relocations, CFG targets, and unwind records; it never writes an output PE.

    ``source_policy(spec, unwind_info_rva, unwind_flags, call_analysis,
    instructions)`` returns a rejection reason or None, or a decision object
    with ``reason`` and ``preserved`` (lifter/exception_policy.Tier1Decision).
    It must prove a language handler resume-free and may veto native calls;
    without it every source record with unwind flags is rejected. ``preserved``
    names return-site epilogues whose original bytes stay in the image; each is
    re-validated here (``_validate_preserved``).
    """
    ordered = _validate_specs(specs)
    supplied_opcode_table = opcode_table
    if opcode_table is None:
        opcode_table = OpcodeTable.canonical()
    elif not isinstance(opcode_table, OpcodeTable):
        raise VirtualizationPlanError(
            "opcode_table must be an immutable OpcodeTable instance"
        )
    if require_shuffled_opcodes and (
        supplied_opcode_table is None or opcode_table.is_canonical
    ):
        raise VirtualizationPlanError(
            "shuffled production planning requires an explicit non-canonical opcode table"
        )
    if require_shuffled_opcodes and expected_opcode_mapping_sha256 is None:
        raise VirtualizationPlanError(
            "shuffled production planning requires the opcode mapping SHA-256 extracted from the stub export"
        )
    if require_shuffled_opcodes and opcode_table.mask_entries is None:
        raise VirtualizationPlanError(
            "shuffled production planning requires the per-build operand masks"
        )
    if expected_opcode_mapping_sha256 is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_opcode_mapping_sha256):
            raise VirtualizationPlanError(
                "expected opcode mapping SHA-256 must be 64 hexadecimal characters"
            )
        if opcode_table.sha256 != expected_opcode_mapping_sha256.lower():
            raise VirtualizationPlanError(
                "opcode mapping SHA-256 does not match the production stub mapping"
            )
    source_relocation_metadata_complete = source_dir64_relocations is not None
    checked_source_relocations = _validate_source_relocations(
        source_dir64_relocations,
        ordered,
        required=(
            require_source_relocation_metadata or require_shuffled_opcodes
        ),
    )
    source_exception_metadata_complete = source_exception_metadata is not None
    retained_runtime_functions, removed_runtime_functions = (
        _validate_source_exceptions(
            source_exception_metadata,
            ordered,
            required=(
                require_source_exception_metadata or require_shuffled_opcodes
            ),
            allow_handlers=source_policy is not None,
        )
    )
    if source_policy is not None and not callable(source_policy):
        raise VirtualizationPlanError("source_policy must be callable")
    if runtime_common_large_rva is not None:
        _validate_rva_range(
            runtime_common_large_rva, 1, "runtime large common entry")
    if runtime_common_rva is not None:
        _validate_rva_range(runtime_common_rva, 1, "runtime common entry")
    elif require_shuffled_opcodes:
        raise VirtualizationPlanError(
            "production planning requires the numeric runtime common RVA resolved from the stub export"
        )
    _validate_rva_range(generated_text_rva, 1, "generated text reservation")
    _validate_rva_range(generated_data_rva, 1, "generated data reservation")
    if generated_text_rva % 16 or generated_data_rva % 16:
        raise VirtualizationPlanError("generated text and data RVAs must be 16-byte aligned")
    if rolling:
        if rolling_seed is None or len(rolling_seed) != 16:
            raise VirtualizationPlanError("rolling mode requires a deterministic 16-byte seed")
        rolling_seed = bytes(rolling_seed)
    elif rolling_seed is not None:
        raise VirtualizationPlanError("rolling_seed is only valid when rolling=True")
    if program_sealer is not None and not callable(program_sealer):
        raise VirtualizationPlanError("program_sealer must be callable")
    if program_sealer is not None and rolling:
        raise VirtualizationPlanError(
            "authenticated page envelopes are incompatible with rolling programs"
        )
    if not isinstance(block_format, bool):
        raise VirtualizationPlanError("block_format must be a bool")
    if block_format and program_sealer is None:
        raise VirtualizationPlanError(
            "block-format sealing requires a block-capable program_sealer"
        )

    if not isinstance(mutate_level, int) or mutate_level < 0:
        raise VirtualizationPlanError("mutate_level must be a non-negative integer")
    if not isinstance(reserve_xfg_hash_slots, bool):
        raise VirtualizationPlanError("reserve_xfg_hash_slots must be a bool")
    compiled = tuple(
        _compile_one(
            spec,
            reader,
            rolling=rolling,
            rolling_seed=rolling_seed,
            opcode_table=opcode_table,
            mutate_level=mutate_level,
            mutate_master=mutate_master,
            block_format=block_format,
        )
        for spec in ordered
    )
    source_records = {record.begin_rva: record for record in removed_runtime_functions}
    if source_policy is not None:
        decided = []
        for item in compiled:
            record = source_records.get(item.spec.rva)
            if record is None:
                decided.append(item)
                continue
            decision = source_policy(
                item.spec,
                record.unwind_info_rva,
                record.unwind_flags,
                item.call_analysis,
                tuple(_decode_exact(item.spec, item.original)),
            )
            if decision is None or isinstance(decision, str):
                reason, proposed = decision, ()
            elif hasattr(decision, "reason") and hasattr(decision, "preserved"):
                reason, proposed = decision.reason, decision.preserved
            else:
                raise VirtualizationPlanError(
                    "source_policy must return None, a reason or a decision")
            if reason:
                raise FunctionRejected(item.spec, reason)
            decided.append(replace(item, preserved=_validate_preserved(
                item.spec, item.original, proposed, item.call_analysis)))
        compiled = tuple(decided)
    # The source RUNTIME_FUNCTION of a selected function is kept whenever the
    # runtime can present the function's frame to the unwinder: a native
    # call-out publishes the original return-site VA and the guest RSP as a
    # machine frame, and a fault inside the interpreter at a published guest
    # instruction is presented at that instruction by the bridge. The guest
    # frame is bit-identical to native, so the original unwind data (and any
    # proven resume-free language handler) apply exactly. The tombstoned range
    # never executes except its entry JMP, which sits before any prolog
    # operation. Functions that can neither call out nor fault keep the old
    # replace-only treatment.
    native_call_targets = {
        item.spec.rva for item in compiled
        if item.call_analysis.external_calls
        or item.call_analysis.published_fault_rvas
        or (item.spec.rva in source_records
            and source_records[item.spec.rva].unwind_flags)
    }
    if native_call_targets:
        if source_exception_metadata is None:
            calling = next(
                (item.spec for item in compiled if item.call_analysis.external_calls),
                None,
            )
            if calling is not None:
                raise VirtualizationPlanError(
                    "native call-outs require complete source exception metadata"
                )
            native_call_targets = set()
        native_call_names = {
            item.spec.name for item in compiled if item.spec.rva in native_call_targets
        }
        kept = tuple(
            record for record in removed_runtime_functions
            if record.function_name in native_call_names
        )
        # A function without a source record is a leaf natively too: the
        # unwinder takes its return address from [RSP] at a presented fault,
        # exactly as for the original. A function that calls out cannot be a
        # leaf, so its record is mandatory.
        calling = {
            item.spec.rva for item in compiled if item.call_analysis.external_calls
        }
        missing = calling - {record.begin_rva for record in kept}
        if missing:
            rejected = next(item.spec for item in compiled if item.spec.rva in missing)
            raise FunctionRejected(
                rejected,
                "native call-outs require the selected function's exact source "
                "RUNTIME_FUNCTION for unwinding",
            )
        retained_runtime_functions = tuple(sorted(
            (*retained_runtime_functions, *kept),
            key=lambda record: record.source_record_rva,
        ))
        removed_runtime_functions = tuple(
            record for record in removed_runtime_functions if record not in kept
        )

    descriptor_version = DESCRIPTOR_VERSION_PLAIN
    if program_sealer is not None:
        sealed_items = []
        for item in compiled:
            try:
                if block_format:
                    sealed, program_id = program_sealer(
                        item.spec, item.program, item.leaders
                    )
                else:
                    sealed, program_id = program_sealer(
                        item.spec, item.program
                    )
                sealed = bytes(sealed)
                program_id = bytes(program_id)
            except (TypeError, ValueError) as exc:
                raise FunctionRejected(
                    item.spec, f"authenticated page sealing rejected: {exc}"
                ) from exc
            if not sealed:
                raise FunctionRejected(
                    item.spec, "authenticated page sealer returned an empty envelope"
                )
            if len(program_id) != 16:
                raise FunctionRejected(
                    item.spec,
                    "authenticated page sealer must return a 16-byte program identity",
                )
            sealed_items.append(
                replace(
                    item,
                    program=sealed,
                    program_format="blocks-v1" if block_format else "paged-v1",
                    program_id=program_id,
                )
            )
        compiled = tuple(sealed_items)
        descriptor_version = (
            DESCRIPTOR_VERSION_BLOCK if block_format
            else DESCRIPTOR_VERSION_PAGED
        )

    # When reserving a /GUARD:XFG hash slot, leave 8 bytes immediately before
    # each thunk for the lifted function hash (re-emitted at ``thunk_rva - 8``
    # by the packer) while keeping each thunk entry 16-byte aligned so it
    # remains a valid CFG/XFG call target. Non-XFG inputs use
    # ``reserved_prologue == 0`` and are byte-identical to the original packed
    # layout.
    reserved_prologue = 8 if reserve_xfg_hash_slots else 0
    text_cursor = 0
    data_cursor = 0
    functions = []
    for item in compiled:
        thunk_offset = _align(text_cursor + reserved_prologue, 16)
        thunk_rva = generated_text_rva + thunk_offset
        text_cursor = thunk_offset + win64_thunk.THUNK_CODE_SIZE

        entry_displacement = thunk_rva - (
            item.spec.rva + TARGET_ENTRY_PATCH_SIZE
        )
        if not -(1 << 31) <= entry_displacement <= (1 << 31) - 1:
            raise VirtualizationPlanError(
                f"function {item.spec.name!r} target-to-thunk displacement is outside signed rel32 range"
            )
        primary_patch, fragment_patches = tombstone_patches(
            item.spec, item.original, entry_displacement, item.preserved)
        if item.spec.rva in source_records:
            _audit_entry_patch(item.spec, primary_patch, item.call_analysis)
        target_entry_patch = TargetEntryPatch(
            patch_rva=item.spec.rva,
            destination_rva=thunk_rva,
            displacement=entry_displacement,
            patch=primary_patch,
            original_extent_size=item.spec.size,
            tombstone_policy=(
                TARGET_TOMBSTONE_POLICY_PRESERVED if item.preserved
                else TARGET_TOMBSTONE_POLICY
            ),
            fragment_patches=fragment_patches,
            preserved_native_ranges=item.preserved,
        )
        large_frame = (
            item.call_analysis.guest_stack_bytes > x64_lifter.GUEST_STACK_BYTES
        )
        entry_rva = runtime_common_large_rva if large_frame else runtime_common_rva
        entry_symbol = (
            STUB_COMMON_LARGE_ENTRY_EXPORT if large_frame else STUB_COMMON_ENTRY_EXPORT
        )
        if large_frame and runtime_common_rva is not None and entry_rva is None:
            raise VirtualizationPlanError(
                f"function {item.spec.name!r} needs the large bridge entry "
                f"({STUB_COMMON_LARGE_ENTRY_EXPORT}), which this stub does not export"
            )
        if entry_rva is not None:
            common_displacement = entry_rva - (
                thunk_rva + win64_thunk.THUNK_COMMON_REL32_OFFSET + 4
            )
            if not -(1 << 31) <= common_displacement <= (1 << 31) - 1:
                raise VirtualizationPlanError(
                    f"function {item.spec.name!r} thunk-to-runtime displacement is outside signed rel32 range"
                )

        program_offset = _align(data_cursor, 16)
        program_rva = generated_data_rva + program_offset
        data_cursor = program_offset + len(item.program)

        unwind_offset = _align(data_cursor, 4)
        unwind_rva = generated_data_rva + unwind_offset
        data_cursor = unwind_offset + len(win64_thunk.THUNK_UNWIND_INFO)

        descriptor_offset = _align(data_cursor, 8)
        descriptor_rva = generated_data_rva + descriptor_offset
        if descriptor_version in (
            DESCRIPTOR_VERSION_PAGED, DESCRIPTOR_VERSION_BLOCK
        ):
            descriptor_data = struct.pack(
                "<IIQ16sQ",
                descriptor_version,
                len(item.program),
                0,
                item.program_id,
                0,
            )
            image_base_field_offset = 32
        else:
            descriptor_data = struct.pack(
                "<IIQQ", DESCRIPTOR_VERSION_PLAIN, len(item.program), 0, 0
            )
            image_base_field_offset = 16
        data_cursor = descriptor_offset + len(descriptor_data)

        # The record stops before the shim's final tail `jmp [rsp+8]`, which
        # must unwind as a leaf (win64_thunk.THUNK_UNWIND_END_OFFSET).
        end_rva = thunk_rva + win64_thunk.THUNK_UNWIND_END_OFFSET
        if thunk_rva + win64_thunk.THUNK_CODE_SIZE > _RVA_LIMIT:
            raise VirtualizationPlanError(
                "generated text output has an invalid RVA range"
            )
        if descriptor_rva + len(descriptor_data) > _RVA_LIMIT:
            raise VirtualizationPlanError(
                "generated data output has an invalid RVA range"
            )
        runtime_function = struct.pack("<III", thunk_rva, end_rva, unwind_rva)
        relocations = (
            RelocationRequirement(
                kind="REL32",
                patch_rva=thunk_rva + win64_thunk.THUNK_COMMON_REL32_OFFSET,
                target_rva=entry_rva,
                target_symbol=entry_symbol,
            ),
            RelocationRequirement(
                kind="DIR64",
                patch_rva=(
                    thunk_rva + win64_thunk.THUNK_DESCRIPTOR_POINTER_OFFSET
                ),
                target_rva=descriptor_rva,
                add_image_base=True,
            ),
            RelocationRequirement(
                kind="DIR64",
                patch_rva=descriptor_rva + 8,
                target_rva=program_rva,
                add_image_base=True,
            ),
            RelocationRequirement(
                kind="DIR64",
                patch_rva=descriptor_rva + image_base_field_offset,
                target_rva=0,
                add_image_base=True,
            ),
        )
        has_internal_calls = bool(item.call_analysis.internal_call_rvas)
        has_native_calls = bool(item.call_analysis.external_calls)
        capabilities = {
            "cet_shadow_stack_balanced": True,
            "cfg_target_declared": True,
            "exception_handlers_supported": bool(
                item.spec.rva in source_records
                and source_records[item.spec.rva].unwind_flags
            ),
            "external_calls_supported": has_native_calls,
            "external_interior_entries_supported": False,
            "direct_internal_calls_supported": True,
            "leaf_only": not (has_internal_calls or has_native_calls),
            "nonvolatile_registers_preserved": True,
            "stack_arguments_supported": True,
            "target_entry_rel32_patch_emitted": True,
            "unwind_info_emitted": True,
            "unwind_materialized_and_registered": False,
            "whole_function_only": True,
            "xfg_function_hash_emitted": reserve_xfg_hash_slots,
            "xmm_state_supported": True,
            "return_address_shadow_validated": has_internal_calls,
        }
        if descriptor_version == DESCRIPTOR_VERSION_PAGED:
            capabilities["authenticated_bytecode_paging"] = True
        if descriptor_version == DESCRIPTOR_VERSION_BLOCK:
            capabilities["authenticated_bytecode_blocks"] = True
        functions.append(
            VirtualizedFunction(
                name=item.spec.name,
                target_rva=item.spec.rva,
                target_size=item.spec.size,
                original_sha256=hashlib.sha256(item.original).hexdigest(),
                target_entry_patch=target_entry_patch,
                program_format=item.program_format,
                program=item.program,
                program_sha256=hashlib.sha256(item.program).hexdigest(),
                program_id=item.program_id,
                program_rva=program_rva,
                thunk_symbol=item.thunk_symbol,
                descriptor_symbol=item.descriptor_symbol,
                thunk_asm=item.thunk_asm,
                thunk_template=win64_thunk.render_entry_thunk_bytes(),
                thunk_sha256=hashlib.sha256(
                    win64_thunk.render_entry_thunk_bytes()
                ).hexdigest(),
                descriptor_rva=descriptor_rva,
                descriptor_data=descriptor_data,
                required_relocations=relocations,
                generated_executable_ranges=(
                    GeneratedExecutableRange(
                        symbol=item.thunk_symbol,
                        rva=thunk_rva,
                        size=win64_thunk.THUNK_CODE_SIZE,
                    ),
                ),
                cfg_target_rvas=(thunk_rva,),
                unwind=UnwindPlan(
                    begin_rva=thunk_rva,
                    end_rva=end_rva,
                    unwind_info_rva=unwind_rva,
                    unwind_info=win64_thunk.THUNK_UNWIND_INFO,
                    runtime_function=runtime_function,
                    runtime_function_rva=0,
                ),
                capabilities=capabilities,
                internal_call_rvas=item.call_analysis.internal_call_rvas,
                max_internal_call_depth=item.call_analysis.max_call_depth,
                target_ranges=item.spec.ranges,
                guest_stack_bytes=item.call_analysis.guest_stack_bytes,
            )
        )

    exception_offset = _align(data_cursor, 4)
    exception_table_rva = generated_data_rva + exception_offset
    exception_record_count = len(retained_runtime_functions) + len(functions)
    exception_table_size = exception_record_count * _RUNTIME_FUNCTION_SIZE
    _validate_rva_range(
        exception_table_rva,
        exception_table_size,
        "generated exception-table output",
    )
    exception_table, allocated_functions = _allocate_exception_table(
        retained_runtime_functions,
        removed_runtime_functions,
        functions,
        output_table_rva=exception_table_rva,
        source_table_rva=(
            source_exception_metadata.table_rva
            if source_exception_metadata is not None
            else None
        ),
        source_table_size=(
            len(source_exception_metadata.records) * _RUNTIME_FUNCTION_SIZE
            if source_exception_metadata is not None
            else 0
        ),
    )
    functions = list(allocated_functions)
    data_cursor = exception_offset + exception_table_size

    text_size = _align(text_cursor, 16)
    data_size = _align(data_cursor, 16)
    _validate_rva_range(generated_text_rva, text_size, "generated text output")
    _validate_rva_range(generated_data_rva, data_size, "generated data output")
    generated_ranges = (
        (generated_text_rva, generated_text_rva + text_size, "generated text"),
        (generated_data_rva, generated_data_rva + data_size, "generated data"),
    )
    if not (
        generated_ranges[0][1] <= generated_ranges[1][0]
        or generated_ranges[1][1] <= generated_ranges[0][0]
    ):
        raise VirtualizationPlanError("generated text and data reservations overlap")
    for spec in ordered:
        for start, end, label in generated_ranges:
            if spec.rva < end and start < spec.rva + spec.size:
                raise VirtualizationPlanError(
                    f"function {spec.name!r} overlaps {label} reservation"
                )

    return VirtualizationManifest(
        version=MANIFEST_VERSION,
        generated_text_rva=generated_text_rva,
        generated_text_size=text_size,
        generated_data_rva=generated_data_rva,
        generated_data_size=data_size,
        opcode_mapping_identity=opcode_table.identity,
        opcode_mapping_sha256=opcode_table.sha256,
        runtime_common_rva=runtime_common_rva,
        source_relocation_metadata_complete=(
            source_relocation_metadata_complete
        ),
        checked_source_dir64_relocations=checked_source_relocations,
        source_exception_metadata_complete=source_exception_metadata_complete,
        exception_table=exception_table,
        functions=tuple(functions),
        runtime_common_large_rva=runtime_common_large_rva,
    )


__all__ = [
    "EXTERNAL_ENTRY_ASSUMPTION",
    "ExceptionTablePlan",
    "ExecutableReader",
    "FunctionRejected",
    "FunctionSpec",
    "GeneratedExecutableRange",
    "IMAGE_SCN_MEM_EXECUTE",
    "OpcodeTable",
    "PlannedRuntimeFunction",
    "PreservedNativeRange",
    "RelocationRequirement",
    "SectionBytes",
    "SectionImage",
    "SourceDir64Relocation",
    "SourceExceptionMetadata",
    "SourceRuntimeFunction",
    "STUB_COMMON_ENTRY_EXPORT",
    "STUB_COMMON_LARGE_ENTRY_EXPORT",
    "STUB_HANDLER_VARIANT_HASH_EXPORT",
    "STUB_OPCODE_HASH_EXPORT",
    "TARGET_ENTRY_PATCH_SIZE",
    "TARGET_PRESERVED_EPILOGUE_POLICY",
    "TARGET_TOMBSTONE_POLICY",
    "TARGET_TOMBSTONE_POLICY_PRESERVED",
    "TargetEntryPatch",
    "UNW_FLAG_CHAININFO",
    "UNW_FLAG_EHANDLER",
    "UNW_FLAG_UHANDLER",
    "UnwindPlan",
    "VirtualizationManifest",
    "VirtualizationPlanError",
    "VirtualizedFunction",
    "compile_virtualization_manifest",
    "tombstone_patches",
    "verify_target_patch",
]
