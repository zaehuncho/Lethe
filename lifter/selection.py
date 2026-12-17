"""Rank liftable functions and build a ready selected-function virtualization
selection for one PE (work item 6; CLI: tools/virtualization_select.py).

The selection is only ever a subset of what the production packer accepts:

1. discovery (lifter/function_discovery.py) must report the candidate as an
   exact runtime-function extent, liftable, with a passing direct-control gate
   (no direct edge from outside into its interior);
2. owner filters apply: ``exclude`` always wins; ``include`` forces a liftable
   candidate past the default filters; ``hot`` functions (a performance list)
   stay native unless explicitly included; tiny functions and one-call
   wrappers are skipped by default;
3. candidates are ranked by the amount of real work they contain;
4. the final set is validated by the production planner itself -- the same
   relocation, exception-metadata, Tier-1 handler and lift checks as
   ``packer/virtualize.py`` -- plus the whole-selection direct-control proof
   with the exact tail-exit approvals the packer requires; a function either
   rejects is dropped with the reason.

Cost: per function, the lifted program and its sealed page envelope at the
packer's page size; for the selection, the planner's exact generated text and
data sizes (thunks, descriptors, envelopes, unwind data, exception table).
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Sequence

from iced_x86 import Decoder, Mnemonic, OpKind, Register

from . import (
    direct_control_flow, exception_policy, function_discovery,
    virtualization_plan as plan, x64_lifter,
)

try:
    from daedalus import daedalus_asm
except ImportError:  # standalone
    import daedalus_asm  # type: ignore

SELECTION_SCHEMA = "lethe.virtualization-selection"
SELECTION_VERSION = 2
DEFAULT_MIN_SIZE = 16
_CLI_NAME = re.compile(r"^[^:\0]{1,128}$")

# Instructions that only move values into place around a call or build and
# tear down a frame. A function made only of these plus at most one call (or
# tail jump) is a wrapper: virtualizing it costs a VM entry per call and
# hides no logic.
_PLUMBING = frozenset({
    Mnemonic.PUSH, Mnemonic.POP, Mnemonic.RET, Mnemonic.NOP, Mnemonic.INT3,
    Mnemonic.CALL, Mnemonic.JMP, Mnemonic.LEA, Mnemonic.MOVZX, Mnemonic.MOVSXD,
    Mnemonic.MOVSX,
})


@dataclass(frozen=True)
class CoverageTarget:
    unit: Literal["functions", "native_code_bytes"]
    percent: int

    def __post_init__(self) -> None:
        if self.unit not in ("functions", "native_code_bytes"):
            raise ValueError("unknown virtualization coverage unit")
        if type(self.percent) is not int or not 1 <= self.percent <= 100:
            raise ValueError("coverage percentage must be an integer from 1 through 100")

    def measure(self, functions: int, code_bytes: int) -> int:
        return functions if self.unit == "functions" else code_bytes


@dataclass(frozen=True)
class SelectionOptions:
    min_size: int | None = None
    max_size: int | None = None
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    hot: tuple[str, ...] = ()
    include_wrappers: bool = False
    limit: int | None = None
    max_envelope_bytes: int | None = None
    max_generated_bytes: int | None = None
    only: tuple[str, ...] = ()
    sections: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    all_eligible: bool = False
    coverage_target: CoverageTarget | None = None
    # Seal as the pack will: basic-block envelopes unless the pack passes
    # --virtualize-paged. Sizes differ between the two formats.
    paged: bool = False


@dataclass(frozen=True)
class SelectedFunction:
    name: str
    source_name: str
    rva: int
    size: int
    score: int
    work_instructions: int
    native_calls: int
    internal_calls: int
    tail_exits: int
    handler: str
    program_bytes: int
    envelope_bytes: int
    forced: bool = False
    section: str = ""
    module: str = ""
    ranges: tuple[tuple[int, int], ...] = ()
    # Original bytes the tombstone keeps: return-site epilogues the unwinder
    # must still be able to decode (lifter/exception_policy.py).
    preserved_native_bytes: int = 0

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        object.__setattr__(self, "ranges", tuple(sorted(ranges)))

    @property
    def code_size(self) -> int:
        return sum(size for _rva, size in self.ranges)

    def cli_spec(self) -> str:
        value = f"{self.name}:0x{self.rva:X}:0x{self.size:X}"
        if len(self.ranges) > 1:
            value += ":" + ",".join(
                f"0x{rva:X}+0x{size:X}" for rva, size in self.ranges
            )
        return value

    def to_dict(self) -> dict[str, Any]:
        encoded = {
            "envelope_bytes": self.envelope_bytes,
            "forced_by_include": self.forced,
            "handler": self.handler,
            "internal_calls": self.internal_calls,
            "module": self.module,
            "name": self.name,
            "native_calls": self.native_calls,
            "preserved_native_bytes": self.preserved_native_bytes,
            "program_bytes": self.program_bytes,
            "rva": self.rva,
            "score": self.score,
            "section": self.section,
            "size": self.size,
            "source_name": self.source_name,
            "tail_exits": self.tail_exits,
            "work_instructions": self.work_instructions,
        }
        if len(self.ranges) > 1:
            encoded["ranges"] = [
                {"rva": rva, "size": size} for rva, size in self.ranges
            ]
        return encoded


@dataclass(frozen=True)
class Exclusion:
    name: str
    rva: int
    size: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "reason": self.reason, "rva": self.rva,
                "size": self.size}


@dataclass(frozen=True)
class TailApproval:
    function_rva: int
    instruction_rva: int
    target_rva: int
    rationale: str

    def cli(self) -> str:
        return (f"0x{self.function_rva:X}:0x{self.instruction_rva:X}:"
                f"0x{self.target_rva:X}:{self.rationale}")


@dataclass
class SelectionResult:
    image_path: str
    selected: list[SelectedFunction] = field(default_factory=list)
    excluded: list[Exclusion] = field(default_factory=list)
    tail_approvals: list[TailApproval] = field(default_factory=list)
    coverage_gaps: tuple[Any, ...] = ()
    generated_text_bytes: int = 0
    generated_data_bytes: int = 0
    candidate_count: int = 0
    liftable_count: int = 0
    page_size: int = 0
    envelope_format: str = "block"
    scoped_function_count: int = 0
    scoped_native_code_bytes: int = 0
    coverage_target: CoverageTarget | None = None

    def required_coverage(self) -> int:
        target = self.coverage_target
        if target is None:
            return 0
        scope = target.measure(self.scoped_function_count, self.scoped_native_code_bytes)
        return (scope * target.percent + 99) // 100

    def cli_arguments(self) -> list[str]:
        args: list[str] = []
        for item in self.selected:
            args += ["--virtualize-function", item.cli_spec()]
        for approval in self.tail_approvals:
            args += ["--virtualization-tail-exit", approval.cli()]
        return args

    def to_dict(self) -> dict[str, Any]:
        selected_code_bytes = sum(item.code_size for item in self.selected)
        target = self.coverage_target
        target_report = None
        if target is not None:
            required = self.required_coverage()
            achieved = target.measure(len(self.selected), selected_code_bytes)
            target_report = {
                "unit": target.unit, "percent": target.percent,
                "required": required, "achieved": achieved,
                "met": required > 0 and achieved >= required,
            }
        return {
            "cli_arguments": self.cli_arguments(),
            "cost": {
                "generated_data_bytes": self.generated_data_bytes,
                "generated_text_bytes": self.generated_text_bytes,
                "page_size": self.page_size,
                "envelope_format": self.envelope_format,
                # Selected code that stays native: epilogue bytes at native
                # call return addresses of handler-bearing functions.
                "preserved_native_bytes": sum(
                    item.preserved_native_bytes for item in self.selected),
                "program_bytes": sum(item.program_bytes for item in self.selected),
                "sealed_envelope_bytes": sum(
                    item.envelope_bytes for item in self.selected),
                "total_added_bytes": (
                    self.generated_text_bytes + self.generated_data_bytes),
            },
            # Production packing also needs --virtualization-gap for each of
            # these (owner acknowledgement; never generated automatically).
            "coverage_gaps_requiring_acknowledgement": [
                {"rva": gap.rva, "size": gap.size} for gap in self.coverage_gaps
            ],
            "coverage": {
                "scoped_functions": self.scoped_function_count,
                "scoped_native_code_bytes": self.scoped_native_code_bytes,
                "selected_functions": len(self.selected),
                "selected_native_code_bytes": selected_code_bytes,
                "target": target_report,
            },
            "excluded": [item.to_dict() for item in self.excluded],
            "functions": [
                {
                    "name": item.name,
                    "rva": item.rva,
                    "size": item.size,
                    **(
                        {"ranges": [
                            {"rva": rva, "size": size}
                            for rva, size in item.ranges
                        ]}
                        if len(item.ranges) > 1 else {}
                    ),
                }
                for item in self.selected
            ],
            "ranking": [item.to_dict() for item in self.selected],
            "schema": SELECTION_SCHEMA,
            "source_image": self.image_path,
            "statistics": {
                "candidates": self.candidate_count,
                "excluded": len(self.excluded),
                "liftable": self.liftable_count,
                "selected": len(self.selected),
            },
            "tail_exit_approvals": [
                {"function_rva": item.function_rva,
                 "instruction_rva": item.instruction_rva,
                 "rationale": item.rationale, "target_rva": item.target_rva}
                for item in self.tail_approvals
            ],
            "version": SELECTION_VERSION,
        }


def matches(token: str, name: str, rva: int) -> bool:
    """A filter token is an exact `0x` RVA or a case-sensitive glob on the name."""
    token = token.strip()
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+", token):
        return int(token, 16) == rva
    return fnmatch.fnmatchcase(name, token)


def _candidate_matches(tokens: Sequence[str], candidate: function_discovery.FunctionCandidate) -> bool:
    return any(matches(token, name, candidate.rva)
               for token in tokens for name in (candidate.name, *candidate.aliases))


def is_plumbing(instruction) -> bool:
    mnemonic = instruction.mnemonic
    if mnemonic in _PLUMBING:
        return True
    if (mnemonic in (Mnemonic.SUB, Mnemonic.ADD) and instruction.op_count == 2
            and instruction.op_kind(0) == OpKind.REGISTER
            and instruction.op_register(0) == Register.RSP):
        return True
    if mnemonic == Mnemonic.MOV:
        kinds = [instruction.op_kind(index) for index in range(instruction.op_count)]
        if OpKind.MEMORY not in kinds:
            return True                     # register / immediate shuffle
        return (instruction.memory_base in (Register.RSP, Register.RBP)
                and instruction.memory_index == Register.NONE)   # frame spill
    if (mnemonic == Mnemonic.XOR and instruction.op_count == 2
            and instruction.op_kind(0) == OpKind.REGISTER
            and instruction.op_kind(1) == OpKind.REGISTER
            and instruction.op_register(0) == instruction.op_register(1)):
        return True                         # register zeroing
    return False


def _cli_name(name: str, rva: int, used: set[str]) -> str:
    candidate = name if _CLI_NAME.fullmatch(name) else f"sub_{rva:08X}"
    if candidate in used:
        candidate = f"{candidate[:110]}_{rva:08X}"
    used.add(candidate)
    return candidate


@dataclass(frozen=True)
class _Profile:
    candidate: Any
    analysis: Any
    work: int
    score: int
    wrapper: bool
    handler: str
    program: bytes


def _profile(candidate, sections, read, names, identifier, records) -> _Profile:
    code = b"".join(
        function_discovery._read_executable(
            sections, range_rva, range_size, candidate.name)
        for range_rva, range_size in candidate.ranges
    )
    instructions, _ranges = x64_lifter._decode_exact_ranges(
        code, candidate.rva, candidate.ranges
    )
    probes = function_discovery.stack_probe_rvas(
        sections, code, candidate.rva, candidate.ranges)
    analysis = x64_lifter.analyze_internal_calls(
        code, base=candidate.rva, ranges=candidate.ranges, stack_probe_rvas=probes
    )
    dead = set(analysis.dead_rvas)
    live = [ins for ins in instructions if ins.ip not in dead]
    work = sum(1 for ins in live if not is_plumbing(ins))
    transfers = (len(analysis.external_calls) + len(analysis.internal_call_rvas)
                 + len(analysis.tail_exits))
    wrapper = work == 0 and transfers <= 1
    program = daedalus_asm.assemble(
        x64_lifter.lift_function(
            code, base=candidate.rva, strict_frame=True,
            ranges=candidate.ranges, stack_probe_rvas=probes,
        ))
    handler = "none"
    record = records.get(candidate.rva)
    if candidate.unwind_flags and record is not None:
        handler = exception_policy.classify_unwind(
            read, record.unwind_info_rva, names, identifier).handler
    score = (4 * work + 2 * len(analysis.internal_call_rvas)
             + len(analysis.external_calls) + len(analysis.tail_exits))
    return _Profile(candidate, analysis, work, score, wrapper, handler, program)


class _Planner:
    """The production planner configured exactly as packer/virtualize.py
    configures it (minus the stub graft, which only moves RVAs)."""

    def __init__(self, parsed, page_size: int, *, block_format: bool = False) -> None:
        from packer import bytecode_pages, virtualize

        self.parsed = parsed
        self.virtualize = virtualize
        relocations, runtime_functions = virtualize._validate_source_image(parsed)
        self.relocations = virtualize._planner_relocations(relocations)
        self.exceptions = virtualize._planner_exceptions(parsed, runtime_functions)
        self.reader = plan.SectionImage.from_parsed_sections(parsed.sections)
        self.xfg = bool(parsed.load_config is not None
                        and parsed.load_config.xfg_present)
        self.policy = virtualize._source_policy(parsed)

        self.block_format = block_format

        def seal(spec, program, leaders=None):
            program_id = bytes(bytecode_pages.PROGRAM_ID_SIZE)
            if block_format:
                return bytecode_pages.seal_program_blocks(
                    program, bytes(bytecode_pages.MASTER_KEY_SIZE), program_id,
                    list(leaders),
                    salt=bytes(bytecode_pages.SALT_SIZE),
                    chain_seed=bytes(bytecode_pages.CHAIN_SEED_SIZE),
                ), program_id
            return bytecode_pages.seal_program(
                program, bytes(bytecode_pages.MASTER_KEY_SIZE),
                program_id=program_id, page_size=page_size,
                salt=bytes(bytecode_pages.SALT_SIZE),
            ), program_id

        self.seal = seal

    def compile(self, specs):
        text_rva, data_rva = self.virtualize._next_generated_rvas(
            self.parsed, len(specs))
        return plan.compile_virtualization_manifest(
            specs, self.reader,
            generated_text_rva=text_rva,
            generated_data_rva=data_rva,
            runtime_common_rva=text_rva,
            source_dir64_relocations=self.relocations,
            require_source_relocation_metadata=True,
            source_exception_metadata=self.exceptions,
            require_source_exception_metadata=True,
            program_sealer=self.seal,
            block_format=self.block_format,
            reserve_xfg_hash_slots=self.xfg,
            source_policy=self.policy,
        )


def select_functions(parsed: Any, *, options: SelectionOptions = SelectionOptions(),
                     map_text: str | None = None, image_path: str = "",
                     report: Any = None) -> SelectionResult:
    """Rank and validate a selection; never modifies or packs the image."""
    from packer import virtualize

    page_size = virtualize._PAGED_PROGRAM_SIZE
    if report is None:
        report = function_discovery.discover_functions(parsed, map_text=map_text)
    sections = function_discovery._validate_image(parsed)
    read = exception_policy.image_reader(sections)
    names = exception_policy.import_names_of(parsed)
    identifier = exception_policy.identifier_for(read, names)
    records = {item.begin_rva: item for item in parsed.runtime_functions}
    planner = _Planner(parsed, page_size, block_format=not options.paged)
    result = SelectionResult(
        image_path=image_path, candidate_count=len(report.candidates),
        coverage_gaps=tuple(report.executable_coverage_gaps), page_size=page_size,
        envelope_format="paged" if options.paged else "block",
        coverage_target=options.coverage_target)

    scoped = bool(options.only or options.sections or options.modules)
    include_small_and_wrappers = options.all_eligible or bool(options.only)
    min_size = options.min_size
    if min_size is None:
        min_size = 0 if include_small_and_wrappers else DEFAULT_MIN_SIZE
    section_by_rva: dict[int, str] = {}
    ranked: list[tuple[int, int, _Profile, bool]] = []
    for candidate in report.candidates:
        name, rva, size = candidate.name, candidate.rva, candidate.size
        eligible = (candidate.exact_extent and candidate.liftable
                    and candidate.direct_control_proof_status == "passed")
        if eligible:
            result.liftable_count += 1
        section = next((
            item.name for item in sections
            if item.characteristics & function_discovery.IMAGE_SCN_MEM_EXECUTE
            and item.rva <= rva < item.rva + len(item.raw)
        ), "")
        if options.only and not _candidate_matches(options.only, candidate):
            continue
        if options.sections and not any(fnmatch.fnmatchcase(section, pattern)
                                        for pattern in options.sections):
            continue
        if options.modules and (
            not candidate.module
            or not any(fnmatch.fnmatchcase(candidate.module.casefold(), pattern.casefold())
                       for pattern in options.modules)
        ):
            continue
        section_by_rva[rva] = section
        result.scoped_function_count += 1
        if candidate.exact_extent:
            result.scoped_native_code_bytes += size
        forced = _candidate_matches(options.include, candidate)
        if _candidate_matches(options.exclude, candidate):
            if eligible or forced:
                result.excluded.append(Exclusion(name, rva, size, "excluded by owner"))
            continue
        if not eligible:
            if forced or scoped or options.all_eligible or options.coverage_target:
                prefix = "included but not eligible: " if forced else "ineligible: "
                result.excluded.append(Exclusion(
                    name, rva, size, prefix
                    + (candidate.rejection_reason
                       or candidate.direct_control_rejection_reason
                       or "not an exact runtime-function extent")))
            continue
        if not forced:
            if _candidate_matches(options.hot, candidate):
                result.excluded.append(Exclusion(
                    name, rva, size, "hot function (left native; --include to force)"))
                continue
            if size < min_size:
                result.excluded.append(Exclusion(
                    name, rva, size, f"smaller than {min_size} bytes"))
                continue
            if options.max_size is not None and size > options.max_size:
                result.excluded.append(Exclusion(
                    name, rva, size, f"larger than {options.max_size} bytes"))
                continue
        try:
            profile = _profile(candidate, sections, read, names, identifier, records)
        except (x64_lifter.LiftUnsupported, ValueError, SyntaxError) as exc:
            result.excluded.append(Exclusion(name, rva, size, f"lift failed: {exc}"))
            continue
        if profile.wrapper and not (forced or options.include_wrappers or include_small_and_wrappers):
            result.excluded.append(Exclusion(
                name, rva, size, "one-call wrapper (no work besides the call)"))
            continue
        ranked.append((-profile.score, rva, profile, forced))

    if scoped and not result.scoped_function_count:
        raise ValueError("no discovered functions match the requested selection scope")
    ranked.sort(key=lambda item: (not item[3], 0 if item[3] else item[0], item[1]))
    chosen: list[tuple[_Profile, bool, int]] = []
    budget = 0
    for _key, _rva, profile, forced in ranked:
        candidate = profile.candidate
        # Exactly the packer's per-function checks (DIR64 relocations inside
        # the extent, exception metadata, Tier-1 handler policy, lift). The
        # sealed envelope it returns is this function's exact bytecode cost in
        # the format the pack will use.
        try:
            single = planner.compile([plan.FunctionSpec(
                _cli_name(candidate.name, candidate.rva, set()),
                candidate.rva, candidate.size,
                ranges=candidate.ranges)])
        except plan.VirtualizationPlanError as exc:
            reason = exc.reason if isinstance(exc, plan.FunctionRejected) else str(exc)
            result.excluded.append(Exclusion(
                candidate.name, candidate.rva, candidate.size, f"planner: {reason}"))
            continue
        envelope = len(single.functions[0].program)
        if not forced:
            if options.limit is not None and len(chosen) >= options.limit:
                result.excluded.append(Exclusion(
                    candidate.name, candidate.rva, candidate.size, "beyond --limit"))
                continue
            if (options.max_envelope_bytes is not None
                    and budget + envelope > options.max_envelope_bytes):
                result.excluded.append(Exclusion(
                    candidate.name, candidate.rva, candidate.size,
                    "beyond the bytecode budget"))
                continue
        chosen.append((profile, forced, envelope))
        budget += envelope

    pool = chosen
    target = options.coverage_target
    required_coverage = result.required_coverage()
    # Validate a ranked prefix as one plan. Refill from the pool when a
    # whole-selection proof rejects a function.
    while pool:
        chosen = pool
        if target is not None:
            chosen = []
            covered = 0
            for entry in pool:
                profile, forced, _ = entry
                if covered >= required_coverage and not forced:
                    break
                chosen.append(entry)
                covered += target.measure(1, profile.candidate.code_size)
        used: set[str] = set()
        specs = []
        by_rva = {}
        for profile, forced, envelope in sorted(chosen, key=lambda item: item[0].candidate.rva):
            candidate = profile.candidate
            spec = plan.FunctionSpec(
                _cli_name(candidate.name, candidate.rva, used),
                candidate.rva, candidate.size,
                ranges=candidate.ranges)
            specs.append(spec)
            by_rva[candidate.rva] = (profile, forced, envelope)
        approvals = []
        for spec in specs:
            for ip, kind, target_rva in by_rva[spec.rva][0].analysis.tail_exits:
                if kind == "direct":
                    approvals.append(TailApproval(
                        spec.rva, ip, target_rva,
                        f"selection tool: proven top-level tail call to RVA 0x{target_rva:X}"))
        try:
            direct_control_flow.analyze_direct_control_flow(
                parsed, specs, production=False,
                tail_exit_policy=direct_control_flow.TailExitPolicy(tuple(
                    direct_control_flow.TailExitApproval(
                        item.function_rva, item.instruction_rva, item.target_rva,
                        item.rationale)
                    for item in approvals)),
            )
        except direct_control_flow.DirectControlFlowError as exc:
            message = str(exc)
            culprit_spec = next(
                (spec for spec in specs if repr(spec.name) in message), None)
            if culprit_spec is None:
                raise
            culprit = by_rva[culprit_spec.rva][0]
            pool = [item for item in pool if item[0] is not culprit]
            result.excluded.append(Exclusion(
                culprit.candidate.name, culprit.candidate.rva, culprit.candidate.size,
                f"direct-control proof: {message}"))
            continue
        try:
            manifest = planner.compile(specs)
        except plan.FunctionRejected as exc:
            pool = [item for item in pool if item[0].candidate.rva != exc.spec.rva]
            result.excluded.append(Exclusion(
                exc.spec.name, exc.spec.rva, exc.spec.size, f"planner: {exc.reason}"))
            continue
        total_bytes = manifest.generated_text_size + manifest.generated_data_size
        cap = options.max_generated_bytes
        if cap is not None and total_bytes > cap:
            # Trim the lowest-priority end of the ranking in batches. Replan
            # to account for shared metadata and alignment in the smaller set.
            keep = min(len(chosen) - 1, max(1, len(chosen) * cap // total_bytes))
            for profile, _, _ in pool[keep:]:
                candidate = profile.candidate
                result.excluded.append(Exclusion(
                    candidate.name, candidate.rva, candidate.size,
                    "beyond the generated text/data budget"))
            del pool[keep:]
            continue
        result.generated_text_bytes = manifest.generated_text_size
        result.generated_data_bytes = manifest.generated_data_size
        result.tail_approvals = approvals
        preserved_bytes = {
            function.target_rva: sum(
                item.size
                for item in function.target_entry_patch.preserved_native_ranges)
            for function in manifest.functions
        }
        for spec in specs:
            profile, forced, envelope = by_rva[spec.rva]
            analysis = profile.analysis
            result.selected.append(SelectedFunction(
                name=spec.name, source_name=profile.candidate.name,
                rva=spec.rva, size=spec.size, score=profile.score,
                work_instructions=profile.work,
                native_calls=len(analysis.external_calls),
                internal_calls=len(analysis.internal_call_rvas),
                tail_exits=len(analysis.tail_exits), handler=profile.handler,
                program_bytes=len(profile.program), envelope_bytes=envelope,
                forced=forced, section=section_by_rva[spec.rva], module=profile.candidate.module,
                ranges=spec.ranges,
                preserved_native_bytes=preserved_bytes.get(spec.rva, 0),
            ))
        for profile, _, _ in pool[len(chosen):]:
            candidate = profile.candidate
            result.excluded.append(Exclusion(
                candidate.name, candidate.rva, candidate.size, "beyond the coverage target"))
        break
    result.selected.sort(key=lambda item: (-item.score, item.rva))
    result.excluded.sort(key=lambda item: item.rva)
    return result


__all__ = [
    "DEFAULT_MIN_SIZE",
    "CoverageTarget",
    "Exclusion",
    "SELECTION_SCHEMA",
    "SELECTION_VERSION",
    "SelectedFunction",
    "SelectionOptions",
    "SelectionResult",
    "TailApproval",
    "is_plumbing",
    "matches",
    "select_functions",
]


PADDING_GAP_RATIONALE = "padding, every byte verified as INT3/NOP filler"


def padding_only_gaps(parsed, gaps) -> tuple:
    """The gaps whose every byte decodes as INT3 or NOP. Such a gap holds no
    control transfer, so nothing in it can enter a virtualized function."""
    from iced_x86 import Decoder, Mnemonic

    from lifter import exception_policy

    read = exception_policy.image_reader(parsed.sections)
    padding = []
    for gap in gaps:
        try:
            code = read(gap.rva, gap.size)
        except ValueError:
            continue
        cursor = gap.rva
        for filler in Decoder(64, code, ip=gap.rva):
            if (filler.ip != cursor or filler.code == 0 or filler.len <= 0
                    or filler.mnemonic not in (Mnemonic.NOP, Mnemonic.INT3)):
                break
            cursor += filler.len
        else:
            if code and cursor == gap.rva + gap.size:
                padding.append(gap)
    return tuple(padding)
