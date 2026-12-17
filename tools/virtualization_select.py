#!/usr/bin/env python3
"""Rank a PE's liftable functions and emit a ready virtualization selection.

Read-only: the input is never modified and the packer is never invoked. The
selection is validated with the packer's own planner and direct-control proof
(lifter/selection.py). Outputs:

* ``--output PATH``: JSON with the functions, the tail-exit approvals, the
  ranking with per-function bytecode cost, the exclusions with reasons, the
  coverage gaps the owner must acknowledge, and ``cli_arguments``;
* ``--emit-args PATH``: a build-bound file for ``lethe.py --selection-args PATH``
  with a hash header and the packer arguments, one per line. With
  ``--acknowledge-padding-gaps`` it also acknowledges the coverage gaps verified
  to be nothing but INT3/NOP filler; any other gap is printed as a ready
  ``--virtualization-gap`` flag for the owner, never written automatically.

Filters: ``--include``/``--exclude`` take a function name glob (fnmatch, case
sensitive) or an exact ``0x`` RVA and repeat; ``--exclude`` always wins and
``--include`` forces a liftable function past the size, wrapper and hot
filters. ``--hot-list FILE`` names performance-critical functions (one token
per line, ``#`` comments) that stay native unless included.
Use ``--only``, ``--section`` and ``--module`` to restrict the selection scope.
Coverage targets count functions or exact native code bytes inside that scope.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lifter import selection  # noqa: E402
from packer import pe_analyze  # noqa: E402
from packer.orchestrator import _snapshot_source  # noqa: E402


def _nonnegative(value: str) -> int:
    parsed = int(value, 0)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return parsed


def _percent(value: str) -> int:
    percent = int(value)
    if not 1 <= percent <= 100:
        raise argparse.ArgumentTypeError("must be between 1 and 100")
    return percent


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False: "--outp" must not mean --output (red-team R3-S-5).
    parser = argparse.ArgumentParser(
        description="Rank liftable functions and emit a ready --virtualize-function selection",
        allow_abbrev=False)
    parser.add_argument("input", help="unmanaged AMD64 PE to inspect")
    parser.add_argument("--map", dest="map_path", help="optional MSVC linker MAP")
    parser.add_argument("--output", help="write the JSON selection here")
    parser.add_argument("--emit-args", metavar="PATH",
                        help="write build-bound arguments for lethe.py --selection-args")
    parser.add_argument("--acknowledge-padding-gaps", action="store_true",
                        help="write --virtualization-gap acknowledgements into "
                             "--emit-args for the coverage gaps verified to be "
                             "nothing but INT3/NOP filler; every other gap is "
                             "printed for the owner to acknowledge")
    parser.add_argument("--only", action="append", default=[], metavar="PATTERN",
                        help="select within these name globs or exact 0x RVAs")
    parser.add_argument("--section", action="append", default=[], metavar="PATTERN",
                        help="select within these executable PE section name globs")
    parser.add_argument("--module", action="append", default=[], metavar="PATTERN",
                        help="select within these MSVC MAP Lib:Object label globs")
    parser.add_argument("--all-eligible", action="store_true",
                        help="include eligible small functions and wrappers in the scope")
    parser.add_argument("--include", action="append", default=[], metavar="TOKEN",
                        help="name glob or 0x RVA to force in (repeatable)")
    parser.add_argument("--exclude", action="append", default=[], metavar="TOKEN",
                        help="name glob or 0x RVA to leave native (repeatable)")
    parser.add_argument("--hot-list", metavar="FILE",
                        help="performance-critical functions to leave native")
    parser.add_argument("--min-size", type=_nonnegative,
                        help="minimum automatically selected function size (normally 16 bytes)")
    parser.add_argument("--max-size", type=_nonnegative, default=None,
                        help="skip functions larger than this many bytes")
    parser.add_argument("--include-wrappers", action="store_true",
                        help="keep one-call wrappers (skipped by default)")
    parser.add_argument("--limit", type=_nonnegative, default=None,
                        help="select at most this many functions (best first)")
    parser.add_argument("--max-bytecode", type=_nonnegative, default=None,
                        metavar="BYTES",
                        help="stop when the sealed bytecode would exceed BYTES")
    parser.add_argument("--max-generated-bytes", type=_nonnegative, metavar="BYTES",
                        help="cap generated text and data, including explicitly included functions")
    targets = parser.add_mutually_exclusive_group()
    targets.add_argument("--target-functions-percent", type=_percent, metavar="PERCENT",
                         dest="target_functions",
                         help="aim for a percentage of discovered functions in scope")
    targets.add_argument("--target-code-percent", type=_percent, metavar="PERCENT",
                         dest="target_code",
                         help="aim for a percentage of exact native function bytes in scope")
    parser.add_argument("--require-target", action="store_true",
                        help="fail if the coverage target is missed")
    parser.add_argument("--paged", action="store_true",
                        help=("cost the selection for a pack with --virtualize-paged "
                              "(default: the basic-block envelopes packs use)"))
    parser.add_argument("--top", type=_nonnegative, default=20,
                        help="rows of the ranking to print")
    parser.add_argument("--json", action="store_true",
                        help="print the selection document (the --output JSON) on "
                             "stdout instead of the text summary")
    return parser


def _read_tokens(path: str) -> tuple[str, ...]:
    tokens = []
    with open(path, "r", encoding="utf-8-sig") as stream:
        for line in stream:
            line = line.split("#", 1)[0].strip()
            if line:
                tokens.append(line)
    return tuple(tokens)


def _same_path(left: str, right: str) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def _write_output(path: str, content: str) -> None:
    target = os.path.abspath(path)
    fd, pending = tempfile.mkstemp(dir=os.path.dirname(target), suffix=".pending")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        os.replace(pending, target)
    finally:
        try:
            os.unlink(pending)
        except FileNotFoundError:
            pass


def _print_summary(document, args, padding, owner_gaps, shortfall) -> None:
    coverage = document["coverage"]
    target_report = coverage["target"]
    cost = document["cost"]
    stats = document["statistics"]
    print(f"candidates {stats['candidates']}  liftable {stats['liftable']}  "
          f"selected {stats['selected']}  excluded {stats['excluded']}")
    print(f"coverage {coverage['selected_functions']}/{coverage['scoped_functions']} functions, "
          f"{coverage['selected_native_code_bytes']}/{coverage['scoped_native_code_bytes']} exact native bytes")
    if target_report is not None:
        status = "shortfall" if shortfall else "met"
        print(f"target {target_report['percent']}% {target_report['unit']}: {status} "
              f"({target_report['achieved']}/{target_report['required']})")
    print(f"bytecode {cost['program_bytes']} B  sealed {cost['sealed_envelope_bytes']} B "
          f"({cost['envelope_format']} envelopes)  generated text {cost['generated_text_bytes']} B  "
          f"data {cost['generated_data_bytes']} B  total +{cost['total_added_bytes']} B")
    if cost.get("preserved_native_bytes"):
        print(f"kept native {cost['preserved_native_bytes']} B "
              "(return-site epilogues the unwinder decodes)")
    print(f"tail-exit approvals {len(document['tail_exit_approvals'])}  "
          f"coverage gaps to acknowledge "
          f"{len(document['coverage_gaps_requiring_acknowledgement'])}")
    if args.acknowledge_padding_gaps:
        print(f"padding-only gaps acknowledged {len(padding)} "
              "(verified INT3/NOP filler)")
        if owner_gaps:
            # Code no unwind record describes: only the owner can say it
            # never enters a virtualized function, so name the exact flags.
            print("acknowledge these after checking them (pass to lethe.py):")
            for gap in owner_gaps:
                print(f"  --virtualization-gap 0x{gap.rva:X}:0x{gap.size:X}:REASON")
    for row in document["ranking"][:args.top]:
        print(f"  {row['score']:6d}  0x{row['rva']:08X} {row['size']:6d} B  "
              f"{row['envelope_bytes']:6d} B  {row['handler']:<22} {row['name']}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.module and not args.map_path:
            raise ValueError("--module requires --map from the same build")
        target = None
        if args.target_functions is not None:
            target = selection.CoverageTarget("functions", args.target_functions)
        if args.target_code is not None:
            target = selection.CoverageTarget("native_code_bytes", args.target_code)
        if args.require_target and target is None:
            raise ValueError("--require-target requires a coverage target")
        write_targets = [path for path in (args.output, args.emit_args) if path]
        inputs = (args.input, args.map_path, args.hot_list)
        if any(_same_path(source, target) for source in inputs if source for target in write_targets):
            raise ValueError("selection output must not overwrite the inspected PE or its input files")
        if len(write_targets) == 2 and _same_path(*write_targets):
            raise ValueError("selection and argument outputs must use different files")
        map_text = None
        map_sha256 = None
        if args.map_path:
            with open(args.map_path, "rb") as stream:
                map_bytes = stream.read()
            map_text = map_bytes.decode("utf-8-sig")
            map_sha256 = hashlib.sha256(map_bytes).hexdigest()
        options = selection.SelectionOptions(
            min_size=args.min_size,
            max_size=args.max_size,
            include=tuple(args.include),
            exclude=tuple(args.exclude),
            hot=_read_tokens(args.hot_list) if args.hot_list else (),
            include_wrappers=args.include_wrappers,
            limit=args.limit,
            max_envelope_bytes=args.max_bytecode,
            max_generated_bytes=args.max_generated_bytes,
            only=tuple(args.only),
            sections=tuple(args.section),
            modules=tuple(args.module),
            all_eligible=args.all_eligible,
            coverage_target=target,
            paged=args.paged,
        )
        with tempfile.TemporaryDirectory(prefix="lethe-select-") as work:
            snapshot, _, source_sha256, _ = _snapshot_source(args.input, work)
            parsed = pe_analyze.analyze_pe(snapshot)
            result = selection.select_functions(
                parsed, options=options, map_text=map_text, image_path=args.input)
            padding = (selection.padding_only_gaps(parsed, result.coverage_gaps)
                       if args.acknowledge_padding_gaps else ())
        padding_keys = {(gap.rva, gap.size) for gap in padding}
        owner_gaps = [gap for gap in result.coverage_gaps
                      if (gap.rva, gap.size) not in padding_keys]
        gap_arguments: list[str] = []
        for gap in padding:
            gap_arguments += ["--virtualization-gap",
                              f"0x{gap.rva:X}:0x{gap.size:X}:"
                              f"{selection.PADDING_GAP_RATIONALE}"]
        document = result.to_dict()
        if args.acknowledge_padding_gaps:
            document["cli_arguments"] = [*document["cli_arguments"], *gap_arguments]
            document["padding_gaps_acknowledged"] = [
                {"rva": gap.rva, "size": gap.size} for gap in padding]
            document["coverage_gaps_requiring_acknowledgement"] = [
                {"rva": gap.rva, "size": gap.size} for gap in owner_gaps]
        document["source_sha256"] = source_sha256
        document["map_sha256"] = map_sha256
        coverage = document["coverage"]
        target_report = coverage["target"]
        shortfall = target_report is not None and not target_report["met"]
        if args.output:
            _write_output(args.output, json.dumps(document, indent=2, sort_keys=True) + "\n")
        if args.emit_args and not (args.require_target and shortfall):
            header = f"# lethe-selection-v1 {source_sha256}"
            if map_sha256 is not None:
                header += f" {map_sha256}"
            _write_output(args.emit_args, "\n".join(
                [header, *result.cli_arguments(), *gap_arguments]) + "\n")
        if args.json:
            print(json.dumps(document, indent=2, sort_keys=True))
        else:
            _print_summary(document, args, padding, owner_gaps, shortfall)
        if args.require_target and shortfall:
            print("error: virtualization coverage target was not met", file=sys.stderr)
            return 1
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
