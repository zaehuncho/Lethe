#!/usr/bin/env python3
"""Run pack-time lift verification on a PE without packing it.

The same check ``lethe.py pack`` runs on every selected function
(lifter/lift_verify.py), for a list of functions or for every exact-extent
function the lifter accepts. Read-only: the input is parsed, never modified
and never executed natively.

Exit status: 0 every function verified, 1 at least one diverged or could
not be compared on any state (unverified), 2 the arguments, the input or the
x64 reference engine were unusable.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lifter import lift_verify  # noqa: E402


def _function(value: str) -> SimpleNamespace:
    parts = value.split(":")
    if len(parts) != 3 or not parts[0]:
        raise argparse.ArgumentTypeError("expected NAME:RVA:SIZE")
    try:
        rva, size = (int(part, 0) for part in parts[1:])
    except ValueError:
        raise argparse.ArgumentTypeError("RVA and SIZE must be integers") from None
    if rva <= 0 or size <= 0:
        raise argparse.ArgumentTypeError("RVA and SIZE must be positive")
    return SimpleNamespace(name=parts[0], rva=rva, size=size, ranges=((rva, size),))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("Verify lifted functions against their original x64 on "
                     "generated states, without packing"))
    parser.add_argument("input", help="unmanaged AMD64 PE to inspect")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--function", action="append", type=_function,
                        metavar="NAME:RVA:SIZE",
                        help="one whole function (repeatable)")
    choice.add_argument("--all-liftable", action="store_true",
                        help="every exact-extent function discovery calls liftable")
    parser.add_argument("--states", type=int, default=lift_verify.DEFAULT_STATES,
                        help=f"generated states per function "
                             f"(default {lift_verify.DEFAULT_STATES})")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--output", help="write the report here instead of stdout")
    return parser


def _liftable(parsed) -> list:
    from lifter import function_discovery

    report = function_discovery.discover_functions(parsed)
    return [SimpleNamespace(name=candidate.name, rva=candidate.rva,
                            size=candidate.size, ranges=candidate.ranges)
            for candidate in report.candidates
            if candidate.liftable and candidate.exact_extent]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from packer import pe_analyze

    try:
        parsed = pe_analyze.analyze_pe(args.input)
        specs = _liftable(parsed) if args.all_liftable else args.function
        report = lift_verify.verify_selected_functions(
            parsed, specs, states=args.states)
    except lift_verify.LiftVerificationUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        text = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
    else:
        text = lift_verify.render_text(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
    else:
        sys.stdout.write(text)
    return 1 if report.diverged or report.unverified else 0


if __name__ == "__main__":
    raise SystemExit(main())
