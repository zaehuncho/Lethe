#!/usr/bin/env python3
"""Read-only function discovery and virtualization lift-coverage report."""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lifter import function_discovery  # noqa: E402
from packer import pe_analyze  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Inspect exact PE function ranges and report current virtualization "
            "lift coverage without packing or modifying the input"
        )
    )
    parser.add_argument("input", help="unmanaged AMD64 PE to inspect")
    parser.add_argument("--map", dest="map_path", help="optional MSVC linker MAP")
    parser.add_argument(
        "--format", choices=("table", "json"), default="table",
        help="report rendering mode",
    )
    parser.add_argument("--output", help="write the report to this path")
    parser.add_argument(
        "--leaf-cap", type=int, default=function_discovery.DEFAULT_LEAF_CAP,
        help="maximum bytes for heuristic exported-leaf decoding",
    )
    parser.add_argument(
        "--emit-selection-manifest", metavar="PATH",
        help=("write a starter manifest of every liftable exact range (Tier-1 "
              "handler-bearing functions included); never invokes the packer. "
              "tools/virtualization_select.py ranks, filters and validates a "
              "ready selection"),
    )
    return parser


_FLUSH_CHARS = 1 << 20   # write the encoded JSON in about 1 MiB pieces


class _LazyCandidateList(list):
    """A list stand-in the JSON encoder walks one candidate at a time.

    ``json``'s pure-Python encoder (the one used whenever ``indent`` is set)
    only needs truthiness and iteration from a list, so each candidate's dict
    exists only while it is being encoded instead of all at once.
    """

    def __init__(self, candidates) -> None:
        super().__init__()
        self._candidates = candidates

    def __iter__(self):
        return (candidate.to_dict() for candidate in self._candidates)

    def __len__(self) -> int:
        return len(self._candidates)

    def __bool__(self) -> bool:
        return bool(self._candidates)


def write_report_json(report, stream) -> None:
    """Write exactly ``report.to_json()`` to ``stream`` without building it.

    On a large production image the rendered report is well over a gigabyte;
    building the string (and every candidate dict) first exhausted memory.
    The output is byte-identical: the same encoder settings, the same key
    order, and the schema still comes from ``report.to_dict()``.
    """
    payload = dataclasses.replace(report, candidates=()).to_dict()
    payload["candidates"] = _LazyCandidateList(report.candidates)
    encoder = json.JSONEncoder(indent=2, sort_keys=True)
    pending: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        pending.append(chunk)
        size += len(chunk)
        if size >= _FLUSH_CHARS:
            stream.write("".join(pending))
            pending.clear()
            size = 0
    pending.append("\n")
    stream.write("".join(pending))


def _same_path(left: str, right: str) -> bool:
    return os.path.normcase(os.path.realpath(os.path.abspath(left))) == \
        os.path.normcase(os.path.realpath(os.path.abspath(right)))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        write_targets = [
            path for path in (args.output, args.emit_selection_manifest) if path
        ]
        if any(_same_path(args.input, path) for path in write_targets):
            raise ValueError("report output must not overwrite the inspected PE")
        if len(write_targets) == 2 and _same_path(*write_targets):
            raise ValueError("report and selection outputs must use different paths")
        parsed = pe_analyze.analyze_pe(args.input)
        map_text = None
        if args.map_path:
            with open(args.map_path, "r", encoding="utf-8-sig") as stream:
                map_text = stream.read()
        report = function_discovery.discover_functions(
            parsed, map_text=map_text, leaf_cap=args.leaf_cap
        )
        def render(stream) -> None:
            if args.format == "json":
                write_report_json(report, stream)
            else:
                stream.write(function_discovery.render_table(report))

        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as stream:
                render(stream)
        else:
            render(sys.stdout)
        if args.emit_selection_manifest:
            selection = json.dumps(
                report.starter_selection_manifest(), indent=2, sort_keys=True
            ) + "\n"
            with open(
                args.emit_selection_manifest, "w", encoding="utf-8", newline="\n"
            ) as stream:
                stream.write(selection)
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
