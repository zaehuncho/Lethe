#!/usr/bin/env python3
"""Lethe -- command-line front-end for the custom x64 Windows PE packer.

This is one of two thin front-ends (CLI + PySide6 GUI) over the single core
function :func:`packer.orchestrator.pack_file`; both call the same API so they
never drift. Lethe is an internal build tool -- it *produces* protected
first-party binaries and is never shipped to customers.

Pipeline contract
-----------------
``tools/security/pack_lethe_release.py`` invokes any packer through a
``--packer-command "<cmd> {input} {output}"`` template. This CLI satisfies that
contract exactly::

    python lethe.py <input> <output>

``<input>`` is the PE to protect and ``<output>`` is the exact path the packed
PE must be written to (the pipeline then moves it into place and checks it is
non-empty). The process exits ``0`` on success and non-zero on failure, which is
what ``subprocess.run(..., check=True)`` in the pipeline relies on.

Usage
-----
    python lethe.py INPUT [OUTPUT]
                        [--anti-debug {on,off}] [--memory-guard]
                        [--process-hardening] [--level N] [--verbose]

The release-supported input is an unmanaged x64 EXE. DLL and server-shard
paths require explicit experimental acknowledgments and are not release-ready.

Runs both as ``python lethe.py ...`` from any working directory and when
frozen with Nuitka: the script's own directory is placed on ``sys.path`` so the
sibling ``packer/`` package imports cleanly in either mode.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

# --- import bootstrap ------------------------------------------------------
# lethe.py lives at lethe.py and the ``packer``
# package sits right beside it. Putting this script's directory at the front of
# sys.path makes ``import packer.orchestrator`` resolve whether we are launched
# as ``python lethe.py ...`` from an arbitrary cwd or from a Nuitka build.
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


# --- exit codes ------------------------------------------------------------
EXIT_OK = 0        # packing succeeded
EXIT_PACK_FAIL = 1  # pack_file ran but reported failure
EXIT_USAGE = 2      # bad arguments / missing input / core import failure


# ---------------------------------------------------------------------------
# formatting helpers
# ---------------------------------------------------------------------------

def _human_size(n: "int | None") -> str:
    """Render a byte count as a compact human-readable string."""
    if n is None:
        return "n/a"
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"  # unreachable, keeps type checkers happy


def _ratio_pct(original: "int | None", packed: "int | None") -> "float | None":
    """Packed size as a percentage of the original (packed / original * 100).

    Computed from the actual sizes so the reported number is unambiguous and
    independent of however ``PackResult.ratio`` happens to be scaled.
    """
    if original and original > 0 and packed is not None:
        return packed / original * 100.0
    return None


def _default_output(input_path: str) -> str:
    """CLI's own default output path: ``<input>.packed<ext>``.

    Kept here (rather than relying on the orchestrator's default) so the CLI's
    documented behaviour is honoured regardless of core internals.
    """
    base, ext = os.path.splitext(input_path)
    return f"{base}.packed{ext}"


# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------

def _level_type(value: str) -> int:
    try:
        level = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"level must be an integer 0-9, got {value!r}")
    if not 0 <= level <= 9:
        raise argparse.ArgumentTypeError(f"level must be between 0 and 9, got {level}")
    return level


def _nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"value must be a non-negative integer, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(
            f"value must be non-negative, got {parsed}")
    return parsed


def _virtualization_spec(
    value: str,
) -> tuple[str, int, int] | tuple[str, int, int, tuple[tuple[int, int], ...]]:
    parts = value.split(":")
    if len(parts) not in (3, 4) or not parts[0].strip():
        raise argparse.ArgumentTypeError(
            "function must use NAME:RVA:SIZE or "
            "NAME:RVA:SIZE:RVA+SIZE[,RVA+SIZE...]")

    def _integer(label: str, token: str) -> int:
        token = token.strip()
        base = 16 if token.lower().startswith("0x") else 10
        try:
            return int(token, base)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"function {label} must be decimal or 0x-prefixed hexadecimal")

    name = parts[0].strip()
    rva = _integer("RVA", parts[1])
    size = _integer("size", parts[2])
    if len(name) > 128 or "\0" in name:
        raise argparse.ArgumentTypeError("function name must be 1..128 characters")
    if rva < 0 or size < 5 or rva + size > 0x1_0000_0000:
        raise argparse.ArgumentTypeError(
            "function RVA/size must describe a 5-byte-or-larger uint32 RVA range")
    ranges = ((rva, size),)
    if len(parts) == 4:
        parsed_ranges = []
        for token in parts[3].split(","):
            fragment = token.split("+")
            if len(fragment) != 2:
                raise argparse.ArgumentTypeError(
                    "function ranges must use RVA+SIZE[,RVA+SIZE...]")
            fragment_rva = _integer("range RVA", fragment[0])
            fragment_size = _integer("range size", fragment[1])
            if (fragment_rva < 0 or fragment_size <= 0
                    or fragment_rva + fragment_size > 0x1_0000_0000):
                raise argparse.ArgumentTypeError(
                    "function ranges must describe nonempty uint32 RVA ranges")
            parsed_ranges.append((fragment_rva, fragment_size))
        parsed_ranges.sort()
        if len(set(parsed_ranges)) != len(parsed_ranges):
            raise argparse.ArgumentTypeError("function ranges contain duplicates")
        if (rva, size) not in parsed_ranges:
            raise argparse.ArgumentTypeError(
                "function ranges must include the primary RVA/SIZE range")
        for left, right in zip(parsed_ranges, parsed_ranges[1:]):
            if left[0] + left[1] > right[0]:
                raise argparse.ArgumentTypeError("function ranges overlap")
        ranges = tuple(parsed_ranges)
    if len(parts) == 3:
        return name, rva, size
    return name, rva, size, ranges


def _virtualization_integer(label: str, token: str) -> int:
    token = token.strip()
    base = 16 if token.lower().startswith("0x") else 10
    try:
        parsed = int(token, base)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{label} must be decimal or 0x-prefixed hexadecimal")
    if parsed <= 0 or parsed >= 0x1_0000_0000:
        raise argparse.ArgumentTypeError(
            f"{label} must be a nonzero uint32 value")
    return parsed


def _virtualization_gap(value: str) -> tuple[int, int, str]:
    parts = value.split(":", 2)
    if len(parts) != 3 or not parts[2].strip() or "\0" in parts[2]:
        raise argparse.ArgumentTypeError(
            "gap must use RVA:SIZE:RATIONALE with a nonempty rationale")
    rva = _virtualization_integer("gap RVA", parts[0])
    size = _virtualization_integer("gap size", parts[1])
    if rva + size > 0x1_0000_0000:
        raise argparse.ArgumentTypeError("gap RVA and size exceed the uint32 RVA space")
    return rva, size, parts[2].strip()


def _virtualization_tail_exit(value: str) -> tuple[int, int, int, str]:
    parts = value.split(":", 3)
    if len(parts) != 4 or not parts[3].strip() or "\0" in parts[3]:
        raise argparse.ArgumentTypeError(
            "tail exit must use "
            "FUNCTION_RVA:INSTRUCTION_RVA:TARGET_RVA:RATIONALE")
    return (
        _virtualization_integer("tail-exit function RVA", parts[0]),
        _virtualization_integer("tail-exit instruction RVA", parts[1]),
        _virtualization_integer("tail-exit target RVA", parts[2]),
        parts[3].strip(),
    )


def _llvm_obf_level_type(value: str) -> int:
    try:
        level = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"--llvm-obf-level must be an integer 0-3, got {value!r}")
    if not 0 <= level <= 3:
        raise argparse.ArgumentTypeError(
            f"--llvm-obf-level must be between 0 and 3, got {level}")
    return level


def _llvm_obf_seed_type(value: str) -> str:
    seed = value.strip()
    if not seed or "\0" in seed:
        raise argparse.ArgumentTypeError("--llvm-obf-seed must be a nonempty string")
    return seed


def _llvm_obf_search_dirs(script_dir: str) -> "tuple[str, ...]":
    return (
        os.path.join(script_dir, "stub", "prebuilt"),
        os.path.join(script_dir, "obfuscation", "build"),
        os.path.join(script_dir, "obfuscation", "build", "Release"),
        os.path.join(script_dir, "obfuscation", "build", "Debug"),
    )


def _find_llvm_obf_driver(script_dir: str) -> "str | None":
    """Locate the standalone ``lethe-obf`` driver (obfuscation/BUILD.md).

    This is the supported flow on Windows: the prebuilt LLVM release's
    clang-cl cannot host the pass plugin.
    """
    names = ("lethe-obf.exe", "lethe-obf") if os.name == "nt" else ("lethe-obf",)
    for base in _llvm_obf_search_dirs(script_dir):
        for name in names:
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate):
                return candidate
    return None


def _find_llvm_obf_plugin(script_dir: str) -> "str | None":
    """Locate the compiled Lethe LLVM obfuscation pass plugin.

    Checked locations, in order: the tracked prebuilt directory and the local
    CMake build output (``obfuscation/BUILD.md``), including the per-config
    subdirectory a Visual Studio generator produces. Returns the first plugin
    file found, or ``None`` if the plugin has not been built yet. Only usable
    with a plugin-capable clang/opt (not the prebuilt Windows release).
    """
    names = ("LetheObfuscation.dll", "LetheObfuscation.so", "LetheObfuscation.dylib")
    for base in _llvm_obf_search_dirs(script_dir):
        for name in names:
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate):
                return candidate
    return None


def _find_llvm_obf_tool(script_dir: str) -> "tuple[str, str] | None":
    """Return ``("driver", path)`` or ``("plugin", path)`` for the compile-time
    obfuscator, or ``None``. The driver is preferred everywhere; the plugin is
    accepted only off Windows, where a plugin-capable clang can load it."""
    driver = _find_llvm_obf_driver(script_dir)
    if driver is not None:
        return ("driver", driver)
    if os.name != "nt":
        plugin = _find_llvm_obf_plugin(script_dir)
        if plugin is not None:
            return ("plugin", plugin)
    return None


def _llvm_obf_matching_clang(tool: str) -> str:
    """The clang-cl the driver was built against (CMake records it in
    lethe-obf-toolchain.json next to the binary), else plain ``clang-cl``."""
    for d in (os.path.dirname(tool), os.path.dirname(os.path.dirname(tool))):
        rec = os.path.join(d, "lethe-obf-toolchain.json")
        try:
            with open(rec, "r", encoding="utf-8") as fh:
                bin_dir = json.load(fh).get("llvm_bin", "")
        except (OSError, ValueError):
            continue
        cand = os.path.join(bin_dir, "clang-cl.exe" if os.name == "nt" else "clang-cl")
        if bin_dir and os.path.isfile(cand):
            return cand
    return "clang-cl"


def _llvm_obf_usage(kind: str, tool: str, level: int, seed: "str | None") -> str:
    """The exact commands that apply the recorded level/seed at compile time."""
    import shlex
    import subprocess

    def q(s: str) -> str:
        return subprocess.list2cmdline([s]) if os.name == "nt" else shlex.quote(s)

    seed_opt = f" -lethe-seed={q(seed)}" if seed else ""
    if kind == "driver":
        cc = q(_llvm_obf_matching_clang(tool))
        return (
            f"  1) {cc} /O2 /c foo.c -Xclang -emit-llvm-bc /Fofoo.bc\n"
            f"  2) {q(tool)} foo.bc -o foo.obf.bc -lethe-obf-level={level}{seed_opt}\n"
            f"  3) {cc} /O2 /c foo.obf.bc /Fofoo.obj -Xclang -disable-llvm-passes\n"
            "  (step 3 must keep -disable-llvm-passes and must not get /TP or /TC; "
            "or use obfuscation/tools/lethe_cl.py as a compiler launcher -- see "
            "obfuscation/BUILD.md)")
    env = f"LETHE_OBF_LEVEL={level}" + (f" LETHE_OBF_SEED={q(seed)}" if seed else "")
    return f"  {env} clang -O2 -fpass-plugin={q(tool)} -c foo.c"


def _record_llvm_obf_hint(script_dir: str, level: int, seed: "str | None",
                          tool: "tuple[str, str] | None" = None) -> str:
    """Write a one-line compile-time LLVM obfuscation hint.

    Lethe packs an already-compiled binary; it never invokes clang/clang-cl
    itself. This just records, for the build pipeline that compiles the
    source *before* Lethe packs it, which ``LETHE_OBF_LEVEL``/
    ``LETHE_OBF_SEED`` the operator intends to use next -- see
    ``obfuscation/BUILD.md``.
    """
    build_dir = os.path.join(script_dir, "obfuscation", "build")
    os.makedirs(build_dir, exist_ok=True)
    record = {
        "level": level,
        "seed": seed,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if tool is not None:
        record["flow"] = tool[0]
        record["tool"] = tool[1]
    out_path = os.path.join(build_dir, "last_obf.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True))
        fh.write("\n")
    return out_path


def _validate_cli_virtualization_specs(
        raw_specs: list[
            tuple[str, int, int]
            | tuple[str, int, int, tuple[tuple[int, int], ...]]
        ]
) -> tuple[tuple[str, int, int, tuple[tuple[int, int], ...]], ...]:
    names: set[str] = set()
    starts: set[int] = set()
    normalized = []
    for item in raw_specs:
        if len(item) == 3:
            name, rva, size = item
            item = (name, rva, size, ((rva, size),))
        if len(item) != 4:
            raise ValueError("invalid --virtualize-function record")
        normalized.append(item)
    ordered = sorted(normalized, key=lambda item: item[1])
    for name, rva, _size, _ranges in ordered:
        if name in names or rva in starts:
            raise ValueError(
                f"duplicate --virtualize-function name or entry RVA: {name!r}")
        names.add(name)
        starts.add(rva)
    owned = sorted(
        (range_rva, range_size, item)
        for item in ordered
        for range_rva, range_size in item[3]
    )
    for left, right in zip(owned, owned[1:]):
        if left[0] + left[1] > right[0]:
            raise ValueError(
                f"overlapping --virtualize-function ranges: {left[2][0]!r} and "
                f"{right[2][0]!r}")
    return tuple(ordered)


def _load_virtualization_args(args: argparse.Namespace) -> str:
    with open(args.selection_args, encoding="utf-8-sig") as stream:
        lines = stream.read().splitlines()
    header = re.fullmatch(r"# lethe-selection-v1 ([0-9a-f]{64})(?: ([0-9a-f]{64}))?",
                          lines[0] if lines else "")
    if header is None:
        raise ValueError("missing or invalid build hash header; regenerate with --emit-args")
    source_sha256, map_sha256 = header.groups()
    if map_sha256 is not None:
        if not args.selection_map:
            raise ValueError("supply the original linker MAP with --selection-map")
        with open(args.selection_map, "rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != map_sha256:
                raise ValueError("linker MAP SHA-256 mismatch; regenerate the selection")
    elif args.selection_map:
        raise ValueError("--selection-map requires a selection generated with a linker MAP")

    lines = lines[1:]
    if not lines or len(lines) % 2:
        raise ValueError("selection arguments must contain flag/value pairs, one argument per line")
    handlers = {
        "--virtualize-function": (args.virtualize_function, _virtualization_spec),
        "--virtualization-tail-exit": (args.virtualization_tail_exit, _virtualization_tail_exit),
        "--virtualization-gap": (args.virtualization_gap, _virtualization_gap),
    }
    for flag, value in zip(lines[::2], lines[1::2]):
        if flag not in handlers:
            raise ValueError(f"unsupported flag in selection arguments: {flag!r}")
        destination, parse = handlers[flag]
        destination.append(parse(value))
    return source_sha256


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lethe",
        description="Lethe -- protect an unmanaged x64 Windows executable.",
        epilog="Pipeline drop-in: lethe.py {input} {output}",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("input", help="path to the unmanaged x64 PE to pack")
    parser.add_argument(
        "--v1-release", action="store_true",
        help="require an unmanaged x64 EXE with experimental features off",
    )
    parser.add_argument(
        "output",
        nargs="?",
        default=None,
        help="output path for the packed PE (default: <input>.packed<ext>)",
    )
    parser.add_argument(
        "--dll",
        action="store_true",
        help="force DLL packing (default: auto-detect from the PE header)",
    )
    parser.add_argument(
        "--enable-experimental-dll",
        action="store_true",
        help=("explicitly acknowledge the unsupported DLL loader-lock path; "
              "never use for a release build"),
    )
    parser.add_argument(
        "--anti-debug",
        choices=("on", "off"),
        default="off",
        help="experimental anti-debug checks (off until acceptance-tested)",
    )
    parser.add_argument(
        "--memory-guard",
        action="store_true",
        help="EXPERIMENTAL opt-in page guard (not release-approved)",
    )
    parser.add_argument(
        "--memory-guard-evict",
        action="store_true",
        help=("EXPERIMENTAL (requires --memory-guard): a background worker "
              "re-encrypts guarded pages that have been idle for ~3 s, so the "
              "resident plaintext is bounded by recent use without host "
              "cooperation (not release-approved)"),
    )
    parser.add_argument(
        "--memory-guard-bind",
        action="store_true",
        help=("EXPERIMENTAL (requires --memory-guard): fold the stub's own code "
              "integrity (and, with --anti-debug on, debugger-attach state) into "
              "the memory guard's page keys, so tampering surfaces as a failed "
              "page decrypt instead of a patchable branch (not release-approved)"),
    )
    parser.add_argument(
        "--process-hardening",
        action="store_true",
        help=("opt in to irreversible EXE process mitigations and restricted "
              "default DLL search directories"),
    )
    parser.add_argument(
        "--tamper-monitor",
        action="store_true",
        help=("EXPERIMENTAL opt-in runtime tamper monitor: a background worker "
              "periodically re-runs the anti-debug battery plus code/VM-page "
              "integrity checks and fails closed on tamper (EXE-only, off until "
              "acceptance-tested)"),
    )
    parser.add_argument(
        "--keep-overlay",
        action="store_true",
        help=("append the input's overlay (data after its last section, such as "
              "an appended archive or launcher script) unchanged to the output; "
              "without this, an input with an overlay is refused. Overlay bytes "
              "are not encrypted"),
    )
    parser.add_argument(
        "--level",
        type=_level_type,
        default=6,
        metavar="N",
        help="zlib/deflate compression level, 0-9",
    )
    parser.add_argument(
        "--max-output-bytes", type=_nonnegative_int, metavar="BYTES",
        help="cap the final packed file size before signing",
    )
    parser.add_argument(
        "--server-shard",
        action="store_true",
        help=("request the EXPERIMENTAL server shard path; also requires "
              "--enable-experimental-server-shard"),
    )
    parser.add_argument(
        "--enable-experimental-server-shard",
        action="store_true",
        help=("explicitly acknowledge the unapproved bootstrap/protocol/TLS path; "
              "never use for a release build"),
    )
    parser.add_argument(
        "--shard-url",
        default=None,
        metavar="URL",
        help="experimental shard gate base URL",
    )
    parser.add_argument(
        "--shard-reason",
        default=None,
        metavar="TEXT",
        help=("required bounded audit reason for the one-time V3 shard publication "
              "proof"),
    )
    parser.add_argument(
        "--shard-license-id",
        default=None,
        metavar="LICENSE",
        help="legacy option ignored for public release shards",
    )
    parser.add_argument(
        "--shard-hwid-hash",
        default=None,
        metavar="HEX",
        help="legacy option ignored for public release shards",
    )
    parser.add_argument(
        "--shard-max-activations",
        type=_nonnegative_int,
        default=0,
        metavar="N",
        help="max shard retrievals for this build (0 = unlimited)",
    )
    parser.add_argument(
        "--shard-ttl-hours",
        type=_nonnegative_int,
        default=0,
        metavar="H",
        help="hours until the shard expires server-side (0 = no expiry)",
    )
    parser.add_argument(
        "--shard-pin-pem",
        default=None,
        metavar="PATH",
        help=("pinned shard-gate leaf/CA PEM; falls back to "
              "LETHE_SHARD_PIN_PEM"),
    )
    parser.add_argument(
        "--allow-unpinned-host",
        action="store_true",
        help="allow a non-production shard host (staging only)",
    )
    parser.add_argument(
        "--stub-path",
        default=None,
        metavar="PATH",
        help="override the prebuilt native stub (CI/release validation)",
    )
    parser.add_argument(
        "--virtualize-function",
        action="append",
        type=_virtualization_spec,
        default=[],
        metavar="NAME:RVA:SIZE",
        help=("explicit whole function to virtualize; repeatable, with decimal "
              "or 0x-prefixed RVA/size"),
    )
    parser.add_argument(
        "--selection-args", metavar="PATH",
        help="read build-bound experimental arguments emitted by the selection tool",
    )
    parser.add_argument(
        "--selection-map", metavar="PATH",
        help="verify the linker MAP used to generate --selection-args",
    )
    parser.add_argument(
        "--enable-experimental-virtualization",
        action="store_true",
        help=("acknowledge the experimental explicit-function virtualization "
              "path; requires --stub-path and --virtualize-function"),
    )
    parser.add_argument(
        "--virtualization-gap",
        action="append",
        type=_virtualization_gap,
        default=[],
        metavar="RVA:SIZE:RATIONALE",
        help=("acknowledge one exact executable coverage gap; repeatable, and "
              "does not prove the gap contains no entry references"),
    )
    parser.add_argument(
        "--virtualization-tail-exit",
        action="append",
        type=_virtualization_tail_exit,
        default=[],
        metavar="FUNCTION_RVA:INSTRUCTION_RVA:TARGET_RVA:RATIONALE",
        help="approve one exact selected-function direct JMP tail edge",
    )
    parser.add_argument(
        "--acknowledge-unproven-indirect-targets",
        action="store_true",
        help=("acknowledge that indirect and address-taken target closure remains "
              "unproven; required for selected-function virtualization"),
    )
    parser.add_argument(
        "--llvm-obf-level",
        type=_llvm_obf_level_type,
        default=None,
        metavar="N",
        help=(
            "record a compile-time LLVM obfuscation intensity (0-3) for the "
            "obfuscation/ pass (lethe-obf driver); Lethe packs an "
            "already-compiled binary and does not apply this itself -- see "
            "obfuscation/BUILD.md. Requires lethe-obf (or, off Windows, the "
            "pass plugin) to already be built in stub/prebuilt/ or "
            "obfuscation/build/"
        ),
    )
    parser.add_argument(
        "--llvm-obf-seed",
        type=_llvm_obf_seed_type,
        default=None,
        metavar="HEX",
        help=(
            "record the per-build LLVM obfuscation seed (0x-hex, decimal, or "
            "any string) alongside --llvm-obf-level; same compile-time-hint "
            "contract, see obfuscation/BUILD.md"
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="stream stub/builder progress and print the raw result fields",
    )
    return parser


# ---------------------------------------------------------------------------
# summary rendering
# ---------------------------------------------------------------------------

def _print_summary(result, verbose: bool) -> None:
    ok = bool(getattr(result, "ok", False))
    input_path = getattr(result, "input_path", None)
    output_path = getattr(result, "output_path", None)
    original = getattr(result, "original_size", None)
    packed = getattr(result, "packed_size", None)
    elapsed = getattr(result, "elapsed_ms", None)

    if ok:
        print("Lethe: OK")
        if input_path:
            print(f"  input : {input_path}")
        if output_path:
            print(f"  output: {output_path}")
        pct = _ratio_pct(original, packed)
        size_line = f"  size  : {_human_size(original)} -> {_human_size(packed)}"
        if pct is not None:
            delta = abs(100.0 - pct)
            change = f"saved {delta:.1f}%" if pct <= 100.0 else f"grew {delta:.1f}%"
            size_line += f"  ({pct:.1f}% of original, {change})"
        print(size_line)
        if elapsed is not None:
            print(f"  time  : {int(elapsed)} ms")
        build_id = getattr(result, "build_id", None)
        if build_id:
            print(f"  build : {build_id}")
    else:
        print("Lethe: FAILED")
        if input_path:
            print(f"  input : {input_path}")
        error = getattr(result, "error", None) or "unknown error"
        print(f"  error : {error}")

    if verbose:
        print("  --- raw PackResult ---")
        for fieldname in (
            "input_path", "output_path", "ok", "error",
            "original_size", "packed_size", "ratio", "elapsed_ms", "build_id",
        ):
            print(f"    {fieldname} = {getattr(result, fieldname, '<missing>')!r}")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def main(argv: "list[str] | None" = None) -> int:
    args = build_parser().parse_args(argv)
    selection_source_sha256 = None
    if args.selection_args:
        try:
            selection_source_sha256 = _load_virtualization_args(args)
        except (OSError, ValueError, argparse.ArgumentTypeError) as exc:
            print(f"error: cannot use --selection-args: {exc}", file=sys.stderr)
            return EXIT_USAGE
    elif args.selection_map:
        print("error: --selection-map requires --selection-args", file=sys.stderr)
        return EXIT_USAGE

    # Friendly pre-flight: a clear message beats a stack trace from the core.
    if not os.path.isfile(args.input):
        print(f"error: input file not found: {args.input}", file=sys.stderr)
        return EXIT_USAGE
    if args.v1_release and any((
        args.enable_experimental_dll, args.enable_experimental_server_shard,
        args.enable_experimental_virtualization, args.llvm_obf_level is not None,
        args.llvm_obf_seed is not None,
    )):
        print("error: --v1-release excludes experimental build options", file=sys.stderr)
        return EXIT_USAGE
    if args.llvm_obf_level is not None or args.llvm_obf_seed is not None:
        tool = _find_llvm_obf_tool(_SCRIPT_DIR)
        if tool is None:
            extra = ""
            if os.name == "nt" and _find_llvm_obf_plugin(_SCRIPT_DIR) is not None:
                extra = (" (a LetheObfuscation.dll plugin was found, but the "
                         "prebuilt Windows clang-cl cannot load it)")
            print(
                "error: --llvm-obf-level/--llvm-obf-seed requires the compiled "
                "lethe-obf driver in stub/prebuilt/ or obfuscation/build/"
                f"{extra} -- build it first, see obfuscation/BUILD.md",
                file=sys.stderr)
            return EXIT_USAGE
        obf_level = args.llvm_obf_level if args.llvm_obf_level is not None else 1
        record_path = _record_llvm_obf_hint(
            _SCRIPT_DIR, obf_level, args.llvm_obf_seed, tool)
        seed_note = f", seed={args.llvm_obf_seed}" if args.llvm_obf_seed else ""
        print(
            f"note: recorded compile-time LLVM obfuscation hint "
            f"(level={obf_level}{seed_note}) to {record_path}. Lethe packs an "
            f"already-compiled binary -- apply this when you NEXT compile the "
            f"source, before packing:\n"
            + _llvm_obf_usage(tool[0], tool[1], obf_level, args.llvm_obf_seed)
        )
    if args.dll and not args.enable_experimental_dll:
        print("error: --dll requires --enable-experimental-dll; DLL packing is "
              "not release-approved", file=sys.stderr)
        return EXIT_USAGE
    if args.server_shard and not args.enable_experimental_server_shard:
        print("error: --server-shard requires "
              "--enable-experimental-server-shard; remote shard packing is not "
              "release-approved", file=sys.stderr)
        return EXIT_USAGE
    if args.enable_experimental_server_shard and not args.server_shard:
        print("error: --enable-experimental-server-shard requires --server-shard",
              file=sys.stderr)
        return EXIT_USAGE
    if args.virtualize_function and not args.enable_experimental_virtualization:
        print("error: --virtualize-function requires "
              "--enable-experimental-virtualization", file=sys.stderr)
        return EXIT_USAGE
    if args.enable_experimental_virtualization and not args.virtualize_function:
        print("error: --enable-experimental-virtualization requires at least one "
              "--virtualize-function", file=sys.stderr)
        return EXIT_USAGE
    if args.virtualize_function and not args.stub_path:
        print("error: --virtualize-function requires an explicit fresh "
              "--stub-path", file=sys.stderr)
        return EXIT_USAGE
    if ((args.virtualization_gap or args.virtualization_tail_exit
         or args.acknowledge_unproven_indirect_targets)
            and not args.virtualize_function):
        print("error: virtualization proof acknowledgements require at least one "
              "--virtualize-function", file=sys.stderr)
        return EXIT_USAGE
    if (args.virtualize_function
            and not args.acknowledge_unproven_indirect_targets):
        print("error: --virtualize-function requires "
              "--acknowledge-unproven-indirect-targets", file=sys.stderr)
        return EXIT_USAGE
    try:
        virtualization_specs = _validate_cli_virtualization_specs(
            args.virtualize_function)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    # Import the shared core lazily so sys.path (set above) is in effect and any
    # failure produces a clean message rather than a traceback at import time.
    try:
        from packer.orchestrator import (
            PackOptions,
            VirtualizationGapAcknowledgement,
            VirtualizationSpec,
            VirtualizationTailExitApproval,
            _same_file_or_path,
            pack_file,
        )
    except Exception as exc:  # noqa: BLE001 - report any import failure cleanly
        print(f"error: cannot import the Lethe core (packer.orchestrator): {exc}",
              file=sys.stderr)
        return EXIT_USAGE

    output_path = args.output if args.output else _default_output(args.input)
    if args.selection_args and _same_file_or_path(args.selection_args, output_path):
        print("error: output must not overwrite the selection arguments file", file=sys.stderr)
        return EXIT_USAGE
    if args.selection_map and _same_file_or_path(args.selection_map, output_path):
        print("error: output must not overwrite the selection MAP file", file=sys.stderr)
        return EXIT_USAGE

    options = PackOptions(
        anti_debug=(args.anti_debug == "on"),
        memory_guard=args.memory_guard,
        memory_guard_evict=args.memory_guard_evict,
        memory_guard_bind=args.memory_guard_bind,
        process_hardening=args.process_hardening,
        tamper_monitor=args.tamper_monitor,
        keep_overlay=args.keep_overlay,
        v1_release=args.v1_release,
        compression_level=args.level,
        max_output_bytes=args.max_output_bytes,
        output_path=output_path,
        is_dll=(True if args.dll else None),  # None => auto-detect from the header
        server_shard=args.server_shard,
        shard_url=args.shard_url,
        shard_publish_signing_key_pem=os.environ.get("LETHE_SHARD_PUBLISH_SIGNING_KEY_PEM"),
        shard_reason=args.shard_reason,
        shard_license_id=args.shard_license_id,
        shard_hwid_hash=args.shard_hwid_hash,
        shard_max_activations=args.shard_max_activations,
        shard_ttl_hours=args.shard_ttl_hours,
        allow_unpinned_host=args.allow_unpinned_host,
        shard_pin_pem=(args.shard_pin_pem
                       or os.environ.get("LETHE_SHARD_PIN_PEM")),
        stub_path=args.stub_path,
        virtualization_specs=tuple(
            VirtualizationSpec(name, rva, size, ranges=ranges)
            for name, rva, size, ranges in virtualization_specs
        ),
        virtualization_source_sha256=selection_source_sha256,
        virtualization_gap_acknowledgements=tuple(
            VirtualizationGapAcknowledgement(rva, size, rationale)
            for rva, size, rationale in args.virtualization_gap
        ),
        virtualization_tail_exit_approvals=tuple(
            VirtualizationTailExitApproval(
                function_rva, instruction_rva, target_rva, rationale)
            for function_rva, instruction_rva, target_rva, rationale
            in args.virtualization_tail_exit
        ),
        acknowledge_unproven_indirect_targets=(
            args.acknowledge_unproven_indirect_targets
        ),
    )

    def _progress(line: str) -> None:
        print(f"[pack] {line}", flush=True)

    feature_env = {
        "LETHE_ENABLE_EXPERIMENTAL_DLL": args.enable_experimental_dll,
        "LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD":
            args.enable_experimental_server_shard,
        "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION":
            args.enable_experimental_virtualization,
    }
    previous_env = {name: os.environ.get(name) for name in feature_env}
    try:
        # CLI callers must use the named acknowledgment flags even if their
        # parent process happens to have one of the core API gates set.
        for name, enabled in feature_env.items():
            if enabled:
                os.environ[name] = "1"
            else:
                os.environ.pop(name, None)
        result = pack_file(args.input, options, progress=_progress if args.verbose else None)
    except Exception as exc:  # noqa: BLE001 - never leak a traceback to the pipeline
        print("Lethe: FAILED")
        print(f"  input : {args.input}")
        print(f"  error : {exc}")
        return EXIT_PACK_FAIL
    finally:
        for name, previous in previous_env.items():
            if previous is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous

    _print_summary(result, args.verbose)
    return EXIT_OK if getattr(result, "ok", False) else EXIT_PACK_FAIL


if __name__ == "__main__":
    sys.exit(main())
