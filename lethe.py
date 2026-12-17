#!/usr/bin/env python3
"""Lethe -- command-line front-end for the custom x64 Windows PE packer.

This is a thin front-end over the single core function
:func:`packer.orchestrator.pack_file`, the same API the terminal UI and the MCP
server call, so they never drift. Lethe is an internal build tool -- it *produces* protected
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
    python lethe.py [pack] INPUT [OUTPUT]
                        [--anti-debug {on,off}] [--memory-guard]
                        [--process-hardening [--strict-dll-search]]
                        [--level N] [--verbose] [--json]
    python lethe.py identify|audit|select|report|doctor|commands ...

``pack`` is the default command. Every command takes ``--json``; the output
schemas, exit codes and error codes are in docs/CLI.md.

The release-supported inputs are unmanaged x64 EXEs and DLLs. Server-shard
packing requires an explicit experimental acknowledgment and is not
release-ready.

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


def _lift_states_type(value: str) -> int:
    try:
        states = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a decimal integer") from None
    if not 1 <= states <= 256:
        raise argparse.ArgumentTypeError("must be from 1 through 256")
    return states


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


def _llvm_obf_usage(kind: str, tool: str, level: int, seed: "str | None",
                    strings: bool = False) -> str:
    """The exact commands that apply the recorded level/seed at compile time."""
    import shlex
    import subprocess

    def q(s: str) -> str:
        return subprocess.list2cmdline([s]) if os.name == "nt" else shlex.quote(s)

    seed_opt = f" -lethe-seed={q(seed)}" if seed else ""
    if strings:
        seed_opt += " -lethe-strenc=true"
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
    if strings:
        env += " LETHE_OBF_STRENC=1"
    return f"  {env} clang -O2 -fpass-plugin={q(tool)} -c foo.c"


def _record_llvm_obf_hint(script_dir: str, level: int, seed: "str | None",
                          tool: "tuple[str, str] | None" = None,
                          strings: bool = False) -> str:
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
        "strings": strings,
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

    _apply_selection_arguments(args, lines[1:])
    return source_sha256


def _apply_selection_arguments(args: argparse.Namespace, tokens: list[str]) -> None:
    """Append flag/value selection tokens to the parsed CLI arguments."""
    if not tokens or len(tokens) % 2:
        raise ValueError("selection arguments must contain flag/value pairs, one argument per line")
    handlers = {
        "--virtualize-function": (args.virtualize_function, _virtualization_spec),
        "--virtualization-tail-exit": (args.virtualization_tail_exit, _virtualization_tail_exit),
        "--virtualization-gap": (args.virtualization_gap, _virtualization_gap),
    }
    for flag, value in zip(tokens[::2], tokens[1::2]):
        if flag not in handlers:
            raise ValueError(f"unsupported flag in selection arguments: {flag!r}")
        destination, parse = handlers[flag]
        destination.append(parse(value))


# Shared with tools/virtualization_select.py; the check lives in
# lifter/selection.py (imported lazily, like the rest of the lifter).
_PADDING_GAP_RATIONALE = "padding, every byte verified as INT3/NOP filler"


def _padding_only_gaps(parsed, gaps) -> tuple:
    from lifter import selection

    return selection.padding_only_gaps(parsed, gaps)


def _select_whole_binary(args: argparse.Namespace, note=print) -> str:
    """--virtualize-all: select every function the selection planner and its
    direct-control proof accept, minus the exclusions and the hot list.

    Runs on a private snapshot and returns its SHA-256, which binds the
    selection to the bytes the packer then reads."""
    import tempfile

    from lifter import selection
    from packer import pe_analyze
    from packer.orchestrator import _snapshot_source

    hot: list[str] = []
    if args.virtualize_hot_list:
        with open(args.virtualize_hot_list, encoding="utf-8-sig") as stream:
            for line in stream:
                token = line.split("#", 1)[0].strip()
                if token:
                    hot.append(token)
    options = selection.SelectionOptions(
        all_eligible=True,
        exclude=tuple(args.virtualize_exclude),
        hot=tuple(hot),
    )
    with tempfile.TemporaryDirectory(prefix="lethe-select-") as work:
        snapshot, _, source_sha256, _ = _snapshot_source(args.input, work)
        parsed = pe_analyze.analyze_pe(snapshot)
        result = selection.select_functions(
            parsed, options=options, image_path=args.input)
        padding = (_padding_only_gaps(parsed, result.coverage_gaps)
                   if args.acknowledge_padding_gaps else ())
    if not result.selected:
        raise ValueError("no function in this image can be virtualized")
    # Gaps are code no unwind record describes. Acknowledging one is the
    # owner's statement about their own binary, so it is never generated here;
    # name the exact flags instead of letting the pack fail on the first gap.
    # The one exception the owner can opt into is a gap proven to be nothing
    # but INT3/NOP filler, which cannot transfer control anywhere.
    acknowledged = {(rva, size) for rva, size, _rationale in args.virtualization_gap}
    for gap in padding:
        if (gap.rva, gap.size) not in acknowledged:
            args.virtualization_gap.append(
                (gap.rva, gap.size, _PADDING_GAP_RATIONALE))
            acknowledged.add((gap.rva, gap.size))
    unacknowledged = [gap for gap in result.coverage_gaps
                      if (gap.rva, gap.size) not in acknowledged]
    if padding:
        note(f"virtualize-all: {len(padding)} padding-only gap(s) verified "
             "as INT3/NOP filler and acknowledged")
    if unacknowledged:
        flags = "\n".join(
            f"  --virtualization-gap 0x{gap.rva:X}:0x{gap.size:X}:REASON"
            for gap in unacknowledged)
        raise ValueError(
            f"{len(unacknowledged)} executable region(s) have no unwind records "
            "and need your acknowledgement that nothing enters a virtualized "
            f"function through them. Replace REASON and add:\n{flags}")
    _apply_selection_arguments(args, result.cli_arguments())
    cost = result.to_dict()["cost"]
    note(f"virtualize-all: {len(result.selected)} of {result.candidate_count} "
         f"functions selected ({result.liftable_count} liftable, "
         f"{len(result.excluded)} left native), "
         f"+{_human_size(cost['total_added_bytes'])} of bytecode and thunks")
    return source_sha256


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lethe",
        description="Lethe -- protect an unmanaged x64 Windows executable.",
        epilog=(
            "Pipeline drop-in: lethe.py {input} {output}. Other commands: "
            "identify, audit, select, report, doctor, commands; run "
            "'lethe.py <command> --help'. Machine-readable output, exit "
            "codes and error codes: docs/CLI.md"
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("input", help="path to the unmanaged x64 PE to pack")
    parser.add_argument(
        "--v1-release", action="store_true",
        help="the v1 release profile: an unmanaged x64 EXE or DLL; allows the "
             "approved opt-in options (--anti-debug, --memory-guard and its "
             "-evict/-bind refinements, --tamper-monitor, --process-hardening, "
             "--strict-dll-search, and virtualization: --virtualize-function, "
             "--selection-args, --virtualize-paged, --virtualize-all, always "
             "verified at pack time) and refuses experimental ones",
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
    # DLL packing left experimental mode in v1; the old acknowledgment is
    # accepted and ignored for one release so existing scripts keep working.
    parser.add_argument("--enable-experimental-dll", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument(
        "--anti-debug",
        choices=("on", "off"),
        default="off",
        help=("approved opt-in debugger checks (allowed with --v1-release); "
              "any attached debugger, including a just-in-time debugger after "
              "a crash, ends the program with exit 13"),
    )
    parser.add_argument(
        "--memory-guard",
        action="store_true",
        help=("approved opt-in page guard (EXE only). Any "
              "thread the process cannot suspend even after granting itself "
              "the rights on threads it owns (injected by an elevated or "
              "SYSTEM process), even an idle one, makes the next decrypt of "
              "a cold page fail closed (exit 13) after 5 s, so a program that "
              "runs unpacked can stop; system calls that read a non-resident guarded page fail; "
              "a program's own VirtualProtect of a cold code page runs "
              "ciphertext; the fault handler needs a few KiB of the faulting "
              "thread's stack; activation cost grows with the thread count; an "
              "outside process can still force pages resident (anti-snapshot "
              "only). See docs/MEMGUARD_CYCLING_DESIGN.md section 8"),
    )
    parser.add_argument(
        "--memory-guard-evict",
        action="store_true",
        help=("(requires --memory-guard): a background worker "
              "re-encrypts guarded pages that have been idle for ~3 s, so the "
              "resident plaintext is bounded by recent use without host "
              "cooperation (approved opt-in)"),
    )
    parser.add_argument(
        "--memory-guard-bind",
        action="store_true",
        help=("(requires --memory-guard): fold the stub's own code "
              "integrity (and, with --anti-debug on, debugger-attach state) into "
              "the memory guard's page keys, so tampering surfaces as a failed "
              "page decrypt instead of a patchable branch (approved opt-in)"),
    )
    parser.add_argument(
        "--process-hardening",
        action="store_true",
        help=("approved opt-in: irreversible EXE process mitigations and restricted "
              "default DLL search directories (System32 and the application "
              "folder). Imports that exist in System32 load from System32; a "
              "LoadLibrary the program makes later by bare name still searches "
              "the application folder first (see --strict-dll-search)"),
    )
    parser.add_argument(
        "--strict-dll-search",
        action="store_true",
        help=("approved opt-in (requires --process-hardening): once the program's "
              "imports are loaded, search only System32 for a DLL loaded by bare "
              "name, so a later load of a system DLL name no longer takes a DLL "
              "planted next to the EXE. The imports of the program's own DLLs "
              "still search the application folder first (link them with "
              "/DEPENDENTLOADFLAG:0x800). The program's own DLLs that are not "
              "already loaded then need an explicit LoadLibraryEx search flag or a "
              "full path, and delay-loaded application-folder DLLs fail "
              "(docs/PROCESS_HARDENING.md)"),
    )
    parser.add_argument(
        "--tamper-monitor",
        action="store_true",
        help=("approved opt-in runtime tamper monitor (EXE-only; not yet "
              "tested with third-party overlays or security products). A background worker re-runs the "
              "debugger-attach checks, a keyed integrity check of the stub's "
              "own code and read-only data (not its import table, which "
              "overlays and compatibility shims may hook), and, "
              "with --memory-guard, the guarded pages' checksums; virtualized "
              "functions refuse to run if the worker stops or falls behind. "
              "It does not cover the program's own code or data, and it does "
              "not stop a tracer written with Lethe's source. On detection the "
              "process exits with code 13"),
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
        "--shard-release-pubkey",
        default=None,
        metavar="PATH",
        help=("launch-bound shard: the shard server's release public key PEM "
              "(`python -m shard_server keys export-release`). The stub then "
              "accepts only a per-launch release sealed to its own key and "
              "signed by this key, instead of a static VSG3 frame"),
    )
    parser.add_argument(
        "--allow-static-server-shard",
        action="store_true",
        help=("DEPRECATED: pack a static (VSG3) server-shard build, without "
              "--shard-release-pubkey. A static shard can be replayed by anyone "
              "who captures one frame, so it is obfuscation-grade only"),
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
        "--virtualize-all", action="store_true",
        help=("virtualize every function the lifter and its proofs accept, "
              "instead of a chosen selection; large and slow by design "
              "(every selected function runs interpreted)"),
    )
    virtualization_format = parser.add_mutually_exclusive_group()
    virtualization_format.add_argument(
        "--virtualize-blocks",
        dest="virtualize_format",
        action="store_const",
        const="block",
        default=None,
        help=("accepted for compatibility; selected functions already use "
              "authenticated basic-block envelopes ('DVSB', descriptor v5) "
              "by default"),
    )
    virtualization_format.add_argument(
        "--virtualize-paged",
        dest="virtualize_format",
        action="store_const",
        const="paged",
        help=("seal virtualized functions as authenticated 1 KiB page "
              "envelopes instead of the default basic-block format"),
    )
    parser.add_argument(
        "--virtualize-exclude", action="append", default=[], metavar="TOKEN",
        help=("with --virtualize-all: name glob or 0x RVA to leave native "
              "(repeatable)"),
    )
    parser.add_argument(
        "--acknowledge-padding-gaps", action="store_true",
        help=("with --virtualize-all: acknowledge coverage gaps whose every "
              "byte is verified to be INT3/NOP filler; gaps that contain "
              "anything else still need --virtualization-gap"),
    )
    parser.add_argument(
        "--virtualize-hot-list", metavar="FILE",
        help=("with --virtualize-all: file of performance-critical functions "
              "to leave native, one name glob or 0x RVA per line"),
    )
    parser.add_argument(
        "--enable-experimental-virtualization",
        action="store_true",
        help=("outside --v1-release: acknowledge virtualization without the "
              "release profile; requires --stub-path and a selection "
              "(--virtualize-function, --selection-args or --virtualize-all)"),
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
        "--skip-lift-verification",
        action="store_true",
        help=("UNSAFE opt-out: pack the selected functions WITHOUT pack-time "
              "lift verification (on by default; it runs the original x64 and "
              "the lifted program on generated states and refuses a pack whose "
              "lift diverges). The pack warns and records that nothing was "
              "verified; a mis-lift then fails in the packed program"),
    )
    parser.add_argument(
        "--require-lift-verification",
        action="store_true",
        help=("refuse the pack when pack-time lift verification cannot run "
              "because no x64 reference engine (Unicorn, a GPL-2.0 development "
              "dependency) is installed; without this flag such a pack warns "
              "and records that the selected functions were NOT verified"),
    )
    parser.add_argument(
        "--lift-verification-states",
        type=_lift_states_type,
        default=None,
        metavar="N",
        help=("generated input states per selected function for pack-time "
              "lift verification (1-256, default 14)"),
    )
    parser.add_argument(
        "--lift-verification-report",
        metavar="FILE",
        help=("write the lift-verification and coverage report as JSON to FILE "
              "and as text to FILE with a .txt suffix (also when the "
              "verification refuses the pack)"),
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
        "--llvm-obf-strings",
        action="store_true",
        help=(
            "record that the compile-time pass should also encrypt string "
            "constants (-lethe-strenc / LETHE_OBF_STRENC=1); each string is "
            "decrypted in place on first use. Keeps strings out of the file, "
            "not out of memory; same compile-time-hint contract"
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="stream stub/builder progress and print the raw result fields",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print one JSON document (schema lethe.pack/1) on stdout instead "
             "of text; progress goes to stderr. See docs/CLI.md",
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

    lift_report = getattr(result, "lift_verification", None)
    if isinstance(lift_report, dict):
        from lifter import lift_verify
        for line in lift_verify.render_text(lift_report).splitlines():
            print(f"  {line}")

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

def _pack(args: argparse.Namespace, out: "_Outcome") -> int:
    """Validate the pack arguments, pack, and return the exit status.

    Usage errors raise :class:`_CliError`; notes, warnings and the result go
    through ``out``, which renders them as text or as one JSON document.
    """
    selection_source_sha256 = None
    if args.selection_args:
        try:
            selection_source_sha256 = _load_virtualization_args(args)
        except (OSError, ValueError, argparse.ArgumentTypeError) as exc:
            raise _CliError("selection_args_invalid", f"cannot use --selection-args: {exc}")
    elif args.selection_map:
        raise _CliError("selection_map_without_args", "--selection-map requires --selection-args")

    # Friendly pre-flight: a clear message beats a stack trace from the core.
    if not os.path.isfile(args.input):
        raise _CliError("input_not_found", f"input file not found: {args.input}")
    if args.v1_release and any((
        args.enable_experimental_server_shard,
        args.enable_experimental_virtualization,
    )):
        raise _CliError("v1_release_excludes_experimental", "--v1-release excludes experimental build options")
    if (args.llvm_obf_level is not None or args.llvm_obf_seed is not None
            or args.llvm_obf_strings):
        tool = _find_llvm_obf_tool(_SCRIPT_DIR)
        if tool is None:
            extra = ""
            if os.name == "nt" and _find_llvm_obf_plugin(_SCRIPT_DIR) is not None:
                extra = (" (a LetheObfuscation.dll plugin was found, but the "
                         "prebuilt Windows clang-cl cannot load it)")
            raise _CliError("llvm_obf_driver_missing", "--llvm-obf-level/--llvm-obf-seed/--llvm-obf-strings "
                "requires the compiled "
                "lethe-obf driver in stub/prebuilt/ or obfuscation/build/"
                f"{extra} -- build it first, see obfuscation/BUILD.md")
        obf_level = args.llvm_obf_level if args.llvm_obf_level is not None else 1
        record_path = _record_llvm_obf_hint(
            _SCRIPT_DIR, obf_level, args.llvm_obf_seed, tool,
            strings=args.llvm_obf_strings)
        seed_note = f", seed={args.llvm_obf_seed}" if args.llvm_obf_seed else ""
        if args.llvm_obf_strings:
            seed_note += ", strings encrypted"
        out.note(
            f"recorded compile-time LLVM obfuscation hint "
            f"(level={obf_level}{seed_note}) to {record_path}. Lethe packs an "
            f"already-compiled binary -- apply this when you NEXT compile the "
            f"source, before packing:\n"
            + _llvm_obf_usage(tool[0], tool[1], obf_level, args.llvm_obf_seed,
                              strings=args.llvm_obf_strings)
        )
    if args.server_shard and not args.enable_experimental_server_shard:
        raise _CliError("server_shard_not_acknowledged", "--server-shard requires "
              "--enable-experimental-server-shard; remote shard packing is not "
              "release-approved")
    if args.enable_experimental_server_shard and not args.server_shard:
        raise _CliError("server_shard_acknowledgement_unused", "--enable-experimental-server-shard requires --server-shard")
    if args.allow_static_server_shard and (not args.server_shard
                                           or args.shard_release_pubkey):
        raise _CliError("static_shard_flag_misused", "--allow-static-server-shard applies only to --server-shard "
              "without --shard-release-pubkey")
    if args.server_shard and not args.shard_release_pubkey:
        if not args.allow_static_server_shard:
            raise _CliError("static_shard_not_acknowledged", "static server-shard mode is deprecated: --server-shard needs "
                  "--shard-release-pubkey for a launch-bound build. A static (VSG3) "
                  "shard can be replayed by anyone who captures one frame; pass "
                  "--allow-static-server-shard to build one anyway")
        out.warning("static server-shard mode is deprecated. A static (VSG3) shard "
                    "can be replayed by anyone who captures one frame, with no server, "
                    "forever; use --shard-release-pubkey for a launch-bound build")
    if args.virtualize_all:
        if args.selection_args or args.virtualize_function:
            raise _CliError("virtualize_all_conflict", "--virtualize-all cannot be combined with "
                  "--selection-args or --virtualize-function")
        # Check the acknowledgements first: selecting a large image takes
        # minutes, and a missing flag should not cost that.
        missing = [flag for flag, present in (
            ("--enable-experimental-virtualization",
             args.enable_experimental_virtualization or args.v1_release),
            ("--acknowledge-unproven-indirect-targets",
             args.acknowledge_unproven_indirect_targets),
            ("--stub-path", bool(args.stub_path) or args.v1_release),
        ) if not present]
        if missing:
            raise _CliError("virtualize_all_missing_acknowledgements", f"--virtualize-all requires {', '.join(missing)}")
        try:
            # --json keeps stdout to the one JSON document: the summary
            # goes into its notes.
            selection_source_sha256 = _select_whole_binary(args, note=out.note)
        except (OSError, ValueError, RuntimeError,
                argparse.ArgumentTypeError) as exc:
            raise _CliError("virtualize_all_failed", f"cannot use --virtualize-all: {exc}")
    elif (args.virtualize_exclude or args.virtualize_hot_list
          or args.acknowledge_padding_gaps):
        raise _CliError("whole_binary_filter_without_virtualize_all", "--virtualize-exclude, --virtualize-hot-list and "
              "--acknowledge-padding-gaps require --virtualize-all")
    if (args.virtualize_format == "paged"
            and not (args.virtualize_function or args.selection_args
                     or args.virtualize_all)):
        raise _CliError("paged_without_selection", "--virtualize-paged requires a virtualization selection "
              "(--virtualize-function, --selection-args or --virtualize-all)")
    # --v1-release admits --virtualize-function as approved opt-in (block
    # format, pack-time lift verification, the bundled stub by default);
    # outside v1 it is still the experimental path.
    if (args.virtualize_function and not args.v1_release
            and not args.enable_experimental_virtualization):
        raise _CliError("virtualization_not_acknowledged", "--virtualize-function requires "
              "--enable-experimental-virtualization (or --v1-release)")
    if args.enable_experimental_virtualization and not args.virtualize_function:
        raise _CliError("virtualization_acknowledgement_unused", "--enable-experimental-virtualization requires at least one "
              "--virtualize-function")
    if args.virtualize_function and not args.stub_path and not args.v1_release:
        raise _CliError("virtualization_needs_stub_path", "--virtualize-function requires an explicit fresh "
              "--stub-path (or --v1-release, which uses the bundled stub)")
    if args.v1_release and args.skip_lift_verification:
        raise _CliError("v1_release_requires_lift_verification",
                        "--v1-release verifies every virtualized function at pack time; "
                        "--skip-lift-verification is not allowed")
    if ((args.virtualization_gap or args.virtualization_tail_exit
         or args.acknowledge_unproven_indirect_targets)
            and not args.virtualize_function):
        raise _CliError("proof_acknowledgement_without_selection", "virtualization proof acknowledgements require at least one "
              "--virtualize-function")
    if (args.virtualize_function
            and not args.acknowledge_unproven_indirect_targets):
        raise _CliError("indirect_targets_not_acknowledged", "--virtualize-function requires "
              "--acknowledge-unproven-indirect-targets")
    if args.strict_dll_search and not args.process_hardening:
        raise _CliError("strict_dll_search_without_process_hardening",
                        "--strict-dll-search requires --process-hardening")
    if args.process_hardening and not args.strict_dll_search:
        out.note("--process-hardening keeps the application folder in the DLL "
                 "search path: a LoadLibrary the program makes later by bare "
                 "name searches the folder that holds the EXE before System32 "
                 "(red-team RR-14). Install to a folder only administrators can "
                 "write (e.g. Program Files), or add --strict-dll-search if the "
                 "program loads no DLL of its own by bare name after startup; "
                 "see docs/PROCESS_HARDENING.md")
    if ((args.skip_lift_verification or args.require_lift_verification
         or args.lift_verification_states is not None
         or args.lift_verification_report) and not args.virtualize_function):
        raise _CliError("lift_verification_without_selection",
                        "--skip-lift-verification, --require-lift-verification, "
                        "--lift-verification-states and "
                        "--lift-verification-report require a virtualization "
                        "selection")
    if args.skip_lift_verification and (args.lift_verification_states is not None
                                        or args.lift_verification_report
                                        or args.require_lift_verification):
        raise _CliError("lift_verification_conflict",
                        "--skip-lift-verification cannot be combined with "
                        "--require-lift-verification, --lift-verification-states "
                        "or --lift-verification-report")
    try:
        virtualization_specs = _validate_cli_virtualization_specs(
            args.virtualize_function)
    except ValueError as exc:
        raise _CliError("virtualization_spec_invalid", f"{exc}")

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
        raise _CliError("core_import_failed", f"cannot import the Lethe core (packer.orchestrator): {exc}")

    output_path = args.output if args.output else _default_output(args.input)
    if args.selection_args and _same_file_or_path(args.selection_args, output_path):
        raise _CliError("output_overwrites_selection_args", "output must not overwrite the selection arguments file")
    if args.selection_map and _same_file_or_path(args.selection_map, output_path):
        raise _CliError("output_overwrites_selection_map", "output must not overwrite the selection MAP file")

    options = PackOptions(
        anti_debug=(args.anti_debug == "on"),
        memory_guard=args.memory_guard,
        memory_guard_evict=args.memory_guard_evict,
        memory_guard_bind=args.memory_guard_bind,
        process_hardening=args.process_hardening,
        strict_dll_search=args.strict_dll_search,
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
        shard_release_pubkey_pem=args.shard_release_pubkey,
        stub_path=args.stub_path,
        use_block_vm=(
            bool(virtualization_specs)
            and args.virtualize_format != "paged"
        ),
        virtualize_whole_program=bool(args.virtualize_all),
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
        lift_verification=("skip" if args.skip_lift_verification
                           else "required" if args.require_lift_verification
                           else "auto"),
        lift_verification_states=(
            14 if args.lift_verification_states is None
            else args.lift_verification_states),
    )

    def _progress(line: str) -> None:
        # JSON mode keeps stdout for the one result document.
        print(f"[pack] {line}", flush=True,
              file=sys.stderr if out.json_mode else sys.stdout)

    feature_env = {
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
        return out.pack_exception(args.input, exc)
    finally:
        for name, previous in previous_env.items():
            if previous is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous

    if args.lift_verification_report:
        report = getattr(result, "lift_verification", None)
        if isinstance(report, dict):
            try:
                _write_lift_report(args.lift_verification_report, report)
            except OSError as exc:
                out.warning(f"cannot write the lift-verification report: {exc}")
        else:
            out.warning("no lift-verification report was produced (the pack "
                        "stopped before verification)")
    return out.pack_result(result, args.verbose)


def _lift_report_text_path(path: str) -> str:
    stem, extension = os.path.splitext(path)
    return (stem if extension.lower() == ".json" else path) + ".txt"


def _write_lift_report(path: str, report: dict) -> None:
    from lifter import lift_verify

    with open(path, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    with open(_lift_report_text_path(path), "w", encoding="utf-8",
              newline="\n") as stream:
        stream.write(lift_verify.render_text(report))


# ---------------------------------------------------------------------------
# outcome rendering: text (the pipeline contract) or one JSON document
# ---------------------------------------------------------------------------

JSON_SCHEMA_PACK = "lethe.pack/1"


class _CliError(Exception):
    """A usage error with a stable machine-readable code (docs/CLI.md)."""

    def __init__(self, code: str, message: str, exit_code: int = EXIT_USAGE) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


class _Outcome:
    """Collects what one ``pack`` run reports and renders it once.

    Text mode prints exactly what the CLI always printed. JSON mode prints one
    document on stdout and nothing else there.
    """

    def __init__(self, json_mode: bool) -> None:
        self.json_mode = json_mode
        self.notes: list[str] = []
        self.warnings: list[str] = []

    def note(self, message: str) -> None:
        if self.json_mode:
            self.notes.append(message)
        else:
            print(f"note: {message}")

    def warning(self, message: str) -> None:
        if self.json_mode:
            self.warnings.append(message)
        else:
            print(f"warning: {message}", file=sys.stderr)

    @staticmethod
    def _error(code: str, text: str) -> dict:
        # The core's message can carry a traceback after its first line; the
        # first line is the message, and the whole text stays in "detail".
        lines = [line for line in str(text).splitlines() if line.strip()]
        error = {"code": code, "message": lines[0].strip() if lines else "unknown error"}
        if len(lines) > 1:
            error["detail"] = str(text)
        return error

    def _emit(self, **fields) -> None:
        document = {"schema": JSON_SCHEMA_PACK, **fields,
                    "notes": self.notes, "warnings": self.warnings}
        print(json.dumps(document, indent=2))

    def usage_error(self, exc: _CliError, input_path: "str | None") -> int:
        if self.json_mode:
            self._emit(ok=False, exit_code=exc.exit_code, input=input_path, output=None,
                       error={"code": exc.code, "message": exc.message})
        else:
            print(f"error: {exc.message}", file=sys.stderr)
        return exc.exit_code

    @staticmethod
    def _refusal_code(source) -> str:
        # Known refusals carry a stable code (docs/CLI.md); the rest are
        # pack_failed.
        code = (getattr(source, "error_code", None)
                or getattr(source, "lethe_error_code", None))
        return code if isinstance(code, str) and code else "pack_failed"

    def pack_exception(self, input_path: str, exc: BaseException) -> int:
        if self.json_mode:
            self._emit(ok=False, exit_code=EXIT_PACK_FAIL, input=input_path, output=None,
                       error=self._error(self._refusal_code(exc), str(exc)))
        else:
            print("Lethe: FAILED")
            print(f"  input : {input_path}")
            print(f"  error : {exc}")
        return EXIT_PACK_FAIL

    def pack_result(self, result, verbose: bool) -> int:
        ok = bool(getattr(result, "ok", False))
        code = EXIT_OK if ok else EXIT_PACK_FAIL
        for message in getattr(result, "warnings", None) or ():
            self.warning(message)
        if not self.json_mode:
            _print_summary(result, verbose)
            return code
        original = getattr(result, "original_size", None)
        packed = getattr(result, "packed_size", None)
        error = None
        if not ok:
            error = self._error(self._refusal_code(result),
                                getattr(result, "error", None) or "unknown error")
        self._emit(
            ok=ok, exit_code=code,
            input=getattr(result, "input_path", None),
            output=getattr(result, "output_path", None) if ok else None,
            original_size=original, packed_size=packed,
            percent_of_original=_ratio_pct(original, packed),
            elapsed_ms=getattr(result, "elapsed_ms", None),
            build_id=getattr(result, "build_id", None),
            error=error,
            lift_verification=(
                getattr(result, "lift_verification", None)
                if isinstance(getattr(result, "lift_verification", None), dict)
                else None),
        )
        return code


class _JsonArgumentError(Exception):
    pass


def _parse_pack_args(argv: "list[str]", json_mode: bool) -> argparse.Namespace:
    parser = build_parser()
    if json_mode:
        # argparse would print usage text and exit; JSON callers get a document.
        def _error(message: str) -> None:
            raise _JsonArgumentError(message)
        parser.error = _error  # type: ignore[method-assign]
    return parser.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    """``lethe [pack] INPUT [OUTPUT] ...`` or ``lethe <command> ...``.

    A first argument naming a command (docs/CLI.md) runs that command; anything
    else is the pack command, so ``lethe.py {input} {output}`` keeps working.
    An input file that happens to be named like a command is packed with
    ``lethe.py pack <name>`` or ``lethe.py .\\<name>``.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in COMMANDS:
        from cli import commands
        return commands.run(argv[0], argv[1:])
    if argv and argv[0] == "pack":
        argv = argv[1:]
    json_mode = "--json" in argv
    out = _Outcome(json_mode)
    try:
        args = _parse_pack_args(argv, json_mode)
    except _JsonArgumentError as exc:
        return out.usage_error(_CliError("bad_arguments", str(exc)), None)
    try:
        return _pack(args, out)
    except _CliError as exc:
        return out.usage_error(exc, args.input)


# Every command other than pack; they live in cli/commands.py, which checks
# that it implements exactly these.
COMMANDS = ("identify", "audit", "select", "report", "doctor", "commands")


if __name__ == "__main__":
    sys.exit(main())
