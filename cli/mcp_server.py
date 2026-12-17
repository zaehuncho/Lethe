"""Lethe as MCP tools, for MCP-capable clients (docs/CLI.md).

Run it over stdio::

    python cli/mcp_server.py

Each tool runs one ``lethe.py <command> --json`` through cli/runner.py and
returns ``{"exit_code": N, "result": <the command's JSON>}``, so the tools
can only do what the command line does, with the same checks.

Needs the optional ``mcp`` dependency group (``uv sync --group mcp``).
"""
from __future__ import annotations

import os
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

if __package__ in (None, ""):
    # Run as a script (python cli/mcp_server.py): make "cli" importable.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cli import runner  # noqa: E402

INSTRUCTIONS = """\
Lethe protects unmanaged x64 Windows executables at build time.
Start with lethe_doctor; if a check fails, tell the user rather than working
around it. Until the bundled stub is promoted, lethe_pack needs stub_path
(doctor names the path). Branch on exit_code and error.code, not on message
text. The acknowledgement flags (--enable-experimental-*, --acknowledge-*)
record decisions about the program being packed: pass one in extra_args only
when the user has made that decision, never just to get past an error.
Every packed file carries a Lethe identity record; lethe_identify reads it.
"""

server = MCPServer(name="lethe", instructions=INSTRUCTIONS)

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                             idempotent_hint=True, open_world_hint=False)
_WRITES_OUTPUT = ToolAnnotations(read_only_hint=False, destructive_hint=True,
                                 idempotent_hint=False, open_world_hint=False)


def _refused(command: str, message: str) -> dict[str, Any]:
    return {"exit_code": 2, "result": {
        "schema": "lethe.error/1", "ok": False, "command": command, "exit_code": 2,
        "error": {"code": "bad_arguments", "message": message}}}


def _argument_problem(paths: list[str | None], extra: list[str]) -> str:
    """Why these tool arguments cannot be passed to lethe.py, or ''.

    A path that starts with "-" would be read as an option ("--output=X"
    given as input_path wrote a file through a read-only tool), and a bare
    "--" turns every later argument into a path (red-team R3-S-5, -8)."""
    for path in paths:
        if path is not None and (not path or path.startswith("-")):
            return f"a path may not be empty or start with '-': {path!r}"
    if "--" in extra:
        return "extra_args may not contain '--'"
    return ""


def _writes_file(arg: str) -> bool:
    """Whether ``arg`` names --output or --emit-args, also abbreviated."""
    name = arg.split("=", 1)[0]
    return len(name) > 2 and any(option.startswith(name)
                                 for option in ("--output", "--emit-args"))


def _run(argv: list[str]) -> dict[str, Any]:
    return runner.run_json(argv)


@server.tool(annotations=_READ_ONLY)
def lethe_doctor() -> dict[str, Any]:
    """Check that this checkout can pack: Python, dependencies, the core, the
    stubs, the broker and the platform. Run this first."""
    return _run(["doctor"])


@server.tool(annotations=_READ_ONLY)
def lethe_commands() -> dict[str, Any]:
    """List lethe.py's commands with their JSON output and exit codes."""
    return _run(["commands"])


@server.tool(annotations=_WRITES_OUTPUT)
def lethe_pack(input_path: str, output_path: str | None = None,
               stub_path: str | None = None, v1_release: bool = False,
               extra_args: list[str] | None = None) -> dict[str, Any]:
    """Protect an unmanaged x64 Windows EXE or DLL. Writes output_path (default:
    <input>.packed<ext>), replacing a file already there.

    extra_args are further lethe.py flags, for example ["--process-hardening"].
    Experimental and acknowledgement flags need the user's decision. The
    result is lethe.pack/1: ok, output, sizes, build_id, or error.code."""
    problem = _argument_problem([input_path, output_path, stub_path], list(extra_args or []))
    if problem:
        return _refused("pack", problem)
    argv = ["pack", input_path]
    if output_path:
        argv.append(output_path)
    if stub_path:
        argv += ["--stub-path", stub_path]
    if v1_release:
        argv.append("--v1-release")
    argv += list(extra_args or [])
    return _run(argv)


@server.tool(annotations=_READ_ONLY)
def lethe_identify(paths: list[str]) -> dict[str, Any]:
    """Say whether each file is Lethe output and which stub build made it.
    result is one object per file; exit_code 0 means every file is Lethe output."""
    problem = _argument_problem(list(paths), [])
    if problem:
        return _refused("identify", problem)
    return _run(["identify", *paths])


@server.tool(annotations=_READ_ONLY)
def lethe_audit(original_path: str, packed_path: str, stub_path: str,
                strict: bool = False) -> dict[str, Any]:
    """Check whether a pack gives away the program it protects: original
    bytes or strings in the clear (content), and copied header metadata.
    exit_code 0 clean, 1 content leak, 3 metadata leak with strict."""
    problem = _argument_problem([original_path, packed_path, stub_path], [])
    if problem:
        return _refused("audit", problem)
    argv = ["audit", original_path, packed_path, "--stub", stub_path]
    if strict:
        argv.append("--strict")
    return _run(argv)


@server.tool(annotations=_READ_ONLY)
def lethe_report(input_path: str, map_path: str | None = None) -> dict[str, Any]:
    """Report a program's function ranges and which of them the VM can lift,
    without packing or changing anything."""
    problem = _argument_problem([input_path, map_path], [])
    if problem:
        return _refused("report", problem)
    argv = ["report", input_path]
    if map_path:
        argv += ["--map", map_path]
    return _run(argv)


@server.tool(annotations=_READ_ONLY)
def lethe_select(input_path: str, map_path: str | None = None,
                 extra_args: list[str] | None = None) -> dict[str, Any]:
    """Rank the functions the VM can lift and propose a selection; result
    holds the --virtualize-function arguments for lethe_pack (cli_arguments).
    extra_args are further selection flags, e.g. ["--target-code-percent", "30"].
    Reads only: options that write files (--output, --emit-args) are refused."""
    extra = list(extra_args or [])
    problem = _argument_problem([input_path, map_path], extra)
    if problem:
        return _refused("select", problem)
    if any(_writes_file(arg) for arg in extra):
        return _refused("select", "lethe_select does not write files; "
                                  "use the result document instead")
    argv = ["select", input_path]
    if map_path:
        argv += ["--map", map_path]
    return _run(argv + extra)


def main() -> None:
    server.run("stdio")


if __name__ == "__main__":
    main()
