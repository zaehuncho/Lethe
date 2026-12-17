"""The ``lethe.py`` commands other than ``pack``, and the contract they share.

Every command takes ``--json``. With it, stdout carries JSON and nothing else:

* the command's own document when it produces one (``identify`` prints one
  object per file, one per line; the others print one document);
* otherwise, when the command fails before producing one, an error document,
  schema ``lethe.error/1``, whose ``error.code`` is stable (docs/CLI.md).

Exit status keeps each command's own meaning (docs/CLI.md); 2 always means
the arguments were wrong. Nothing here prompts, so an agent or a script can
drive every command unattended.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from dataclasses import dataclass
from typing import Callable

JSON_SCHEMA_ERROR = "lethe.error/1"
JSON_SCHEMA_COMMANDS = "lethe.commands/1"

EXIT_OK = 0
EXIT_USAGE = 2


@dataclass(frozen=True)
class Command:
    name: str
    summary: str
    json_output: str
    exit_codes: dict[int, str]
    run: Callable[[list[str]], int]


def _tool(module: str) -> Callable[[list[str]], int]:
    def run(argv: list[str]) -> int:
        import importlib
        return importlib.import_module(module).main(argv)
    return run


def _report(argv: list[str]) -> int:
    # The report tool spells JSON output --format json. --json wins over any
    # --format given with it, because JSON mode promises JSON on stdout.
    if "--json" in argv:
        kept: list[str] = []
        skip = False
        for arg in argv:
            if skip:
                skip = False
            elif arg == "--format":
                skip = True
            elif arg != "--json" and not arg.startswith("--format="):
                kept.append(arg)
        argv = [*kept, "--format", "json"]
    return _tool("tools.virtualization_report")(argv)


def _doctor(argv: list[str]) -> int:
    from cli import doctor
    return doctor.main(argv)


def _commands(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="lethe commands",
        description="List lethe.py's commands, their JSON output and exit codes.")
    parser.add_argument("--json", action="store_true", help="print lethe.commands/1")
    args = parser.parse_args(argv)
    rows = [{"name": "pack",
             "summary": "Protect an unmanaged x64 EXE or DLL (the default command).",
             "json_output": "one lethe.pack/1 document",
             "exit_codes": {"0": "packed", "1": "packing failed", "2": "bad arguments"}}]
    rows += [{"name": c.name, "summary": c.summary, "json_output": c.json_output,
              "exit_codes": {str(k): v for k, v in c.exit_codes.items()}}
             for c in COMMANDS.values()]
    if args.json:
        print(json.dumps({"schema": JSON_SCHEMA_COMMANDS, "commands": rows}, indent=2))
    else:
        width = max(len(row["name"]) for row in rows)
        for row in rows:
            print(f"{row['name']:<{width}}  {row['summary']}")
        print("\nRun 'lethe.py <command> --help'. Contract: docs/CLI.md")
    return EXIT_OK


COMMANDS: dict[str, Command] = {c.name: c for c in (
    Command("identify",
            "Say whether files are Lethe output, and which stub build made them.",
            "one object per file, one per line (JSON Lines)",
            {0: "every file is Lethe output", 1: "at least one is not",
             2: "a file could not be read, or bad arguments"},
            _tool("tools.identify_lethe")),
    Command("audit",
            "Check whether a pack gives away the program it protects.",
            "one document",
            {0: "clean", 1: "content leak found",
             2: "a file could not be read or is not a PE, or bad arguments",
             3: "metadata leak (only with --strict)"},
            _tool("tools.payload_leak_audit")),
    Command("select",
            "Rank liftable functions and emit a --virtualize-function selection.",
            "the selection document (the same as --output writes)",
            {0: "selected", 1: "failed, or --require-target missed", 2: "bad arguments"},
            _tool("tools.virtualization_select")),
    Command("report",
            "Report function ranges and lift coverage without packing.",
            "the coverage report",
            {0: "reported", 1: "failed", 2: "bad arguments"},
            _report),
    Command("doctor",
            "Check that this checkout can pack: Python, the core, the stub.",
            "one lethe.doctor/1 document",
            {0: "no check failed", 1: "a check failed", 2: "bad arguments"},
            _doctor),
    Command("commands",
            "List the commands, their JSON output and their exit codes.",
            "one lethe.commands/1 document",
            {0: "listed", 2: "bad arguments"},
            _commands),
)}


def _error_document(command: str, exit_code: int, code: str, message: str) -> str:
    return json.dumps({"schema": JSON_SCHEMA_ERROR, "ok": False, "command": command,
                       "exit_code": exit_code,
                       "error": {"code": code, "message": message}}, indent=2)


def _last_error_line(stderr_text: str) -> str:
    lines = [line.strip() for line in stderr_text.splitlines() if line.strip()]
    for line in reversed(lines):
        if "error:" in line:
            return line.split("error:", 1)[1].strip()
    return lines[-1] if lines else "the command failed without a message"


def run(name: str, argv: list[str]) -> int:
    command = COMMANDS[name]
    if "--json" not in argv:
        try:
            return command.run(argv)
        except SystemExit as exc:          # argparse usage errors and --help
            return exc.code if isinstance(exc.code, int) else EXIT_USAGE

    # JSON mode: capture both streams, so stdout ends up holding JSON only.
    stdout, stderr = io.StringIO(), io.StringIO()
    code_name = "command_failed"
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = command.run(argv)
    except SystemExit as exc:
        status = exc.code if isinstance(exc.code, int) else EXIT_USAGE
        code_name = "bad_arguments" if status == EXIT_USAGE else code_name
    except Exception as exc:  # noqa: BLE001 - an agent gets a document, not a traceback
        status = 1
        stderr.write(f"error: {type(exc).__name__}: {exc}\n")
    produced = stdout.getvalue()
    if produced.strip():
        sys.stdout.write(produced)
        # Warnings and progress stay visible, on stderr where they belong.
        sys.stderr.write(stderr.getvalue())
    elif status != EXIT_OK:
        print(_error_document(name, status, code_name, _last_error_line(stderr.getvalue())))
    return status


__all__ = ["COMMANDS", "Command", "run"]
