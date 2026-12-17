"""Run one ``lethe.py <command> --json`` in a child process.

Shared by the MCP server and the TUI. A child process keeps the packer's
environment-variable gates and any crash away from the caller, and it means
both front ends can do only what the command line does, with its checks.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LETHE = os.path.join(ROOT, "lethe.py")
TIMEOUT_SECONDS = 1800   # whole-binary selection of a large program takes minutes


def run_json(argv: list[str]) -> dict[str, Any]:
    """Return ``{"exit_code": N, "result": <JSON>}``, plus ``stderr`` if any.

    ``identify`` prints one object per file, so its result is a list. Output
    that is not JSON becomes a ``lethe.error/1`` document with the code
    ``unparseable_output``.
    """
    try:
        completed = subprocess.run(
            # --json straight after the command: appended last, a "--" from
            # the caller would turn it into a path (red-team R3-S-8).
            [sys.executable, LETHE, *argv[:1], "--json", *argv[1:]],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            timeout=TIMEOUT_SECONDS, check=False,
            # The MCP server talks over stdio; a child must never read it.
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"exit_code": -1, "result": {
            "schema": "lethe.error/1", "ok": False,
            "error": {"code": "timeout",
                      "message": f"lethe.py {argv[0] if argv else ''} ran past "
                                 f"{TIMEOUT_SECONDS} s and was stopped"}}}
    text = completed.stdout.strip()
    try:
        if argv and argv[0] == "identify":
            result: Any = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            result = json.loads(text) if text else None
    except json.JSONDecodeError:
        result = {"schema": "lethe.error/1", "ok": False,
                  "error": {"code": "unparseable_output", "message": text[-2000:]}}
    response: dict[str, Any] = {"exit_code": completed.returncode, "result": result}
    if completed.stderr.strip():
        response["stderr"] = completed.stderr.strip()[-4000:]
    return response
