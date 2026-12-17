"""The Lethe MCP server (cli/mcp_server.py), driven through a real MCP client."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("mcp", reason="the mcp dependency group is not installed")
anyio = pytest.importorskip("anyio")

from mcp.client import Client  # noqa: E402
from mcp.client.stdio import StdioServerParameters  # noqa: E402

from cli import mcp_server  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
READ_ONLY = {"lethe_doctor", "lethe_commands", "lethe_identify", "lethe_audit",
             "lethe_report", "lethe_select"}


def _call(name: str, arguments: dict) -> dict:
    async def go():
        async with Client(mcp_server.server) as client:
            result = await client.call_tool(name, arguments)
            assert not result.is_error, result
            return result.structured_content
    return anyio.run(go)


def test_tools_and_their_annotations():
    async def go():
        async with Client(mcp_server.server) as client:
            return (await client.list_tools()).tools
    tools = {tool.name: tool for tool in anyio.run(go)}
    assert set(tools) == READ_ONLY | {"lethe_pack"}
    for name in READ_ONLY:
        assert tools[name].annotations.read_only_hint is True
    assert tools["lethe_pack"].annotations.read_only_hint is False
    assert tools["lethe_pack"].annotations.destructive_hint is True


def test_every_command_has_a_tool():
    from cli import commands
    tool_commands = {name.removeprefix("lethe_") for name in READ_ONLY | {"lethe_pack"}}
    assert tool_commands == set(commands.COMMANDS) | {"pack"}


def test_doctor_returns_the_doctor_document():
    response = _call("lethe_doctor", {})
    assert response["result"]["schema"] == "lethe.doctor/1"
    assert response["exit_code"] == (0 if response["result"]["ok"] else 1)


def test_pack_reports_a_usage_error_by_code(tmp_path):
    response = _call("lethe_pack", {"input_path": str(tmp_path / "missing.exe")})
    assert response["exit_code"] == 2
    assert response["result"]["error"]["code"] == "input_not_found"


def test_pack_passes_its_arguments_through(monkeypatch):
    seen = {}
    monkeypatch.setattr(mcp_server, "_run", lambda argv: seen.setdefault("argv", argv))
    mcp_server.lethe_pack("in.exe", "out.exe", stub_path="stub.dll", v1_release=True,
                          extra_args=["--process-hardening"])
    assert seen["argv"] == ["pack", "in.exe", "out.exe", "--stub-path", "stub.dll",
                            "--v1-release", "--process-hardening"]


def test_identify_returns_one_object_per_file(tmp_path):
    first, second = tmp_path / "a.bin", tmp_path / "b.bin"
    first.write_bytes(b"not a PE")
    second.write_bytes(b"MZ nor this")
    response = _call("lethe_identify", {"paths": [str(first), str(second)]})
    assert response["exit_code"] == 1
    assert [row["verdict"] for row in response["result"]] == ["not-lethe", "not-lethe"]


@pytest.mark.parametrize("flag", ["--output", "--emit-args", "--output=x.json",
                                  "--outp", "--emit=x.json", "--o"])
def test_select_refuses_flags_that_write_files(flag):
    response = mcp_server.lethe_select("in.exe", extra_args=[flag, "x.json"])
    assert response["exit_code"] == 2
    assert response["result"]["error"]["code"] == "bad_arguments"


def test_unparseable_output_becomes_an_error_document(monkeypatch):
    from cli import runner
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="Traceback: not json", stderr="boom"))
    response = mcp_server._run(["doctor"])
    assert response["exit_code"] == 1
    assert response["result"]["error"]["code"] == "unparseable_output"
    assert response["stderr"] == "boom"


def test_child_gets_no_stdin(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    from cli import runner
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    mcp_server._run(["doctor"])
    # stdio is the MCP channel; a child that read it would eat protocol frames.
    assert seen["stdin"] is subprocess.DEVNULL


def test_a_command_past_the_timeout_is_an_error_document(monkeypatch):
    from cli import runner

    def slow(*_a, **_k):
        raise subprocess.TimeoutExpired("lethe.py", runner.TIMEOUT_SECONDS)

    monkeypatch.setattr(runner.subprocess, "run", slow)
    response = runner.run_json(["select", "x.exe"])
    assert response["exit_code"] == -1
    assert response["result"]["error"]["code"] == "timeout"


def test_server_runs_over_stdio():
    params = StdioServerParameters(command=sys.executable,
                                   args=[str(ROOT / "cli" / "mcp_server.py")])

    async def go():
        with anyio.fail_after(60):
            async with Client(params) as client:
                return [tool.name for tool in (await client.list_tools()).tools]

    assert "lethe_pack" in anyio.run(go)


# --- red-team R3-S-5, -8 ----------------------------------------------------

@pytest.mark.parametrize("tool, kwargs", [
    ("lethe_select", {"input_path": "--output=x.json", "extra_args": ["in.exe"]}),
    ("lethe_select", {"input_path": "in.exe", "map_path": "--output=x.json"}),
    ("lethe_report", {"input_path": "-h"}),
    ("lethe_identify", {"paths": ["a.exe", "--x"]}),
    ("lethe_audit", {"original_path": "a", "packed_path": "-b", "stub_path": "s"}),
    ("lethe_pack", {"input_path": "in.exe", "output_path": "--json"}),
    ("lethe_pack", {"input_path": "in.exe", "extra_args": ["--"]}),
    ("lethe_select", {"input_path": "in.exe", "extra_args": ["--", "--output"]}),
])
def test_dash_paths_and_bare_double_dash_are_refused(monkeypatch, tool, kwargs):
    monkeypatch.setattr(mcp_server, "_run", lambda argv: pytest.fail(f"ran {argv}"))
    response = getattr(mcp_server, tool)(**kwargs)
    assert response["exit_code"] == 2
    assert response["result"]["error"]["code"] == "bad_arguments"


def test_runner_puts_json_right_after_the_command(monkeypatch):
    from cli import runner
    seen = {}
    def fake_run(command, **kwargs):
        seen["command"] = command
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    runner.run_json(["pack", "in.exe", "out.exe"])
    assert seen["command"][2:] == ["pack", "--json", "in.exe", "out.exe"]


def test_select_parser_takes_no_abbreviations():
    from tools import virtualization_select
    with pytest.raises(SystemExit):
        virtualization_select.build_parser().parse_args(["in.exe", "--outp", "x.json"])
