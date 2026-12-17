"""The terminal front end (cli/tui.py), driven headless."""
from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("textual", reason="the tui dependency group is not installed")

from textual.widgets import Checkbox, Input, RichLog  # noqa: E402

from cli import runner, tui  # noqa: E402

DOCTOR_UNPROMOTED = {"exit_code": 0, "result": {
    "schema": "lethe.doctor/1", "ok": True, "checks": [
        {"id": "python", "status": "ok", "detail": "Python 3.12.10"},
        {"id": "prebuilt_stub", "status": "warn",
         "detail": "provenance legacy-unverified: ... pack with --stub-path stub\\build\\..."},
    ]}}


def _text(app) -> str:
    return "\n".join(strip.text for strip in app.query_one("#log", RichLog).lines)


@pytest.fixture
def calls(monkeypatch):
    seen: list[list[str]] = []

    def fake(argv):
        seen.append(argv)
        if argv[0] == "doctor":
            return DOCTOR_UNPROMOTED
        if argv[0] == "pack":
            return {"exit_code": 0, "result": {
                "schema": "lethe.pack/1", "ok": True, "input": argv[1], "output": "out.exe",
                "original_size": 2048, "packed_size": 4096, "elapsed_ms": 12.5,
                "build_id": "ab" * 32, "error": None, "notes": [], "warnings": ["careful"]}}
        return {"exit_code": 2, "result": {"schema": "lethe.error/1", "ok": False,
                                           "error": {"code": "bad_arguments", "message": "nope"}}}

    monkeypatch.setattr(runner, "run_json", fake)
    return seen


async def _settle(app, pilot):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()


# --- summaries ----------------------------------------------------------------

def test_summaries_name_the_outcome():
    assert "ready to pack" in tui.summarize("doctor", DOCTOR_UNPROMOTED)[-1]
    failed = tui.summarize("pack", {"exit_code": 2, "result": {
        "schema": "lethe.pack/1", "ok": False, "error": {"code": "input_not_found",
                                                         "message": "x"},
        "notes": [], "warnings": []}})
    assert "input_not_found" in failed[0]
    identify = tui.summarize("identify", {"exit_code": 0, "result": [
        {"file": "a.exe", "verdict": "lethe", "stub_build_id": "f" * 64, "reason": "r"}]})
    assert "a.exe" in identify[0] and "lethe" in identify[0]
    audit = tui.summarize("audit", {"exit_code": 1, "result": {
        "content": [{"detail": "string 'secret' in the clear"}], "metadata": [],
        "public_by_design": []}})
    assert "1 content leak" in audit[0] and "secret" in audit[1]
    report = tui.summarize("report", {"exit_code": 0, "result": {"candidates": [
        {"liftable": True}, {"liftable": False, "rejection_reason": "x87: fld"}]}})
    assert "1 of 2" in report[0] and "x87" in report[1]
    error = tui.summarize("report", {"exit_code": 2, "result": {
        "schema": "lethe.error/1", "error": {"code": "bad_arguments", "message": "m"}}})
    assert "bad_arguments" in error[0]


def test_summaries_escape_markup_in_paths():
    lines = tui.summarize("identify", {"exit_code": 1, "result": [
        {"file": "[bold]x.exe", "verdict": "not-lethe", "reason": "[red]"}]})
    assert "\\[bold]" in lines[0]


# --- the app ----------------------------------------------------------------

def test_doctor_runs_at_start_and_fills_the_built_stub(calls, monkeypatch, tmp_path):
    async def scenario():
        stub = tmp_path / "lethe_stub_x64.dll"
        stub.write_bytes(b"stub")
        monkeypatch.setattr(tui, "BUILT_STUB", str(stub))
        app = tui.LetheApp()
        async with app.run_test(size=(140, 40)) as pilot:
            await _settle(app, pilot)
            assert calls[0] == ["doctor"]
            assert app.query_one("#stub", Input).value == str(stub)
            assert "ready to pack" in _text(app)
    asyncio.run(scenario())


def test_pack_builds_the_command_from_the_form(calls):
    async def scenario():
        app = tui.LetheApp()
        async with app.run_test(size=(140, 40)) as pilot:
            await _settle(app, pilot)
            app.query_one("#input", Input).value = '"C:\\a b\\app.exe"'
            app.query_one("#output", Input).value = "out.exe"
            app.query_one("#stub", Input).value = "stub.dll"
            app.query_one("#hardening", Checkbox).value = True
            app.query_one("#extra", Input).value = "--level 9"
            await pilot.press("f5")
            await _settle(app, pilot)
            assert calls[-1] == ["pack", "C:\\a b\\app.exe", "out.exe", "--stub-path", "stub.dll",
                                 "--v1-release", "--process-hardening", "--level", "9"]
            text = _text(app)
            assert "packed" in text and "careful" in text
    asyncio.run(scenario())


def test_pack_without_a_program_asks_for_one(calls):
    async def scenario():
        app = tui.LetheApp()
        async with app.run_test(size=(140, 40)) as pilot:
            await _settle(app, pilot)
            await pilot.press("f5")
            await _settle(app, pilot)
            assert calls == [["doctor"]]
            assert "name the program to protect first" in _text(app)
    asyncio.run(scenario())


def test_json_toggle_appends_the_raw_response(calls):
    async def scenario():
        app = tui.LetheApp()
        async with app.run_test(size=(140, 40)) as pilot:
            await _settle(app, pilot)
            await pilot.press("f9")
            await pilot.press("f2")
            await _settle(app, pilot)
            assert '"schema": "lethe.doctor/1"' in _text(app)
    asyncio.run(scenario())
