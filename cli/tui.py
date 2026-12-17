"""A terminal front end for Lethe: ``python cli/tui.py``.

It drives the same ``lethe.py <command> --json`` commands as scripts and the
MCP server (through cli/runner.py), so it can do only what the command line
does. Every command runs off the UI thread; results appear in the log on the
right, in words, with the full JSON one key away.

Needs the optional ``tui`` dependency group (``uv sync --group tui``).
"""
from __future__ import annotations

import json
import os
import shlex
import sys
from typing import Any

from rich.markup import escape
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Checkbox, Footer, Header, Input, Label, RichLog

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cli import runner  # noqa: E402

BUILT_STUB = os.path.join(runner.ROOT, "stub", "build", "Release", "lethe_stub_x64.dll")
OK, WARN, FAIL = "[green]ok[/]", "[yellow]warn[/]", "[red]FAIL[/]"


# --- turning results into lines ------------------------------------------------

def _error_line(result: Any) -> str:
    error = (result or {}).get("error") or {}
    return f"{FAIL} [b]{escape(str(error.get('code', 'error')))}[/]: " \
           f"{escape(str(error.get('message', 'no message')))}"


def _size(n: Any) -> str:
    if not isinstance(n, int):
        return "?"
    return f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.2f} MB"


def summarize(command: str, response: dict[str, Any]) -> list[str]:
    """The result of one command as Rich-markup lines for the log."""
    result = response.get("result")
    code = response.get("exit_code")
    if isinstance(result, dict) and result.get("schema") == "lethe.error/1":
        return [_error_line(result)]
    if command == "doctor" and isinstance(result, dict):
        marks = {"ok": OK, "warn": WARN, "fail": FAIL}
        lines = [f"{marks.get(c['status'], c['status'])}  [b]{escape(c['id'])}[/]  "
                 f"{escape(c['detail'])}" for c in result.get("checks", [])]
        lines.append(f"{OK} ready to pack" if result.get("ok") else f"{FAIL} not ready to pack")
        return lines
    if command == "pack" and isinstance(result, dict):
        if not result.get("ok"):
            lines = [_error_line(result)]
        else:
            lines = [f"{OK} packed [b]{escape(str(result.get('input')))}[/] -> "
                     f"[b]{escape(str(result.get('output')))}[/]",
                     f"     {_size(result.get('original_size'))} -> "
                     f"{_size(result.get('packed_size'))}, "
                     f"{int(result.get('elapsed_ms') or 0)} ms, "
                     f"build {escape(str(result.get('build_id', ''))[:16])}"]
        lines += [f"{WARN} {escape(w)}" for w in result.get("warnings", [])]
        lines += [f"note: {escape(n)}" for n in result.get("notes", [])]
        return lines
    if command == "identify" and isinstance(result, list):
        lines = []
        for row in result:
            verdict = row.get("verdict", "?")
            mark = OK if verdict == "lethe" else WARN if verdict == "likely-lethe" else "  -"
            stub = f", stub build {row['stub_build_id'][:16]}" if row.get("stub_build_id") else ""
            lines.append(f"{mark} [b]{escape(str(row.get('file')))}[/]: {escape(verdict)}"
                         f"{escape(stub)} ({escape(str(row.get('reason', '')))})")
        return lines or [f"{FAIL} no result"]
    if command == "audit" and isinstance(result, dict):
        content, metadata = result.get("content", []), result.get("metadata", [])
        public = result.get("public_by_design", [])
        lines = [(f"{FAIL} {len(content)} content leak(s)" if content
                  else f"{OK} no content of the original found in the clear")]
        lines += [f"     {escape(str(item.get('detail', item)))}" for item in content[:10]]
        lines.append(f"     public by design: {len(public)}; metadata copied: {len(metadata)}")
        lines += [f"     {escape(str(item.get('detail', item)))}" for item in metadata]
        return lines
    if command == "report" and isinstance(result, dict):
        candidates = result.get("candidates", [])
        liftable = sum(1 for c in candidates if c.get("liftable"))
        lines = [f"{OK} {liftable} of {len(candidates)} functions can be virtualized"]
        reasons: dict[str, int] = {}
        for c in candidates:
            if not c.get("liftable"):
                reason = str(c.get("rejection_reason") or "unknown").split(":", 1)[0]
                reasons[reason] = reasons.get(reason, 0) + 1
        for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1])[:8]:
            lines.append(f"     {count:5d}  {escape(reason)}")
        return lines
    return [f"exit {code}", escape(json.dumps(result, indent=2)[:4000])]


# --- the app ----------------------------------------------------------------

class LetheApp(App):
    TITLE = "Lethe"
    SUB_TITLE = "build-time protection for x64 Windows programs"
    CSS = """
    #form { width: 52; padding: 0 1; border-right: solid $primary; }
    #form Label { margin-top: 1; color: $text-muted; }
    #buttons { height: auto; margin-top: 1; }
    #buttons Button { margin: 0 1 1 0; min-width: 10; }
    #log { padding: 0 1; }
    """
    # Function keys: ctrl+i and ctrl+j are Tab and Enter in most terminals.
    BINDINGS = [
        Binding("f5", "pack", "Pack"),
        Binding("f2", "doctor", "Doctor"),
        Binding("f3", "identify", "Identify"),
        Binding("f4", "audit", "Audit"),
        Binding("f6", "report", "Report"),
        Binding("f9", "toggle_json", "JSON"),
        Binding("ctrl+l", "clear", "Clear log"),
        Binding("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.show_json = False

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            with VerticalScroll(id="form"):
                yield Label("Program to protect (unmanaged x64 EXE or DLL)")
                yield Input(placeholder=r"C:\path\to\app.exe", id="input")
                yield Label("Output (empty: <input>.packed.exe / .packed.dll)")
                yield Input(id="output")
                yield Label("Stub (empty: the bundled stub)")
                yield Input(id="stub")
                yield Checkbox("v1 release mode", value=True, id="v1")
                yield Checkbox("Process hardening", id="hardening")
                yield Label("More pack flags")
                yield Input(placeholder="--level 9", id="extra")
                yield Label("Original, for audit")
                yield Input(placeholder="the unpacked program", id="original")
                with Horizontal(id="buttons"):
                    yield Button("Pack", variant="primary", id="pack")
                    yield Button("Identify", id="identify")
                    yield Button("Audit", id="audit")
                    yield Button("Report", id="report")
                    yield Button("Doctor", id="doctor")
            with Vertical():
                yield RichLog(id="log", markup=True, wrap=True, highlight=False)
        yield Footer()

    # helpers
    def value(self, widget_id: str) -> str:
        return self.query_one(f"#{widget_id}", Input).value.strip().strip('"')

    def log_lines(self, lines: list[str]) -> None:
        log = self.query_one("#log", RichLog)
        for line in lines:
            log.write(line)

    def on_mount(self) -> None:
        self.query_one("#input", Input).focus()
        self.run_command("doctor", ["doctor"])

    # commands
    def pack_argv(self) -> list[str] | None:
        source = self.value("input")
        if not source:
            self.log_lines([f"{FAIL} name the program to protect first"])
            return None
        argv = ["pack", source]
        if self.value("output"):
            argv.append(self.value("output"))
        if self.value("stub"):
            argv += ["--stub-path", self.value("stub")]
        if self.query_one("#v1", Checkbox).value:
            argv.append("--v1-release")
        if self.query_one("#hardening", Checkbox).value:
            argv.append("--process-hardening")
        try:
            argv += shlex.split(self.value("extra"), posix=False)
        except ValueError as exc:
            self.log_lines([f"{FAIL} cannot read the extra flags: {escape(str(exc))}"])
            return None
        return argv

    def action_pack(self) -> None:
        argv = self.pack_argv()
        if argv:
            self.run_command("pack", argv)

    def action_doctor(self) -> None:
        self.run_command("doctor", ["doctor"])

    def action_identify(self) -> None:
        target = self.value("output") or self.value("input")
        if not target:
            self.log_lines([f"{FAIL} name a file to identify (Output, or Program)"])
            return
        self.run_command("identify", ["identify", target])

    def action_audit(self) -> None:
        original, packed = self.value("original") or self.value("input"), self.value("output")
        stub = self.value("stub") or os.path.join(runner.ROOT, "stub", "prebuilt",
                                                  "lethe_stub_x64.dll")
        if not (original and packed):
            self.log_lines([f"{FAIL} audit needs the original (Program or Original) "
                            "and the packed file (Output)"])
            return
        self.run_command("audit", ["audit", original, packed, "--stub", stub])

    def action_report(self) -> None:
        if not self.value("input"):
            self.log_lines([f"{FAIL} name the program to report on first"])
            return
        self.run_command("report", ["report", self.value("input")])

    def action_toggle_json(self) -> None:
        self.show_json = not self.show_json
        self.log_lines([f"[dim]full JSON {'on' if self.show_json else 'off'}[/]"])

    def action_clear(self) -> None:
        self.query_one("#log", RichLog).clear()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        getattr(self, f"action_{event.button.id}")()

    @work(thread=True, exclusive=True, group="lethe")
    def run_command(self, command: str, argv: list[str]) -> None:
        self.call_from_thread(self.log_lines, [f"[dim]$ lethe.py {escape(' '.join(argv))}[/]"])
        response = runner.run_json(argv)
        lines = summarize(command, response)
        if self.show_json:
            lines.append(escape(json.dumps(response, indent=2)))
        self.call_from_thread(self.log_lines, lines)
        if command == "doctor":
            self.call_from_thread(self.suggest_stub, response)

    def suggest_stub(self, response: dict[str, Any]) -> None:
        """Until the stub is promoted, pre-fill the built stub doctor names."""
        result = response.get("result") or {}
        checks = {c.get("id"): c for c in result.get("checks", [])}
        prebuilt = checks.get("prebuilt_stub", {})
        stub_box = self.query_one("#stub", Input)
        if (prebuilt.get("status") == "warn" and "--stub-path" in prebuilt.get("detail", "")
                and not stub_box.value and os.path.isfile(BUILT_STUB)):
            stub_box.value = BUILT_STUB
            self.log_lines([f"[dim]Stub set to the built stub until promotion: "
                            f"{escape(BUILT_STUB)}[/]"])


def main() -> None:
    LetheApp().run()


if __name__ == "__main__":
    main()
