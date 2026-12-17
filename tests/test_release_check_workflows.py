"""tools/release_check.py's workflow policy (red-team R3-CI-6).

The check is line-based, so it accepts one canonical spelling of an action
reference and rejects every other one, including spellings YAML would accept.
"""
from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import release_check  # noqa: E402

SHA = "de0fac2e4500dabe0009e67214ff5f5447ce83dd"
HEADER = "name: t\non: [push]\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: windows-latest\n    steps:\n"


def _errors(tmp_path, monkeypatch, body: str, composite: str | None = None) -> list[str]:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "w.yml").write_text(HEADER + body, encoding="utf-8")
    if composite is not None:
        action = tmp_path / ".github" / "actions" / "local"
        action.mkdir(parents=True)
        (action / "action.yml").write_text(composite, encoding="utf-8")
    monkeypatch.setattr(release_check, "ROOT", tmp_path)
    errors: list[str] = []
    release_check._check_workflow_pins(errors)
    return errors


def test_the_repository_workflows_pass():
    errors: list[str] = []
    release_check._check_workflow_pins(errors)
    assert errors == []


@pytest.mark.parametrize("body", [
    f"      - uses: actions/checkout@{SHA}\n",
    f"      - uses: actions/checkout@{SHA} # v6.0.2\n",
    f"      - name: x\n        uses: actions/checkout@{SHA}\n",
    "      - uses: ./.github/actions/local\n",
])
def test_canonical_pins_pass(tmp_path, monkeypatch, body):
    assert _errors(tmp_path, monkeypatch, body) == []


@pytest.mark.parametrize("body", [
    "      - uses: actions/checkout@v4\n",
    '      - "uses": actions/checkout@v4\n',
    "      - 'uses': actions/checkout@v4\n",
    "      - uses: >-\n          actions/checkout@v4\n",
    "      - uses: |-\n          actions/checkout@v4\n",
    "      - uses:\n          actions/checkout@v4\n",
    "      - name: &ck actions/checkout@v4\n        run: echo\n      - uses: *ck\n",
    "      - uses: docker://alpine:latest\n",
    "      - {name: x, uses: actions/checkout@v4}\n",
    f'      - {{name: x, uses: actions/checkout@{SHA}}}\n',
])
def test_every_other_spelling_is_rejected(tmp_path, monkeypatch, body):
    assert _errors(tmp_path, monkeypatch, body)


def test_composite_actions_are_checked(tmp_path, monkeypatch):
    composite = textwrap.dedent("""\
        name: local
        runs:
          using: composite
          steps:
            - uses: actions/checkout@v4
        """)
    errors = _errors(tmp_path, monkeypatch, "      - uses: ./.github/actions/local\n", composite)
    assert any("actions/local/action.yml" in e.replace("\\", "/") for e in errors)


@pytest.mark.parametrize("snippet, why", [
    ("on:\n  pull_request_target:\n", "pull_request_target"),
    ("on: workflow_run\n", "workflow_run"),
    ("on: issue_comment\n", "comment triggers"),
    ("permissions: write-all\n", "write-all"),
    ("    runs-on: [self-hosted, lethe-release]\n", "self-hosted"),
])
def test_dangerous_triggers_and_runners_are_rejected(tmp_path, monkeypatch, snippet, why):
    errors = _errors(tmp_path, monkeypatch, f"      - uses: actions/checkout@{SHA}\n" + snippet)
    assert any(why in e for e in errors)


@pytest.mark.parametrize("body", [
    "      - run: echo ${{ github.head_ref }}\n",
    "      - run: |\n          echo hi\n          git checkout ${{ inputs.ref }}\n",
    "      - name: x\n        run: >-\n          echo\n          ${{ github.event.pull_request.title }}\n",
])
def test_expressions_inside_run_scripts_are_rejected(tmp_path, monkeypatch, body):
    errors = _errors(tmp_path, monkeypatch, body)
    assert any("inside a run script" in e for e in errors)


def test_expressions_outside_run_scripts_are_allowed(tmp_path, monkeypatch):
    body = ("      - name: x\n        env:\n          REF: ${{ inputs.ref }}\n"
            "        run: |\n          echo $env:REF\n"
            "      - uses: actions/checkout@" + SHA + "\n        with:\n          ref: ${{ inputs.ref }}\n")
    assert _errors(tmp_path, monkeypatch, body) == []


def test_release_candidate_validates_inputs_and_requires_main():
    text = (ROOT / ".github" / "workflows" / "release-candidate.yml").read_text(encoding="utf-8")
    validate = text.index("name: Validate inputs")
    checkout = text.index("uses: actions/checkout@")
    on_main = text.index("git merge-base --is-ancestor HEAD origin/main")
    install = text.index("name: Install locked environment")
    assert validate < checkout < on_main < install
    assert "environment: release" in text
