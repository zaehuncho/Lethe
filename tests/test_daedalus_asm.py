"""Fail-closed behavior of the Daedalus .vasm assembler.

An immediate that does not fit its encoded width must be an error, not a
silent truncation, and an unknown name must report its line number.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daedalus"))
import daedalus_asm  # noqa: E402


def _asm(body: str) -> bytes:
    return daedalus_asm.assemble(".code\n" + body + "\nhalt\n")


@pytest.mark.parametrize("value", ["0", "127", "128", "255", "-1", "-128"])
def test_imm8_values_that_fit_are_accepted(value):
    assert _asm(f"push_imm8 {value}")


@pytest.mark.parametrize("value", ["256", "300", "-129"])
def test_imm8_values_that_do_not_fit_are_rejected(value):
    with pytest.raises(SyntaxError, match="does not fit in 8 bits"):
        _asm(f"push_imm8 {value}")


def test_rejection_reports_the_source_line():
    with pytest.raises(SyntaxError, match=r"line 2: push_imm8 value 300"):
        _asm("push_imm8 300")


def test_unknown_name_reports_line_not_bare_valueerror():
    with pytest.raises(SyntaxError, match=r"line 2: unknown constant or invalid integer"):
        _asm("push_imm8 NO_SUCH_NAME")
