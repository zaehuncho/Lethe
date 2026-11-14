"""The wrong-guess battery of bounty/audit_bounty.py."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bounty"))
import audit_bounty as ab  # noqa: E402


def test_normal_password_gives_a_full_battery_without_the_real_password():
    battery = ab._wrong_guess_battery(b"Correct-Horse-9", b"FLAG{x}")
    assert len(battery) >= ab.MIN_WRONG_GUESSES
    assert b"Correct-Horse-9" not in battery


def test_battery_has_no_duplicate_guesses():
    for password in (b"_", b"aaaa", b"1234", b"Correct-Horse-9"):
        battery = ab._wrong_guess_battery(password, b"FLAG{x}")
        assert len(battery) == len(set(battery)), password
        assert password not in battery
