"""A corrupt user presets file must be preserved, not silently overwritten."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "gui"))

pytest.importorskip("PySide6.QtCore")
import venice_backend as vb  # noqa: E402


def test_corrupt_presets_are_moved_aside_not_overwritten(tmp_path, monkeypatch):
    path = tmp_path / "presets.json"
    path.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(vb, "_presets_path", lambda: str(path))

    assert vb._load_user_presets() == {}
    assert not path.exists(), "the unreadable file must not stay where a save would overwrite it"
    backups = list(tmp_path.glob("presets.json.unreadable-*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == "{not json"


def test_missing_presets_file_is_empty_without_a_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(vb, "_presets_path", lambda: str(tmp_path / "absent.json"))
    assert vb._load_user_presets() == {}
    assert list(tmp_path.glob("*.unreadable-*")) == []
