"""PackWorker must never let two batch inputs write the same output file."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "gui"))

pytest.importorskip("PySide6.QtCore")
import app as gui_app  # noqa: E402
import packer.orchestrator as orchestrator  # noqa: E402


def _opts(out_dir):
    return dict(anti_debug=False, memory_guard=False, process_hardening=False,
                level=9, out_dir=str(out_dir))


def test_same_file_name_in_one_batch_is_not_overwritten(tmp_path, monkeypatch):
    written = []

    def fake_pack(input_path, options, progress=None):
        written.append(options.output_path)
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    a, b, out = tmp_path / "a", tmp_path / "b", tmp_path / "out"
    for d in (a, b, out):
        d.mkdir()
    (a / "app.exe").write_bytes(b"first")
    (b / "app.exe").write_bytes(b"second")

    errors, finished = [], []
    worker = gui_app.PackWorker(
        [(0, str(a / "app.exe")), (1, str(b / "app.exe"))], _opts(out))
    worker.fileError.connect(lambda row, msg: errors.append((row, msg)))
    worker.fileFinished.connect(lambda row, res: finished.append(row))
    worker.run()

    assert len(written) == 1, "the second input must not be packed onto the first output"
    assert finished == [0]
    assert [row for row, _ in errors] == [1]
    assert "already produced by another file in this batch" in errors[0][1]


def test_distinct_names_all_pack(tmp_path, monkeypatch):
    written = []
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda p, o, progress=None: written.append(o.output_path)
                        or SimpleNamespace(ok=True))
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir()
    out.mkdir()
    jobs = []
    for i, name in enumerate(("one.exe", "two.exe")):
        (src / name).write_bytes(b"x")
        jobs.append((i, str(src / name)))
    worker = gui_app.PackWorker(jobs, _opts(out))
    worker.run()
    assert len(written) == 2 and len(set(written)) == 2
