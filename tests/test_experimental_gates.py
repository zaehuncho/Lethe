"""Fail-closed core gates for runtime paths that are not release-approved.

DLL packing is release-qualified under the v1 profile and needs no
acknowledgment; server-shard packing still does."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from packer import assemble


def test_core_rejects_server_shard_by_default(monkeypatch):
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", raising=False)
    with pytest.raises(assemble.AssembleError, match="server-shard packing is experimental"):
        assemble._require_experimental_runtime_paths(server_shard=True)


def test_core_requires_exact_opt_in_value(monkeypatch):
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "true")
    with pytest.raises(assemble.AssembleError, match="server-shard packing is experimental"):
        assemble._require_experimental_runtime_paths(server_shard=True)

    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", "1")
    assemble._require_experimental_runtime_paths(server_shard=True)


def test_dll_packing_needs_no_acknowledgment(monkeypatch):
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_DLL", raising=False)
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", raising=False)
    assemble._require_experimental_runtime_paths(server_shard=False)


def test_builder_wires_fail_closed_gate_before_stub_loading(monkeypatch, tmp_path):
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", raising=False)
    parsed = SimpleNamespace(image_base=0x140000000, size_of_image=0x2000)
    artifacts = SimpleNamespace(is_dll=False)
    options = SimpleNamespace(server_shard=True)

    with pytest.raises(assemble.AssembleError, match="server-shard packing is experimental"):
        assemble.build_output_pe(
            parsed, artifacts, str(tmp_path / "must-not-exist.exe"), options=options)

    assert not (tmp_path / "must-not-exist.exe").exists()
