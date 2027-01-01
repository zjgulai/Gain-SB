"""Shared pytest fixtures isolating Gain-SB local state per test."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Redirect GAIN_SB_DATA_DIR to a temporary directory for every test."""
    monkeypatch.setenv("GAIN_SB_DATA_DIR", str(tmp_path / "data"))
