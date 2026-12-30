"""The image deployment in a linked project that the tracked pre-deploy tests start from."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.commands.image.test_image_deploy_tracked import Deployment


@pytest.fixture
def deployment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Deployment:
    return Deployment(tmp_path, monkeypatch, capsys)
