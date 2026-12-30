"""The tracked run that the pre-deploy tests of ``iac check`` start from."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.core.exit_codes import ExitCode
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head, _terms


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run whose plan stage has run, and whose server now answers with the pre-deploy terms."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    code, output = job.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    job.serve_terms(_terms(_head(job.project), stage="pre_deploy"))
    return job
