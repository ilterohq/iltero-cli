"""Fixtures the command tests share."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import git_project
from tests.unit.cloud.conftest import JOB_ID, run_answer, runner_issues


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A GitHub Actions job in a linked project, with an output file, the server's address and an identity token."""
    for name in (
        "GITHUB_ACTIONS",
        "GITHUB_OUTPUT",
        "ILTERO_API_URL",
        "ILTERO_ID_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    output = tmp_path / "github_output"
    output.touch(mode=0o600)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    verified = run_answer()["ci_identity"]
    monkeypatch.setenv("GITHUB_RUN_ID", verified["ci_run_id"])
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", verified["ci_run_attempt"])
    monkeypatch.setenv("ILTERO_API_URL", "https://api.example.test/v1")
    runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
    monkeypatch.chdir(git_project(tmp_path / "project", linked=True))
    return output
