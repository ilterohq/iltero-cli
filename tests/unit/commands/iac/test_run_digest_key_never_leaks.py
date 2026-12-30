"""The run's digest key never leaves the process: not in any file under --out, any request the CLI sends, any file it
stores, its output under --format json, or its debug log, whether the stage passes or is refused."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from iltero.cloud.artifacts.aws import AWS_S3
from iltero.cloud.artifacts.protocol import ArtifactFile, Stored
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES
from tests.plan_digests import key_forms
from tests.unit.cloud.conftest import artifact_store
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head, _terms

PRE_DEPLOY = ("--stage", "pre_deploy")


class _Cloud:
    """Keeps every file it is asked to store."""

    def __init__(self) -> None:
        self.stored: list[ArtifactFile] = []

    def store(self, store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        self.stored.extend(files)
        return [Stored.STORED for _ in files]


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run whose server names storage, with debug logging on."""
    monkeypatch.setenv("ILTERO_DEBUG", "1")
    job = Tracked(tmp_path, monkeypatch, capsys)
    terms = _terms(_head(job.project))
    job.serve_terms({**terms, "artifact_store": artifact_store(uri_prefix=f"s3://acme/runs/{terms['run_id']}/")})
    return job


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> _Cloud:
    fake = _Cloud()
    monkeypatch.setattr(AWS_S3, "store", fake.store)
    return fake


def _everything_written(tracked: Tracked, cloud: _Cloud, output: str) -> list[bytes]:
    """Every file under --out, every request body sent, every file stored, and the output."""
    out = tracked.tmp_path / "out"
    return [
        *(path.read_bytes() for path in out.rglob("*") if path.is_file()),
        *(request.content for request in tracked.server.requests),
        *(file.content for file in cloud.stored),
        output.encode(),
    ]


def _leaks(written: list[bytes]) -> list[bytes]:
    return [form for form in key_forms() for data in written if form in data]


def test_a_stage_that_stores_and_uploads_its_record_writes_the_key_nowhere(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked("--store", "--format", "json")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert cloud.stored and tracked.server.requests
    assert _leaks(_everything_written(tracked, cloud, output)) == []


def test_a_refused_stage_writes_the_key_nowhere(tracked: Tracked, cloud: _Cloud) -> None:
    code, output = tracked.tracked("--format", "json")
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy"))
    other = TERRAFORM_FIXTURES / "plan-move.json"
    code, output = tracked.tracked("--format", "json", stage=(*PRE_DEPLOY, "--plan", str(other)))
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert _leaks(_everything_written(tracked, cloud, output)) == []
