"""The CLI holds the job the server verified to the job it runs in, with or without a CI system's attempts."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.models.ci_job import JobKey
from iltero.cloud.runs import job
from iltero.cloud.runs.job import check_job
from iltero.core.ci.github import GitHubActions
from iltero.core.exceptions import SourceNotIdentifiedError
from tests.unit.cloud.conftest import identity_token_with

# A GitHub Actions job: its pipeline run and its attempt.
_GITHUB = {"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "41", "GITHUB_RUN_ATTEMPT": "1"}


@dataclass(frozen=True)
class _Verified:
    """The job the server verified, as the check reads it."""

    key: JobKey

    def job_key(self) -> JobKey:
        return self.key


@dataclass(frozen=True)
class _NoAttempts(GitHubActions):
    """A CI system that gives a re-run job a new run, so it numbers no attempts."""

    name: str = "no_attempts"
    counts_attempts: bool = False

    def attempt(self, environ: object) -> int | None:  # type: ignore[override]
        return None


def _identity() -> JobIdentity:
    return JobIdentity(IdentityToken.from_text(identity_token_with({})), fetched=False, job_id=None)


def _check(environ: dict[str, str], key: JobKey) -> str | None:
    return check_job(environ, _Verified(key), _identity())  # type: ignore[arg-type]


def test_a_ci_system_that_numbers_no_attempts_is_matched_by_its_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(job, "detect_provider", lambda environ: _NoAttempts())
    assert _check(_GITHUB, JobKey("no_attempts", "41", None, None)) is None
    with pytest.raises(SourceNotIdentifiedError, match=r"answered for pipeline run 42, not for this job"):
        _check(_GITHUB, JobKey("no_attempts", "42", None, None))


def test_a_ci_system_that_numbers_attempts_never_matches_a_missing_attempt() -> None:
    without = {key: value for key, value in _GITHUB.items() if key != "GITHUB_RUN_ATTEMPT"}
    for environ, attempt in ((without, None), (_GITHUB, None), (without, 1)):
        with pytest.raises(SourceNotIdentifiedError, match="not for this job"):
            _check(environ, JobKey("github_actions", "41", attempt, None))


def test_a_token_for_another_attempt_is_refused_and_names_the_attempt() -> None:
    with pytest.raises(SourceNotIdentifiedError, match=r"answered for attempt 2 of pipeline run 41"):
        _check(_GITHUB, JobKey("github_actions", "41", 2, None))
    assert _check(_GITHUB, JobKey("github_actions", "41", 1, None)) is None


def test_github_actions_numbers_its_attempts() -> None:
    assert GitHubActions().counts_attempts
