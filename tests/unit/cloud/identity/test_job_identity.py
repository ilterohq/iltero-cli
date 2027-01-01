"""Where the job's identity token comes from: the CI system first, ILTERO_ID_TOKEN otherwise, never an option."""

from __future__ import annotations

from collections.abc import Callable, Mapping

import pytest

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity import job_identity as source_module
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.identity.job_identity import job_identity, runs_audience
from iltero.cloud.identity.protocol import IdTokenSource
from iltero.cloud.identity.registry import ID_TOKEN_SOURCES, PERMISSION_ADVICE
from iltero.core.ci import CI_PROVIDERS
from iltero.core.exceptions import UsageError
from tests.unit.cloud.conftest import JOB_ID, identity_token_with

_API = "https://api.example.test/v1"
_GITHUB_JOB = {"GITHUB_ACTIONS": "true"}


def test_every_source_satisfies_the_interface_and_names_a_ci_system() -> None:
    assert all(isinstance(source, IdTokenSource) for source in ID_TOKEN_SOURCES.values())
    assert all(name == source.name for name, source in ID_TOKEN_SOURCES.items())
    assert all(
        source.permission_advice and source.permission_advice in PERMISSION_ADVICE
        for source in ID_TOKEN_SOURCES.values()
    )
    assert set(ID_TOKEN_SOURCES) <= set(CI_PROVIDERS)


@pytest.mark.parametrize(
    ("api", "audience"),
    [
        ("https://api.iltero.com/v1", "https://api.iltero.com/runs"),
        ("https://iltero.example.test:8443/api/v1", "https://iltero.example.test:8443/runs"),
    ],
)
def test_the_audience_is_the_api_origin_and_runs(api: str, audience: str) -> None:
    assert runs_audience(api) == audience


def test_a_token_in_the_variable_is_used_when_the_ci_system_cannot_be_asked() -> None:
    value = identity_token_with({"check_run_id": int(JOB_ID)})
    identity = job_identity({**_GITHUB_JOB, "ILTERO_ID_TOKEN": value}, _API, sleep=lambda _: None)
    assert identity.token == IdentityToken(value)
    assert identity.job_id is None


def test_a_token_in_the_variable_is_refused_when_the_ci_system_can_be_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    monkeypatch.setattr(GITHUB_ACTIONS, "request", lambda environ, audience, *, sleep: asked.append(audience))
    monkeypatch.setattr(GITHUB_ACTIONS, "available", lambda environ: True)
    value = identity_token_with({"check_run_id": int(JOB_ID)})
    with pytest.raises(UsageError, match="Unset ILTERO_ID_TOKEN"):
        job_identity({**_GITHUB_JOB, "ILTERO_ID_TOKEN": value}, _API, sleep=lambda _: None)
    assert asked == []


def test_an_api_address_with_an_invalid_port_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="port"):
        runs_audience("https://api.example.test:99999/v1")


def test_the_ci_system_is_asked_when_no_variable_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    value = identity_token_with({"check_run_id": int(JOB_ID)})
    asked: list[str] = []

    def request(environ: Mapping[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        asked.append(audience)
        return IdentityToken(value)

    monkeypatch.setattr(source_module.ID_TOKEN_SOURCES["github_actions"], "request", request)
    monkeypatch.setattr(source_module.ID_TOKEN_SOURCES["github_actions"], "available", lambda environ: True)
    identity = job_identity(_GITHUB_JOB, _API, sleep=lambda _: None)
    assert asked == ["https://api.example.test/runs"] and identity.job_id == JOB_ID


@pytest.mark.parametrize("environ", [{}, _GITHUB_JOB], ids=["no ci", "no permission"])
def test_a_job_with_no_way_to_get_a_token_is_refused(environ: dict[str, str]) -> None:
    with pytest.raises(UsageError, match="ILTERO_ID_TOKEN"):
        job_identity(environ, _API, sleep=lambda _: None)
