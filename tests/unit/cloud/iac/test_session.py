"""The run ``iac check`` works in: the server's in a linked project, otherwise its own.

What it asks the server for, what it refuses, and what it keeps.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run.apply_job import ApplyJobPaths
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.local_check import LOCAL_CHECK, PULL_REQUEST_PREVIEW
from iltero.assurance.run.origin import ServedEnvironment
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.iac import session
from iltero.cloud.iac.session import run_session
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.models.runs import RunTermsResponse
from iltero.cloud.session import served_change_run
from iltero.cloud.transport import Transport
from iltero.cloud.transport_errors import NotStoredError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError, SourceNotIdentifiedError, UsageError
from tests.conftest import TERRAFORM
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.signing_keys_server import KeysServer, keys_answer
from tests.unit.cloud.conftest import (
    API_URL,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    STACK_ID,
    Server,
    artifact_store,
    identity_token_with,
    json_response,
    run_terms,
    runner_issues,
    served_exceptions_for,
)
from tests.unit.cloud.signing import (
    DESCRIPTOR,
    MAPPING_DESCRIPTOR,
    pinned_mapping,
    pinned_terms,
    trusted_keys,
)

_TOKENS = ("POST", "/v1/runs/tokens")
# The project's link to a server, as its configuration's ``platform`` section gives it.
_LINK = PlatformConfig.model_validate(
    {
        "api_url": "https://api.example.test/v1",
        "organization_id": "0f6e4c3a-1b2c-4d5e-8f90-abcdef123456",
        "stack_id": STACK_ID,
    }
)
_BUNDLE = ("GET", "/v1/assurance/bundle")
_MAPPING = ("GET", "/v1/assurance/scanner/check/mapping")


def _serve(monkeypatch: pytest.MonkeyPatch, terms: dict[str, Any]) -> Server:
    """A server that answers the job's token request with ``terms`` and a run token, and serves the bundle."""
    credentials = {
        **terms,
        "opened": True,
        "run_token": RUN_TOKEN_VALUE,
        "run_digest_key": RUN_DIGEST_KEY_VALUE,
        "units_without_applied_identities": [],
        "current_units_known_from": None,
        "served_exceptions": served_exceptions_for(terms),
    }
    server = Server(
        {
            _TOKENS: lambda request: json_response(200, credentials),
            _BUNDLE: lambda request: json_response(200, DESCRIPTOR.model_dump(mode="json", by_alias=True)),
            _MAPPING: lambda request: json_response(200, MAPPING_DESCRIPTOR.model_dump(mode="json", by_alias=True)),
        }
    )

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return server.transport()

    monkeypatch.setattr(session, "Transport", transport)
    trust_keys(monkeypatch, trusted_keys())
    return server


def _terms() -> dict[str, Any]:
    terms: dict[str, Any] = pinned_terms().model_dump(mode="json", by_alias=True)
    return terms


_ISSUED = identity_token_with({"check_run_id": int(JOB_ID)})


@pytest.fixture(autouse=True)
def _runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner issues the job an identity token naming the job, unless a test changes it."""
    _issue(monkeypatch, {"check_run_id": int(JOB_ID)})


def _issue(monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any]) -> None:
    value = identity_token_with(claims)
    monkeypatch.setattr(GITHUB_ACTIONS, "request", lambda environ, audience, *, sleep: IdentityToken(value))


def _job(terms: dict[str, Any]) -> dict[str, str]:
    """The environment of the job the server verified in ``terms``, with the permission to ask for its token."""
    verified = terms["ci_identity"]
    return {
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.example.test/_apis/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "r" * 12 + "." + "q" * 30,
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": verified["ci_run_id"],
        "GITHUB_RUN_ATTEMPT": verified["ci_run_attempt"],
    }


def _session(
    environ: dict[str, str],
    stage: Stage = Stage.PLAN,
    *,
    link: PlatformConfig | None = _LINK,
    environment: str | None = "production",
    refused: dict[str, object] | None = None,
    local: bool = False,
    upload: bool = True,
    store: bool = False,
    unit: str = "root",
) -> session.Session:
    return run_session(
        environ,
        stage=stage,
        # The plan stage reads nothing from the server's reply, so it never reads a record here.
        layout=OutLayout(Path("out"), unit),
        link=link,
        environment=environment,
        api_url=API_URL,
        refused=refused or {},
        advisory=False,
        local=local,
        upload=upload,
        store=store,
        apply_job=ApplyJobPaths(TERRAFORM, None, None, None),
        signing_keys_source=signing_keys_source(),
    )


def test_the_job_asks_for_its_own_stage_token_with_its_identity_token(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    environ = _job(terms)
    link = _session(environ).require_server()
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS, _BUNDLE]
    assert server.requests[0].headers["Authorization"] == f"Bearer {_ISSUED}"
    assert server.requests[1].headers["Authorization"] == f"Bearer {RUN_TOKEN_VALUE}"
    assert link.token.reveal() == RUN_TOKEN_VALUE
    assert (link.run_id, link.opened) == (RUN_ID, True)


def test_the_token_request_names_the_project_s_stack_the_environment_the_unit_and_the_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The server binds each run token to one unit, so a stack with several units asks for one token per unit."""
    terms = _terms()
    server = _serve(monkeypatch, terms)
    _session(_job(terms), unit="network")
    sent = json.loads(server.requests[0].content)
    assert sent == {"stack_id": STACK_ID, "environment_key": "production", "unit": "network", "stage": "plan"}


def test_a_stage_that_joined_a_run_another_job_opened_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    server.routes[_TOKENS] = lambda request: json_response(
        200,
        {
            **terms,
            "opened": False,
            "run_token": RUN_TOKEN_VALUE,
            "run_digest_key": RUN_DIGEST_KEY_VALUE,
            "units_without_applied_identities": [],
            "current_units_known_from": None,
            "served_exceptions": served_exceptions_for(terms),
        },
    )
    assert _session(_job(terms)).require_server().opened is False


def test_an_answer_for_another_environment_is_refused_before_the_bundle_is_fetched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        _session(_job(terms), environment="staging")
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS]


class TestUnlinked:
    def test_a_project_without_a_link_runs_its_own_run_with_no_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        server = _serve(monkeypatch, _terms())
        current = _session(_job(_terms()), link=None, environment=None, upload=False)
        assert (current.server, current.warning) == (None, None)
        assert server.requests == []

    def test_local_in_a_project_without_a_link_is_accepted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``--local`` has nothing to refuse there: such a project never runs a check in a tracked run."""
        server = _serve(monkeypatch, _terms())
        current = _session({}, link=None, environment=None, local=True, upload=False)
        assert (current.server, current.warning) == (None, None)
        assert server.requests == []


def test_a_plan_stage_in_a_run_the_server_opens_is_refused_without_an_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusal comes before the job's identity token is sent, so no run is opened."""
    server = _serve(monkeypatch, _terms())
    with pytest.raises(UsageError, match="Add --upload"):
        _session(_job(_terms()), upload=False)
    assert server.requests == []


class TestLinkedOutsideCi:
    def test_a_linked_project_outside_ci_is_refused_and_told_about_local(self, monkeypatch: pytest.MonkeyPatch) -> None:
        server = _serve(monkeypatch, _terms())
        with pytest.raises(UsageError, match="add --local"):
            _session({}, upload=False)
        assert server.requests == []

    def test_a_local_plan_check_runs_its_own_run_with_a_warning_and_no_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _serve(monkeypatch, _terms())
        current = _session({}, environment=None, local=True, upload=False)
        assert (current.server, current.warning) == (None, LOCAL_CHECK)
        assert server.requests == []

    def test_local_in_ci_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        server = _serve(monkeypatch, _terms())
        with pytest.raises(UsageError, match="A pull request did not start this job"):
            _session(_job(_terms()), local=True, upload=False)
        assert server.requests == []

    def test_local_in_a_ci_job_a_pull_request_started_is_a_preview(self, monkeypatch: pytest.MonkeyPatch) -> None:
        server = _serve(monkeypatch, _terms())
        environ = _job(_terms()) | {"GITHUB_EVENT_NAME": "pull_request"}
        current = _session(environ, environment=None, local=True, upload=False)
        assert (current.server, current.warning) == (None, PULL_REQUEST_PREVIEW)
        assert server.requests == []

    def test_local_under_a_ci_system_the_cli_cannot_name_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        with pytest.raises(UsageError, match="cannot name this CI system"):
            _session({"CI": "true"}, local=True, upload=False)

    def test_local_with_an_upload_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        with pytest.raises(UsageError, match="A --local check has no such run"):
            _session({}, local=True, upload=True)

    def test_local_with_a_store_is_refused(self) -> None:
        with pytest.raises(UsageError, match="--store keeps a record in the storage"):
            _session({}, local=True, upload=False, store=True)

    def test_a_local_pre_deploy_stage_is_refused(self) -> None:
        with pytest.raises(UsageError, match="pre-deploy stage reads the server's reply"):
            _session({}, Stage.PRE_DEPLOY, local=True, upload=False)

    @pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
    def test_a_local_check_of_a_deployment_is_refused(self, stage: Stage) -> None:
        with pytest.raises(UsageError, match="--local checks a plan only"):
            _session({}, stage, local=True, upload=False)


class TestLinkedInCi:
    def test_an_option_the_server_s_run_settings_decide_is_refused_before_any_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _serve(monkeypatch, _terms())
        with pytest.raises(UsageError, match="does not accept --assertions"):
            _session(_job(_terms()), refused={"--assertions": Path("assertions"), "--advisory": False})
        assert server.requests == []

    def test_a_check_without_an_environment_is_refused_before_any_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _serve(monkeypatch, _terms())
        with pytest.raises(UsageError, match="--environment"):
            _session(_job(_terms()), environment=None)
        assert server.requests == []


def test_the_stage_gets_what_the_server_fixed_for_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    _serve(monkeypatch, terms)
    current = _session(_job(terms))
    served = current.origin.terms.served
    assert served is not None
    pins = terms["run_settings"]
    expected = ServedEnvironment(pins["environment_key"], pins["policy"]["is_production"], ())
    assert (served.environment, served.commit) == (expected, terms["ci_identity"]["commit"])
    assert served.advisory is (pins["policy"]["enforcement_mode"] == "advisory")
    # The plan stage reads nothing from the server's reply, so its upload names no reply.
    assert current.require_server().reply_digest is None


def test_the_server_link_holds_the_run_s_artifact_store(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = {**_terms(), "artifact_store": artifact_store()}
    _serve(monkeypatch, terms)
    store = _session(_job(terms)).require_server().artifact_store
    assert store is not None and store.uri_prefix == artifact_store()["uri_prefix"]


def test_the_upload_takes_the_attempt_the_server_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    terms["ci_identity"]["ci_run_attempt"] = "2"
    _serve(monkeypatch, terms)
    assert _session(_job(terms)).require_server().attempt == 2


def test_a_token_issued_to_another_job_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    _serve(monkeypatch, terms)
    _issue(monkeypatch, {"check_run_id": 7})
    with pytest.raises(SourceNotIdentifiedError, match="answered for job"):
        _session(_job(terms))


def test_a_token_that_names_no_job_is_told_what_was_not_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    _serve(monkeypatch, terms)
    _issue(monkeypatch, {})
    warning = _session(_job(terms)).warning
    assert warning is not None and "only the pipeline run and attempt were checked" in warning


def test_a_server_that_names_no_job_is_checked_by_run_and_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    terms["ci_identity"]["ci_job_id"] = None
    _serve(monkeypatch, terms)
    current = _session(_job(terms))
    assert current.warning is None


def test_a_job_without_an_identity_token_is_refused_before_any_request(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    environ = _job(terms)
    del environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    with pytest.raises(UsageError, match="id-token: write"):
        _session(environ)
    assert server.requests == []


def test_the_stage_token_is_asked_again_with_a_new_identity_token_when_asked_to_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("iltero.cloud.status_answers.random.uniform", lambda low, high: 0.0)
    terms = _terms()
    server = _serve(monkeypatch, terms)
    answers = iter([json_response(429, {}, {"Retry-After": "0"})])
    served = server.routes[_TOKENS]
    server.routes[_TOKENS] = lambda request: next(answers, None) or served(request)
    issued: list[str] = []

    def request(environ: object, audience: str, *, sleep: object) -> IdentityToken:
        issued.append(identity_token_with({"check_run_id": int(JOB_ID), "n": len(issued)}))
        return IdentityToken(issued[-1])

    monkeypatch.setattr(GITHUB_ACTIONS, "request", request)
    _session(_job(terms))
    tokens = [r.headers["Authorization"] for r in server.requests if (r.method, r.url.path) == _TOKENS]
    assert tokens == [f"Bearer {value}" for value in issued] and len(set(tokens)) == 2


def test_the_settings_of_a_build_run_are_never_read_as_a_change_run_s() -> None:
    terms = run_terms()
    settings = terms["run_settings"]
    settings.update(
        type="build",
        stack_id=None,
        scanner_pin_digest=None,
        environment_key=None,
        application_key="api",
        expected_stages=["plan"],
        scanner_check_mapping=None,
        checks_enforced_in_advisory_mode=[],
        exceptions_approved_by_the_run_starter=None,
        change_author_approvals=None,
    )
    settings["policy"]["is_production"] = None
    with pytest.raises(IntegrityError, match="settings of a build run"):
        served_change_run(RunTermsResponse.model_validate(terms), scans_read_by=IAC_CHANGE, scanner_check_mapping=None)


def _requiring_checkov(**mapping: str) -> dict[str, Any]:
    """Terms of a run that requires Checkov and pins the served test mapping, with ``mapping`` changed."""
    terms = _terms()
    terms["run_settings"]["scanner_requirements"] = [{"any_of": ["checkov"]}]
    terms["run_settings"]["scanner_check_mapping"] = pinned_mapping(MAPPING_DESCRIPTOR) | mapping
    return terms


def test_a_plan_stage_that_runs_scanners_gets_the_mapping_the_run_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _requiring_checkov()
    server = _serve(monkeypatch, terms)
    served = _session(_job(terms)).origin.terms.served
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS, _BUNDLE, _MAPPING]
    assert server.requests[2].headers["Authorization"] == f"Bearer {RUN_TOKEN_VALUE}"
    assert served is not None and served.scanner_check_mapping is not None
    assert served.scanner_check_mapping.digest == MAPPING_DESCRIPTOR.digest


def test_a_plan_stage_that_runs_no_scanner_never_asks_for_the_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    served = _session(_job(terms)).origin.terms.served
    assert _MAPPING not in [(r.method, r.url.path) for r in server.requests]
    assert served is not None and served.scanner_check_mapping is None


def test_a_served_mapping_other_than_the_pinned_one_stops_the_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _requiring_checkov(digest="sha256:" + "0" * 64)
    _serve(monkeypatch, terms)
    with pytest.raises(IntegrityError, match="other than the one the run settings name"):
        _session(_job(terms))


def test_a_file_with_no_key_that_verifies_bundles_stops_before_anything_is_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    trust_keys(monkeypatch, {})
    asked = runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
    with pytest.raises(InvalidInputError, match="lists no key that can verify assertion bundles"):
        _session(_job(terms))
    assert (asked, server.requests) == ([], [])


def test_a_failed_download_of_the_keys_stops_before_the_token_is_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    terms = _terms()
    server = _serve(monkeypatch, terms)
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
    asked = runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
    KeysServer(monkeypatch, keys_answer(b"{}", 404))
    with pytest.raises(NotStoredError, match="publishes no signing keys file"):
        _session(_job(terms))
    assert (asked, server.requests) == ([], [])


def test_a_bundle_signed_by_a_key_the_file_does_not_list_is_an_integrity_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    terms = _terms()
    _serve(monkeypatch, terms)
    trust_keys(monkeypatch, {"another-key": trusted_keys()[DESCRIPTOR.key_id]})
    with pytest.raises(IntegrityError, match="does not list. The project is linked to"):
        _session(_job(terms))
