"""The run a runtime check works in: what the CLI asks the server for, what it accepts and what it refuses."""

from __future__ import annotations

import itertools
import json
import logging
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.iac import applied_identities as limits

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.iac import runtime_session
from iltero.cloud.iac.runtime_session import (
    RuntimeRun,
    ask_for_unit_token,
    open_runtime_run,
)
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.transport import Transport
from iltero.cloud.transport_errors import NotStoredError, RefusedError, ServerDefectError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError, SourceNotIdentifiedError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.cloud.conftest import (
    API_URL,
    IDENTITY_TOKEN_VALUE,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    STACK_ID,
    Answer,
    Server,
    identity_token_with,
    json_response,
    raw_response,
)
from tests.unit.cloud.runtime_answers import entry, identities_bytes, identities_document, runtime_terms
from tests.unit.cloud.signing import DESCRIPTOR, MAPPING_DESCRIPTOR, trusted_keys

_TOKENS = ("POST", "/v1/runs/tokens")
_BUNDLE = ("GET", "/v1/assurance/bundle")
_MAPPING = ("GET", "/v1/assurance/scanner/check/mapping")
_IDENTITIES = ("GET", "/v1/assurance/runtime/identities")
_LINK = PlatformConfig.model_validate(
    {"api_url": API_URL, "organization_id": "0f6e4c3a-1b2c-4d5e-8f90-abcdef123456", "stack_id": STACK_ID}
)
_DOCUMENTS = {unit: identities_bytes(unit) for unit in ("network", "payments")}
# A resource the documents name, which no message may repeat.
_A_RESOURCE = "aws_db_instance.payments"
_OTHER_KEY = "irk" + "_" + "L" * 42 + "A"
# The run token of each further answer. The server never gives one twice.
_NEXT_TOKEN_VALUE = "irt" + "_" + "S" * 43
# An account number, built from parts, and an address the server withheld. Neither may show.
_ACCOUNT = "0" * 11 + "1"
_WITHHELD = "aws_db_instance.withheld"
_UNITS_RECORD = "sha256:" + "a" * 64


def _terms(**settings: Any) -> dict[str, Any]:
    return runtime_terms(*(entry(unit, served) for unit, served in _DOCUMENTS.items()), **settings)


# A well-formed change run of the same stack and environment, which a runtime check never asks for.
_WELL_FORMED_CHANGE = _terms(
    type="change",
    expected_stages=["plan", "pre_deploy", "post_deploy", "post_verify"],
    scanner_pin_digest="sha256:" + "1" * 64,
    checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
    exceptions_approved_by_the_run_starter="recorded",
    change_author_approvals="not_counted",
    applied_identities=[],
)


def _token_answer(terms: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        **terms,
        "opened": True,
        "run_token": RUN_TOKEN_VALUE,
        "run_digest_key": RUN_DIGEST_KEY_VALUE,
        "served_exceptions": None,
        "units_without_applied_identities": [],
        "current_units_known_from": "applied_documents_only"
        if terms["run_settings"]["type"] == "runtime_check"
        else None,
        **changes,
    }


def _raw(data: bytes, content_type: str = "application/json") -> httpx.Response:
    return raw_response(200, data, {"Content-Type": content_type})


def _serve(
    monkeypatch: pytest.MonkeyPatch,
    terms: dict[str, Any] | None = None,
    documents: dict[str, bytes] | None = None,
    identities: Answer | None = None,
) -> Server:
    """A server that answers the token request with ``terms``, and serves the bundle, the mapping and ``documents``."""
    answer = _token_answer(_terms() if terms is None else terms)
    tokens = itertools.chain([RUN_TOKEN_VALUE], itertools.repeat(_NEXT_TOKEN_VALUE))
    served = _DOCUMENTS if documents is None else documents
    server = Server(
        {
            _TOKENS: lambda request: json_response(200, {**answer, "run_token": next(tokens)}),
            _BUNDLE: lambda request: json_response(200, DESCRIPTOR.model_dump(mode="json", by_alias=True)),
            _MAPPING: lambda request: json_response(200, MAPPING_DESCRIPTOR.model_dump(mode="json", by_alias=True)),
            _IDENTITIES: identities or (lambda request: _raw(served[request.url.params["unit"]])),
        }
    )

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return server.transport()

    monkeypatch.setattr(runtime_session, "Transport", transport)
    trust_keys(monkeypatch, trusted_keys())
    return server


@pytest.fixture(autouse=True)
def _runner(monkeypatch: pytest.MonkeyPatch) -> None:
    value = identity_token_with({"check_run_id": int(JOB_ID)})
    monkeypatch.setattr(GITHUB_ACTIONS, "request", lambda environ, audience, *, sleep: IdentityToken(value))


def _job() -> dict[str, str]:
    return {
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.example.test/_apis/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "r" * 12 + "." + "q" * 30,
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": "9876543",
        "GITHUB_RUN_ATTEMPT": "1",
    }


def _open(environ: dict[str, str] | None = None, unit: str = "network") -> RuntimeRun:
    return open_runtime_run(
        _job() if environ is None else environ,
        link=_LINK,
        environment="production",
        unit=unit,
        api_url=API_URL,
        signing_keys_source=signing_keys_source(),
    )


def test_the_run_is_opened_with_the_unit_s_token_and_everything_it_serves_is_read_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _serve(monkeypatch)
    run = _open()
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS, _BUNDLE, _MAPPING, _IDENTITIES, _IDENTITIES]
    assert json.loads(server.requests[0].content) == {
        "stack_id": STACK_ID,
        "environment_key": "production",
        "unit": "network",
        "stage": "runtime",
    }
    assert [r.url.params["unit"] for r in server.requests[3:]] == ["network", "payments"]
    assert all(r.headers["Authorization"] == f"Bearer {RUN_TOKEN_VALUE}" for r in server.requests[1:])
    assert (run.first_unit_token.answer.run_id, run.first_unit_token.unit, run.first_unit_token.warning) == (
        RUN_ID,
        "network",
        None,
    )
    assert run.applied_identities == {digest(served): served for served in _DOCUMENTS.values()}


def test_each_token_remembers_when_it_was_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch)
    ticks = itertools.count(50)
    monkeypatch.setattr(runtime_session, "monotonic", lambda: next(ticks))
    run = _open()
    assert (run.first_unit_token.asked_at, ask_for_unit_token(_job(), run, "payments").asked_at) == (50, 51)


def test_a_runtime_check_outside_ci_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _serve(monkeypatch)
    with pytest.raises(UsageError, match="runs in CI"):
        _open({})
    assert server.requests == []


@pytest.mark.parametrize(
    ("status", "error"),
    [(400, ServerDefectError), (401, RefusedError), (429, NotStoredError), (503, NotStoredError)],
)
def test_a_refused_token_request_is_an_error(
    monkeypatch: pytest.MonkeyPatch, status: int, error: type[Exception]
) -> None:
    server = _serve(monkeypatch)
    server.routes[_TOKENS] = lambda request: json_response(status, {"message": "no"})
    with pytest.raises(error):
        _open()


def test_a_reached_limit_opens_no_run(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _serve(monkeypatch)
    limit = {"apiVersion": "iltero.com/v1", "kind": "RunLimitReached", "limit": "runtime_checks", "resets_at": None}
    server.routes[_TOKENS] = lambda request: json_response(402, limit)
    with pytest.raises(NotStoredError, match="limit on runtime checks"):
        _open()


@pytest.mark.parametrize(
    ("terms", "error"),
    [
        (_terms() | {"stage": "plan"}, IntegrityError),
        (_terms(type="change", expected_stages=["plan", "pre_deploy", "post_deploy"]), ServerDefectError),
        (_WELL_FORMED_CHANGE, IntegrityError),
        (_terms(stack_id="11111111-1111-4111-8111-11111111111a"), IntegrityError),
        (_terms(environment_key="staging"), IntegrityError),
    ],
    ids=["another stage", "a malformed change", "a change run", "another stack", "another environment"],
)
def test_an_answer_that_is_not_the_one_asked_for_is_refused_before_anything_is_read(
    monkeypatch: pytest.MonkeyPatch, terms: dict[str, Any], error: type[Exception]
) -> None:
    server = _serve(monkeypatch, terms)
    with pytest.raises(error):
        _open()
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS]


def test_an_answer_for_another_job_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch)
    with pytest.raises(SourceNotIdentifiedError):
        _open({**_job(), "GITHUB_RUN_ID": "1"})


@pytest.mark.parametrize("status", [401, 404, 429, 503])
def test_a_document_the_server_does_not_give_stops_the_check(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    _serve(monkeypatch, identities=lambda request: json_response(status, {"message": "Not found"}))
    with pytest.raises(NotStoredError) as caught:
        _open()
    assert caught.value.code is ExitCode.RECORD_NOT_SAVED


def test_a_missing_document_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch, identities=lambda request: json_response(404, {"message": "Not found"}))
    with pytest.raises(NotStoredError, match="no applied identities document for unit network, although"):
        _open()


def _fault(
    monkeypatch: pytest.MonkeyPatch,
    served: bytes,
    *,
    named: bytes | None = None,
    content_type: str = "application/json",
) -> None:
    """Open a run whose one document is ``served``, named in the settings by the digest of ``named``."""
    _serve(
        monkeypatch,
        runtime_terms(entry("network", served if named is None else named)),
        identities=lambda request: _raw(served, content_type),
    )
    _open()


def test_a_document_that_does_not_match_its_digest_is_an_integrity_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(IntegrityError, match="unit network does not have the digest") as caught:
        _fault(monkeypatch, identities_bytes("network"), named=identities_bytes("payments"))
    assert caught.value.code is ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize(
    "served",
    [
        b"not json",
        b'{"unit":"network","unit":"network"}',
        json.dumps(identities_document("network"), indent=1).encode(),
        identities_bytes("network", kind="UnresolvedResources"),
        identities_bytes("network", extra=_A_RESOURCE),
    ],
    ids=["not JSON", "a key twice", "not canonical", "another kind", "an unknown member"],
)
def test_a_document_that_cannot_be_used_is_refused_without_repeating_it(
    monkeypatch: pytest.MonkeyPatch, served: bytes
) -> None:
    with pytest.raises(InvalidInputError, match="unit network") as caught:
        _fault(monkeypatch, served)
    assert _A_RESOURCE not in caught.value.message


def test_a_document_of_another_unit_is_an_integrity_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(IntegrityError, match="unit network is a document of another unit"):
        _fault(monkeypatch, identities_bytes("payments"))


def test_a_document_served_as_something_else_than_json_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ServerDefectError, match="not JSON"):
        _fault(monkeypatch, identities_bytes("network"), content_type="text/html")


def test_a_document_larger_than_one_may_be_is_not_read_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    served = b"x" * (40 * 1024 * 1024 + 1)
    with pytest.raises(ServerDefectError, match="larger than"):
        _fault(monkeypatch, served)


@pytest.mark.parametrize(
    ("limit", "value", "said"),
    [
        ("MAX_APPLIED_IDENTITIES_BYTES", len(_DOCUMENTS["network"]), "too large together"),
        ("MAX_APPLIED_IDENTITIES_RESOURCES", 3, "name too much together"),
    ],
)
def test_documents_past_a_limit_together_are_refused(
    monkeypatch: pytest.MonkeyPatch, limit: str, value: int, said: str
) -> None:
    _serve(monkeypatch)
    monkeypatch.setattr(limits, limit, value)
    with pytest.raises(InvalidInputError, match=said):
        _open()


def test_a_further_unit_gets_its_own_token_of_the_same_run(monkeypatch: pytest.MonkeyPatch) -> None:
    server = _serve(monkeypatch)
    run = _open()
    server.requests.clear()
    found = ask_for_unit_token(_job(), run, "payments")
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS]
    assert json.loads(server.requests[0].content)["unit"] == "payments"
    assert (found.unit, found.answer.run_id, found.token.reveal()) == ("payments", RUN_ID, _NEXT_TOKEN_VALUE)


_OTHER_UNITS = {"current_units_known_from": "units_file", "units_without_applied_identities": ["worker"]}


@pytest.mark.parametrize(
    ("settings", "changes", "said"),
    [
        ({}, {"run_id": "22222222-2222-4222-8222-22222222222a"}, "not for run"),
        ({}, {"run_settings": _terms(minimum_cli_version="0.0.1")["run_settings"]}, "other run settings"),
        ({}, {"run_digest_key": _OTHER_KEY}, "another digest key"),
        (
            {"current_units_record_digest": _UNITS_RECORD},
            {**_OTHER_UNITS, "units_without_applied_identities": []},
            "about the run's units",
        ),
        ({}, {"run_token": RUN_TOKEN_VALUE}, "already given"),
    ],
    ids=["another run", "other settings", "another digest key", "other units", "the same token"],
)
def test_a_further_answer_that_differs_from_the_first_is_refused(
    monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any], changes: dict[str, Any], said: str
) -> None:
    first = _terms(**settings)
    server = _serve(monkeypatch, first)
    if settings:
        answer = _token_answer(first, **_OTHER_UNITS)
        server.routes[_TOKENS] = lambda request: json_response(200, answer)
    run = _open()
    further = {"run_token": _NEXT_TOKEN_VALUE, **changes}
    server.routes[_TOKENS] = lambda request: json_response(200, _token_answer(first, **further))
    with pytest.raises(IntegrityError, match=said) as caught:
        ask_for_unit_token(_job(), run, "payments")
    assert _OTHER_KEY not in caught.value.message and RUN_TOKEN_VALUE not in caught.value.message


def test_a_token_given_to_one_further_unit_is_refused_for_the_next(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch)
    run = _open()
    ask_for_unit_token(_job(), run, "payments")
    with pytest.raises(IntegrityError, match="already given"):
        ask_for_unit_token(_job(), run, "network")


def _job_with_a_given_token() -> dict[str, str]:
    environ = {name: value for name, value in _job().items() if not name.startswith("ACTIONS_")}
    environ["ILTERO_ID_TOKEN"] = IDENTITY_TOKEN_VALUE
    return environ


def test_a_given_identity_token_opens_a_run_of_one_unit_and_is_never_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = _serve(monkeypatch, runtime_terms(entry("network", _DOCUMENTS["network"])))
    environ = _job_with_a_given_token()
    run = _open(environ)
    warning = run.first_unit_token.warning
    assert warning is not None and f"The server verified job {JOB_ID}" in warning
    assert "only the pipeline run and attempt were checked" in warning
    server.requests.clear()
    with pytest.raises(UsageError, match="a new identity token for each unit"):
        ask_for_unit_token(environ, run, "payments")
    assert server.requests == []


@pytest.mark.parametrize(
    ("terms", "changes", "unit"),
    [
        (_terms(), {}, "network"),
        (runtime_terms(entry("network", _DOCUMENTS["network"])), {}, "root"),
        (
            runtime_terms(entry("network", _DOCUMENTS["network"]), current_units_record_digest=_UNITS_RECORD),
            _OTHER_UNITS,
            "network",
        ),
    ],
    ids=["two documents", "the opening unit beside a document", "a unit without a document"],
)
def test_a_given_identity_token_with_more_than_one_unit_due_stops_before_anything_is_read(
    monkeypatch: pytest.MonkeyPatch, terms: dict[str, Any], changes: dict[str, Any], unit: str
) -> None:
    server = _serve(monkeypatch, terms)
    server.routes[_TOKENS] = lambda request: json_response(200, _token_answer(terms, **changes))
    with pytest.raises(UsageError, match="id-token: write"):
        _open(_job_with_a_given_token(), unit)
    assert [(r.method, r.url.path) for r in server.requests] == [_TOKENS]


def test_no_token_key_account_or_resource_shows_in_what_the_run_prints(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    withheld = {**entry("network", _DOCUMENTS["network"]), "withheld_addresses": [_WITHHELD]}
    terms = runtime_terms(withheld, expected_cloud_accounts=[{"provider": "aws", "accounts": [_ACCOUNT]}])
    server = _serve(monkeypatch, terms)
    with caplog.at_level(logging.DEBUG):
        run = _open()
        found = ask_for_unit_token(_job(), run, "payments")
    captured = capsys.readouterr()
    shown = "".join(
        (repr(run), repr(found), repr(found.answer), repr(found.answer.run_settings), captured.out, captured.err)
    )
    for secret in (RUN_TOKEN_VALUE, _NEXT_TOKEN_VALUE, RUN_DIGEST_KEY_VALUE, _A_RESOURCE, _WITHHELD, _ACCOUNT):
        assert secret not in shown + caplog.text
    server.routes[_TOKENS] = lambda request: json_response(200, _token_answer(terms, run_token="nothing"))  # noqa: S106
    with pytest.raises(ServerDefectError) as caught:
        ask_for_unit_token(_job(), run, "payments")
    assert RUN_DIGEST_KEY_VALUE not in caught.value.message
