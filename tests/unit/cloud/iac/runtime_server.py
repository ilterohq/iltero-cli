"""A server a runtime check's upload talks to, over the contract's sample of a tracked run, and a clock it moves.

The server answers token requests, files, records and record answers as the CLI expects. A test replaces any of the
four answers. The clock moves only when the CLI sleeps or a test moves it, so no test waits.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest

from iltero.assurance.iac.runtime.check.tracked import prepared_runtime_check
from iltero.assurance.iac.runtime.check.tracked_inputs import TrackedCheckInputs
from iltero.cloud.credentials import IdentityToken, RunToken
from iltero.cloud.iac import runtime_session, runtime_upload
from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.cloud.iac.runtime_session import RuntimeRun, UnitToken
from iltero.cloud.iac.runtime_time_and_tokens import run_terms_of
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.models.runs import RunTokenResponse
from iltero.cloud.transport import Transport
from tests.unit.assurance.iac.runtime.check.tracked_samples import (
    MAIN,
    TOKEN_TIME,
    inputs_of,
    only_the_database_unit,
    sample,
    served_mapping,
)
from tests.unit.cloud.conftest import API_URL, JOB_ID, STACK_ID, identity_token_with, json_response
from tests.unit.cloud.runtime_answers import runtime_terms

UNITS = ("database", "left-out")
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
_RECEIVED = "2026-12-04T21:00:10Z"
LIFETIME_SECONDS = 3600
JOB = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.example.test/_apis/token",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "r" * 12 + "." + "q" * 30,
    "GITHUB_ACTIONS": "true",
    "GITHUB_RUN_ID": "9876543",
    "GITHUB_RUN_ATTEMPT": "1",
}


def token_value(number: int) -> str:
    """The run token of the ``number``-th answer, built from parts."""
    return "irt" + "_" + f"{number:043d}".replace("0", "T")


def upload_id(number: int) -> str:
    """The id of the ``number``-th upload. It ends with a letter."""
    return f"00000000-0000-4000-8000-0000000{number:04d}a"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


Answer = Callable[[httpx.Request], httpx.Response]


class Server:
    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.requests: list[httpx.Request] = []
        # What was asked, in order: ``token``, ``file``, ``record`` or ``poll``.
        self.asked: list[str] = []
        self.tokens: dict[str, str] = {}
        self.records: dict[str, bytes] = {}
        self.on_file: Answer = self.receipt
        self.on_record: Answer = self.pending
        self.on_poll: Answer = self.accepted
        self.on_token: Answer = self.token

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/v1/runs/tokens":
            self.asked.append("token")
            return self.on_token(request)
        if path == "/v1/assurance/runtime/files":
            self.asked.append("file")
            return self.on_file(request)
        if path == "/v1/assurance/runtime/records":
            self.asked.append("record")
            return self.on_record(request)
        self.asked.append("poll")
        return self.on_poll(request)

    # The answers.

    def token(self, request: httpx.Request) -> httpx.Response:
        unit = json.loads(request.content)["unit"]
        return json_response(200, self.token_answer(unit).model_dump(mode="json", by_alias=True) | self._secrets(unit))

    def receipt(self, request: httpx.Request) -> httpx.Response:
        return json_response(200, self.receipt_of(request.content))

    def pending(self, request: httpx.Request) -> httpx.Response:
        submission = upload_id(len(self.records) + 1)
        self.records[submission] = request.content
        return json_response(
            202, self.pending_of(submission, request.content), {"Location": "https://elsewhere.test/x"}
        )

    def accepted(self, request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        return json_response(200, self.final(submission, self.records[submission]))

    # The documents the answers are made of.

    def receipt_of(self, content: bytes, **changes: Any) -> dict[str, Any]:
        return {
            "apiVersion": "iltero.com/v1",
            "kind": "RuntimeFileReceipt",
            "submission_id": upload_id(9000),
            "received_at": _RECEIVED,
            "body_digest": digest(content),
            "size": len(content),
            "answer": "received",
            **changes,
        }

    def pending_of(self, submission: str, body: bytes, **changes: Any) -> dict[str, Any]:
        return {
            "apiVersion": "iltero.com/v1",
            "kind": "RuntimeRecordPending",
            "submission_id": submission,
            "received_at": _RECEIVED,
            "body_digest": digest(body),
            "retry_after_seconds": 10,
            **changes,
        }

    def final(
        self,
        submission: str,
        body: bytes,
        *,
        status: str = "accepted",
        outcome: str = "accepted",
        reason: str | None = None,
        not_checked: str | None = None,
        result: dict[str, Any] | None = None,
        results: int = 1,
        **changes: Any,
    ) -> dict[str, Any]:
        kept = outcome in ("accepted", "duplicate", "conflict")
        one = {
            "index": 0,
            "outcome": outcome,
            "reason": reason,
            "event_id": upload_id(1) if kept else None,
            "event_digest": digest(body) if kept else None,
            "conflicts_with": upload_id(2) if outcome == "conflict" else None,
            "different_content_kept_in_this_attempt": False if kept else None,
            **(result or {}),
        }
        sent = {
            "apiVersion": "iltero.com/v1",
            "kind": "SubmissionOutcome",
            "submission_id": submission,
            "received_at": _RECEIVED,
            "body_digest": digest(body),
            "results": [{**one, "index": index} for index in range(results)],
        }
        return {
            "apiVersion": "iltero.com/v1",
            "kind": "RuntimeRecordAnswer",
            "submission_id": submission,
            "status": status,
            "outcome": None if status == "not_checked" else sent,
            "not_checked_reason": not_checked,
            **changes,
        }

    # The token answer of the sample's run.

    def token_answer(self, unit: str) -> RunTokenResponse:
        number = self.tokens_given + 1
        self.tokens[token_value(number)] = unit
        issued = datetime.fromisoformat(TOKEN_TIME) + timedelta(seconds=number - 1 + self.clock.now - 1000.0)
        given = sample(MAIN).record
        environment = given["subject"]["environment"]
        terms = runtime_terms(environment_key=environment["name"])
        terms["run_settings"]["policy"]["is_production"] = environment["production"]
        terms["run_settings"]["allowed_pipeline_definitions"] = environment["allowed_pipeline_definitions"]
        terms["ci_identity"]["commit"] = given["subject"]["source"]["commit"]["sha"]
        terms |= {
            "run_id": given["run"]["id"],
            "server_time": issued.strftime(_STAMP),
            "expires_at": (issued + timedelta(seconds=LIFETIME_SECONDS)).strftime(_STAMP),
        }
        return RunTokenResponse.model_validate(
            terms
            | {
                "opened": False,
                "served_exceptions": None,
                "units_without_applied_identities": [],
                "current_units_known_from": "applied_documents_only",
            }
            | self._secrets(unit)
        )

    @property
    def tokens_given(self) -> int:
        return len(self.tokens)

    def _secrets(self, unit: str) -> dict[str, str]:
        named = next((value for value, of in reversed(self.tokens.items()) if of == unit), token_value(0))
        return {"run_token": named, "run_digest_key": "irk" + "_" + "K" * 42 + "A"}


@dataclasses.dataclass
class Rig:
    """One upload of the sample's two units to ``server``."""

    server: Server
    clock: Clock
    tmp_path: Path
    # The contract's sample whose report and documents the check reads.
    sample: str = MAIN
    told: list[tuple[str, UnitStatus]] = dataclasses.field(default_factory=list)
    environ: dict[str, str] = dataclasses.field(default_factory=lambda: dict(JOB))
    # Whether the run has the database unit only.
    one_unit: bool = False

    def run(self) -> RuntimeRun:
        answer = self.server.token_answer(UNITS[0])
        token = RunToken(next(iter(self.server.tokens)))
        first = UnitToken(UNITS[0], token, answer, None, self.clock.now)
        return RuntimeRun(
            API_URL,
            STACK_ID,
            "staging",
            first,
            None,  # type: ignore[arg-type]
            served_mapping(sample(MAIN)),
            {},
            {token},
        )

    def upload(self) -> RuntimeUpload:
        run = self.run()

        def change(given: TrackedCheckInputs) -> TrackedCheckInputs:
            given = dataclasses.replace(given, terms=run_terms_of(run, run.first_unit_token))
            return only_the_database_unit(given) if self.one_unit else given

        inputs = inputs_of(sample(self.sample), self.tmp_path, change=change)
        with prepared_runtime_check(inputs) as check:
            return runtime_upload.upload_runtime_check(
                self.environ,
                run,
                check,
                out_dir=inputs.out_dir,
                on_answer=lambda unit, status: self.told.append((unit, status)),
                clock=self.clock,
                sleep=self.clock.sleep,
                on_waiting=lambda minutes: None,
            )

    def record(self, unit: str) -> bytes:
        return (self.tmp_path / "out" / "units" / unit / "car.json").read_bytes()


def rig(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    clock = Clock()
    server = Server(clock)

    def transport(api_url: str, environ: object, *, sleep: Callable[[float], None]) -> Transport:
        return Transport(API_URL, {}, sleep=sleep, mock=httpx.MockTransport(server.handle))

    monkeypatch.setattr(runtime_upload, "Transport", transport)
    monkeypatch.setattr(runtime_session, "Transport", transport)
    monkeypatch.setattr(runtime_session, "monotonic", clock)
    monkeypatch.setattr(
        GITHUB_ACTIONS,
        "request",
        lambda environ, audience, *, sleep: IdentityToken(identity_token_with({"check_run_id": int(JOB_ID)})),
    )
    return Rig(server, clock, tmp_path)
