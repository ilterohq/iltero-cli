"""The plan stage's served exceptions: the copy it keeps, and the failed results they cover."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.run.served_exceptions import applied_served_exceptions
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import ServedEnvironment, ServedRun
from iltero.assurance.run.served_exceptions import AppliedServedExceptions
from iltero.assurance.run.stage import StageFiles, stage_reference_time
from iltero.core.exceptions import IntegrityError
from tests.plan_digests import served_digests

SERVER_TIME = "2026-11-19T10:00:00.000Z"
OBSERVED_AT = "2026-11-19T10:00:01.000Z"


def _vector(*parts: str) -> Any:
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


def _failed_event() -> dict[str, Any]:
    """A failed result from the contract's record vectors."""
    events = _vector("records", "iac", "local_run.json")["events"]
    event: dict[str, Any] = next(event for event in events if event["evaluation"]["status"] == "fail")
    return event


def _exception_for(event: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """A served exception that covers ``event``'s assertion and resource, with ``changes`` applied."""
    exception: dict[str, Any] = _vector("served_exceptions", "plan.json")["spec"]["exceptions"][0]
    exception["scope"]["assertion"] = event["assertion"]
    exception["scope"]["resources"] = event["subject"]["identities"]
    exception.update(changes)
    return exception


def _served(*exceptions: dict[str, Any]) -> ServedExceptions:
    return ServedExceptions.model_validate(
        {
            "apiVersion": "iltero.com/v1",
            "kind": "ServedExceptions",
            "metadata": {"run_id": "99b4f87b-c9e7-5eeb-a02b-9849b7f6a5fb", "stage": "plan"},
            "spec": {"exceptions": list(exceptions)},
        }
    )


def _run(served: ServedExceptions | None, environment: str = "production") -> ServedRun:
    return ServedRun(
        issued_id="99b4f87b-c9e7-5eeb-a02b-9849b7f6a5fb",
        environment=ServedEnvironment(environment, production=True, allowed_pipeline_definitions=()),
        advisory=False,
        commit="c" * 40,
        expected_stages=(Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY),
        server_time=SERVER_TIME,
        served_exceptions=served,
        scanner_requirements=(),
        checks_enforced_in_advisory_mode=(),
        vulnerability_database_age_limit_days=None,
        scanner_check_mapping=None,
        digests=served_digests(),
    )


def _apply(tmp_path: Path, served: ServedRun | None, *events: dict[str, Any]) -> AppliedServedExceptions | None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, OBSERVED_AT)
    return applied_served_exceptions(files, served, events, at=SERVER_TIME)


def test_a_failed_result_a_served_exception_covers_is_listed_with_the_exception(tmp_path: Path) -> None:
    event = _failed_event()
    applied = _apply(tmp_path, _run(_served(_exception_for(event))), event)
    assert applied is not None
    [failure] = applied.excepted_failures
    assert (failure.assertion.id, failure.resource.value, failure.engine, failure.exception_id) == (
        event["assertion"]["id"],
        event["subject"]["identities"][0]["value"],
        "opa",
        "exc_0001",
    )


def test_the_stage_keeps_the_served_document_as_canonical_json_and_names_its_digest(tmp_path: Path) -> None:
    served = _served(_exception_for(_failed_event()))
    applied = _apply(tmp_path, _run(served))
    assert applied is not None
    data = (tmp_path / applied.entry.path).read_bytes()
    assert data == canonical_bytes(served.model_dump(mode="json", by_alias=True))
    assert applied.used.digest == digest(data) == applied.entry.digest
    assert applied.entry.canonicalization is not None and applied.entry.redaction_policy is None
    assert applied.entry.ref_id == "plan/served-exceptions.json"


def test_a_stage_served_no_exception_keeps_the_copy_and_lists_no_failure(tmp_path: Path) -> None:
    applied = _apply(tmp_path, _run(_served()), _failed_event())
    assert applied is not None and applied.excepted_failures == []


def test_a_passed_result_is_never_listed(tmp_path: Path) -> None:
    event = _failed_event()
    passed = event | {"evaluation": event["evaluation"] | {"status": "pass"}}
    applied = _apply(tmp_path, _run(_served(_exception_for(event))), passed)
    assert applied is not None and applied.excepted_failures == []


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"valid_from": "2026-11-20T00:00:00Z", "approved_at": "2026-11-18T00:00:00Z"}, "it is not in force yet"),
        ({"valid_from": "2026-11-01T00:00:00Z", "expires_at": "2026-11-10T00:00:00Z"}, "it has expired"),
        ({"approved_at": "2026-11-19T11:00:00Z"}, "it was approved after this stage started"),
    ],
    ids=["not yet in force", "expired", "approved after the run opened"],
)
def test_an_exception_that_does_not_apply_covers_nothing_and_says_why(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], changes: dict[str, Any], said: str
) -> None:
    event = _failed_event()
    applied = _apply(tmp_path, _run(_served(_exception_for(event, **changes))), event)
    assert applied is not None and applied.excepted_failures == []
    assert said in capsys.readouterr().err


def test_an_exception_approved_for_another_document_of_the_assertion_covers_nothing_and_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    event = _failed_event()
    exception = _exception_for(event)
    exception["scope"]["assertion"] = exception["scope"]["assertion"] | {"version": "2.0.0"}
    applied = _apply(tmp_path, _run(_served(exception)), event)
    assert applied is not None and applied.excepted_failures == []
    assert "approved for another version of the assertion" in capsys.readouterr().err


def test_a_failure_no_exception_is_about_stands_with_no_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    event = _failed_event()
    other = _exception_for(event)
    other["scope"]["resources"] = [other["scope"]["resources"][0] | {"value": "aws_s3_bucket.elsewhere"}]
    applied = _apply(tmp_path, _run(_served(other)), event)
    assert applied is not None and applied.excepted_failures == []
    assert capsys.readouterr().err == ""


def test_a_run_of_this_cli_s_own_applies_no_served_exceptions(tmp_path: Path) -> None:
    assert _apply(tmp_path, None, _failed_event()) is None


def test_a_run_the_server_opened_that_served_no_exceptions_document_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="sent this stage no exceptions document"):
        _apply(tmp_path, _run(None), _failed_event())


def test_a_stage_of_a_run_the_server_opened_takes_its_time_from_the_server() -> None:
    reference = stage_reference_time(_run(_served()), OBSERVED_AT)
    assert (reference.value, reference.source) == (SERVER_TIME, "server")


def test_a_stage_of_a_run_of_this_cli_s_own_takes_the_time_it_observed() -> None:
    reference = stage_reference_time(None, OBSERVED_AT)
    assert (reference.value, reference.source) == (OBSERVED_AT, "runner_clock")
