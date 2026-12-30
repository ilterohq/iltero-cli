"""The exceptions the server served an image deploy's pre-deploy stage, and the failed checks of findings they cover."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.image.images_an_exception_covers import ImagesAnExceptionCovers
from iltero_schemas.models.image.vulnerability_exceptions import FindingKey
from iltero_schemas.models.image.vulnerability_findings_input import FindingsMarker, VulnerabilityFindings
from iltero_schemas.vectors.paths import VECTORS
from pydantic import TypeAdapter

from iltero.assurance.image.deploy.run.served_exceptions import applied_findings_exceptions, failed_assertions
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import ServedEnvironment, ServedRun
from iltero.assurance.run.served_exceptions import AppliedServedExceptions
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import IntegrityError
from tests.plan_digests import served_digests

OBSERVED_AT = "2026-11-26T12:00:01.000Z"
_PART: TypeAdapter[Any] = TypeAdapter(VulnerabilityFindings | FindingsMarker)
_SERVED: dict[str, Any] = json.loads(VECTORS.joinpath("served_exceptions", "pre_deploy.json").read_text("utf-8"))
_CASES: dict[str, dict[str, Any]] = {
    case["name"]: case
    for case in json.loads(VECTORS.joinpath("vulnerability_exceptions", "cases.json").read_text("utf-8"))
}
_IMAGES: TypeAdapter[ImagesAnExceptionCovers] = TypeAdapter(ImagesAnExceptionCovers)
_ASSERTIONS = {
    exception["scope"]["assertion"]["id"]: exception["scope"]["assertion"]
    for exception in _SERVED["spec"]["exceptions"]
}


def _run(served: dict[str, Any] | None, environment: str) -> ServedRun:
    return ServedRun(
        issued_id=_SERVED["metadata"]["run_id"],
        environment=ServedEnvironment(environment, production=True, allowed_pipeline_definitions=()),
        advisory=False,
        commit="c" * 40,
        expected_stages=(Stage.PRE_DEPLOY, Stage.POST_DEPLOY),
        server_time=OBSERVED_AT,
        served_exceptions=None if served is None else ServedExceptions.model_validate(served),
        scanner_requirements=(),
        checks_enforced_in_advisory_mode=(),
        vulnerability_database_age_limit_days=7,
        scanner_check_mapping=None,
        digests=served_digests(),
    )


def _apply(
    tmp_path: Path, name: str, *, tracked: bool = True, served: dict[str, Any] | None = _SERVED, accepted: bool = True
) -> AppliedServedExceptions | None:
    """Apply ``served`` to a failed result of the case ``name`` of the contract's vectors, in a run of the case's
    environment when ``tracked``, and otherwise in a local run."""
    case = _CASES[name]
    related = {
        (entry["platform_digest"], FindingKey.model_validate(entry["finding"])): frozenset(entry["ids"])
        for entry in case["related_ids"]
    }
    return applied_findings_exceptions(
        StageFiles(OutLayout(tmp_path, "root"), Stage.PRE_DEPLOY, OBSERVED_AT),
        _run(served, case["environment"]) if tracked else None,
        [AssertionRef.model_validate(_ASSERTIONS[case["assertion"]])],
        findings=_PART.validate_python(case["part"]),
        related_ids=related,
        images=_IMAGES.validate_python(case["images"]) if accepted else None,
        at=case["at"],
    )


@pytest.mark.parametrize("name", [name for name, case in _CASES.items() if case["assertion"] in _ASSERTIONS])
def test_each_failed_check_of_findings_is_covered_exactly_as_the_contract_says(tmp_path: Path, name: str) -> None:
    applied = _apply(tmp_path, name)
    assert applied is not None
    expected = _CASES[name]["expected"]["excepted_failure"]
    assert [failure.model_dump(mode="json") for failure in applied.excepted_failures] == (
        [] if expected is None else [expected]
    )


def test_the_stage_keeps_an_exact_copy_of_what_it_was_served(tmp_path: Path) -> None:
    applied = _apply(tmp_path, "every_finding_the_check_fails_on_excepted")
    assert applied is not None
    kept = (tmp_path / applied.used.copy_path).read_bytes()
    assert (json.loads(kept), digest(kept), applied.entry.digest) == (_SERVED, applied.used.digest, applied.used.digest)


def test_with_no_accepted_build_the_stage_keeps_its_copy_and_names_no_covered_failure(tmp_path: Path) -> None:
    applied = _apply(tmp_path, "every_finding_the_check_fails_on_excepted", accepted=False)
    assert applied is not None and applied.excepted_failures == []
    assert (tmp_path / applied.used.copy_path).exists()


def test_a_local_run_applies_no_served_exceptions(tmp_path: Path) -> None:
    assert _apply(tmp_path, "every_finding_the_check_fails_on_excepted", tracked=False) is None


def _records_events(*parts: str) -> list[dict[str, Any]]:
    """The events of a record from the contract's vectors, as they are written."""
    events: list[dict[str, Any]] = json.loads(VECTORS.joinpath(*parts).read_text("utf-8"))["events"]
    return events


def _with_status(event: dict[str, Any], status: str) -> dict[str, Any]:
    return event | {"evaluation": event["evaluation"] | {"status": status}}


def test_the_failed_assertions_are_those_opa_failed_each_once() -> None:
    scanned = _records_events("records", "iac", "local_run_scanned.json")
    opa_failed = next(event for event in scanned if event["evaluation"]["status"] == "fail" and _engine(event) == "opa")
    scanner_failed = next(
        event for event in scanned if event["evaluation"]["status"] == "fail" and _engine(event) == "checkov"
    )
    opa_passed = _with_status(opa_failed, "pass")
    not_decided = _records_events("records", "iac", "local_run_scanned_then_another_plan_applied.json")[0]
    assert not_decided["provenance"]["evaluator"] is None
    events = [opa_passed, opa_failed, opa_failed, not_decided, scanner_failed]
    assert failed_assertions(events) == [AssertionRef.model_validate(opa_failed["assertion"])]


def _engine(event: dict[str, Any]) -> str | None:
    evaluator = event["provenance"]["evaluator"]
    return None if evaluator is None else str(evaluator["engine"])


def test_a_tracked_run_served_no_exceptions_document_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="sent this stage no exceptions document"):
        _apply(tmp_path, "every_finding_the_check_fails_on_excepted", served=None)
