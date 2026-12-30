"""Closing a run: the stages that accepted no record, and the upload budget the run passed."""

from __future__ import annotations

from typing import Any, get_args

import pytest
from iltero_schemas.models.common.run_statement_gaps import MAX_UPLOADS_REFUSED_OR_NOT_CHECKED, RecordNotCheckedReason
from pydantic import ValidationError

from iltero.cloud.models.run_close import MissingDocument, NotEvaluatedAssertion, RunCloseResponse, StageGap
from tests.unit.cloud.test_close import close_answer, units_of

_DIGEST = "sha256:" + "1" * 64
# An answer as the server writes it, with a stage that refused, an upload that was refused, a record not checked, and a
# stage with nothing to say about it.
SAMPLE_ANSWER: dict[str, Any] = {
    "apiVersion": "iltero.com/v1",
    "kind": "RunClosure",
    "run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
    "stack_id": "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f",
    "environment_key": "prod",
    "application_key": None,
    "status": "closed",
    "closed_at": "2026-09-16T19:30:00Z",
    "not_evaluated_count": 2,
    "not_evaluated": [
        {
            "unit": "root",
            "assertion": {
                "id": "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES",
                "version": "1.0.0",
                "digest": "sha256:b28dd53316fa79501e08241420ac8cdd8f469bca1e3b5b229adb38cc9cf290bb",
            },
            "stage": "post_deploy",
            "reason": "stage_not_run",
            "event_id": "5f6a7b8c-9d0e-4f1a-8b2c-3d4e5f6a7b8c",
        },
        {
            "unit": "root",
            "assertion": {
                "id": "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS",
                "version": "1.0.0",
                "digest": "sha256:43d8092c3fee90fef01c29592c5ecb2c407178206ce8e55ed78f4c0772efc16a",
            },
            "stage": "plan",
            "reason": "scanner_not_run",
            "event_id": "4e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b",
        },
    ],
    "missing_documents_count": 0,
    "missing_documents": [],
    "stage_gaps_count": 2,
    "stage_gaps": [
        {
            "unit": "root",
            "stage": "pre_deploy",
            "refused_records": [
                {
                    "digest": "sha256:9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d",
                    "reason": "run_mismatch",
                }
            ],
            "refused_uploads": [
                {
                    "digest": "sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
                    "reason": "not_json",
                }
            ],
            "records_not_checked": [
                {
                    "digest": "sha256:2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c",
                    "reason": "run_ended_before_check",
                }
            ],
        },
        {
            "unit": "root",
            "stage": "post_deploy",
            "refused_records": [],
            "refused_uploads": [],
            "records_not_checked": [],
        },
    ],
    "upload_budget_exceeded": None,
    "units": [{"unit": "root", "not_evaluated_count": 2, "missing_documents_count": 0, "stage_gaps_count": 2}],
}


def gap(unit: str | None = "root", stage: str = "plan", **lists: list[dict[str, str]]) -> dict[str, Any]:
    """A stage that accepted no record, with the lists ``lists`` give and the others empty."""
    empty: dict[str, list[dict[str, str]]] = {"refused_records": [], "refused_uploads": [], "records_not_checked": []}
    return {"unit": unit, "stage": stage, **empty, **lists}


def with_gaps(*gaps: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """A close answer that lists ``gaps``. It counts, in total and for each unit, those of a unit, or every gap when
    the run holds no unit. By default the run's units are ``root``."""
    answer = close_answer(**changes)
    named = [item["unit"] for items in (answer["not_evaluated"], answer["missing_documents"], gaps) for item in items]
    counted = [each for each in gaps if each["unit"] is not None] if any(named) else list(gaps)
    return answer | {
        "stage_gaps": list(gaps),
        "stage_gaps_count": len(counted),
        "units": units_of(answer["not_evaluated"], answer["missing_documents"], counted),
    }


def with_no_unit(*gaps: dict[str, Any]) -> dict[str, Any]:
    """A close answer of a run that holds no unit: nothing owed is named by a unit, and ``gaps`` have none."""
    return with_gaps(*gaps, not_evaluated=[], not_evaluated_count=0, missing_documents=[], missing_documents_count=0)


def refused(digest: str, reason: str = "not_json") -> dict[str, str]:
    return {"digest": digest, "reason": reason}


def test_the_answer_the_server_gives_is_accepted() -> None:
    answer = RunCloseResponse.model_validate(SAMPLE_ANSWER)
    assert [(gap.unit, gap.stage) for gap in answer.stage_gaps] == [("root", "pre_deploy"), ("root", "post_deploy")]
    assert answer.stage_gaps[0].refused_uploads[0].reason == "not_json"
    assert answer.upload_budget_exceeded is None


def test_a_stage_gap_count_that_is_not_its_list_is_refused() -> None:
    with pytest.raises(ValueError, match="stage_gaps_count counts the stage_gaps of the run's units"):
        RunCloseResponse.model_validate(close_answer(stage_gaps_count=1))


def test_stage_gap_counts_of_units_that_do_not_add_up_to_the_run_s_are_refused() -> None:
    answer = with_gaps(gap())
    answer["units"][0]["stage_gaps_count"] = 0
    with pytest.raises(ValueError, match="the units' stage_gaps_count add up to the run's"):
        RunCloseResponse.model_validate(answer)


def test_a_unit_without_its_stage_gap_count_is_refused() -> None:
    answer = close_answer()
    del answer["units"][0]["stage_gaps_count"]
    with pytest.raises(ValidationError, match="stage_gaps_count"):
        RunCloseResponse.model_validate(answer)


def test_stage_gaps_in_the_order_of_the_lifecycle_are_accepted() -> None:
    upload = [refused(_DIGEST)]
    gaps = [gap(None, "plan", refused_uploads=upload), gap("a", "plan"), gap("a", "runtime")]
    answer = RunCloseResponse.model_validate(with_gaps(*gaps, not_evaluated=[], not_evaluated_count=0))
    assert [(each.unit, each.stage) for each in answer.stage_gaps] == [(None, "plan"), ("a", "plan"), ("a", "runtime")]


@pytest.mark.parametrize(
    "gaps",
    [
        [gap("root", "post_deploy"), gap("root", "pre_deploy")],
        [gap("root", "plan"), gap("a", "plan")],
        [gap("root", "plan"), gap(None, "plan", refused_uploads=[refused(_DIGEST)])],
    ],
    ids=["stages out of lifecycle order", "units out of order", "no unit after a unit"],
)
def test_stage_gaps_out_of_order_are_refused(gaps: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="stage_gaps is sorted by unit, then stage in the order of the lifecycle"):
        RunCloseResponse.model_validate(with_gaps(*gaps))


def test_a_gap_with_no_unit_in_a_run_that_holds_units_is_not_counted() -> None:
    gaps = [gap(None, "plan", refused_uploads=[refused(_DIGEST)]), gap("root", "plan")]
    answer = RunCloseResponse.model_validate(with_gaps(*gaps))
    assert answer.stage_gaps_count == 1 and [unit.stage_gaps_count for unit in answer.units] == [1]
    counted_too = with_gaps(*gaps) | {"stage_gaps_count": 2}
    counted_too["units"][0]["stage_gaps_count"] = 2
    with pytest.raises(ValueError, match="stage_gaps_count counts the stage_gaps of the run's units"):
        RunCloseResponse.model_validate(counted_too)


def test_a_gap_with_no_unit_in_a_run_that_holds_units_lists_at_least_one_entry() -> None:
    with pytest.raises(ValueError, match="a gap with no unit lists entries of a stage that has a gap of a unit"):
        RunCloseResponse.model_validate(with_gaps(gap(None, "plan"), gap("root", "plan")))


def test_a_gap_with_no_unit_appears_only_when_its_stage_has_a_gap_of_a_unit() -> None:
    lonely = gap(None, "pre_deploy", refused_uploads=[refused(_DIGEST)])
    with pytest.raises(ValueError, match="a gap with no unit lists entries of a stage that has a gap of a unit"):
        RunCloseResponse.model_validate(with_gaps(gap(None, "plan"), lonely, gap("root", "plan")))
    with pytest.raises(ValueError, match="a gap with no unit lists entries of a stage that has a gap of a unit"):
        RunCloseResponse.model_validate(with_gaps(lonely, gap("root", "plan")))


def test_a_gap_with_no_unit_is_listed_once_for_its_stage() -> None:
    upload = [refused(_DIGEST)]
    gaps = [gap(None, "plan", refused_uploads=upload)] * 2 + [gap("root", "plan")]
    with pytest.raises(ValueError, match="with no stage twice"):
        RunCloseResponse.model_validate(with_gaps(*gaps))


def test_in_a_run_that_holds_no_unit_each_stage_gap_has_no_unit_and_is_counted() -> None:
    answer = RunCloseResponse.model_validate(with_no_unit(gap(None, "plan"), gap(None, "runtime")))
    assert answer.stage_gaps_count == 2
    assert [(unit.unit, unit.stage_gaps_count) for unit in answer.units] == [(None, 2)]
    with pytest.raises(ValueError, match="stage_gaps_count counts the stage_gaps of the run's units"):
        RunCloseResponse.model_validate(with_no_unit(gap(None, "plan")) | {"stage_gaps_count": 0})


def test_the_null_unit_gaps_entries_count_in_the_total_with_a_plain_sum() -> None:
    """The same digest in two gaps is two entries."""
    half = MAX_UPLOADS_REFUSED_OR_NOT_CHECKED // 2 + 1
    entries = [refused(f"sha256:{index:064x}") for index in range(half)]
    gaps = [gap(None, "plan", refused_uploads=entries), gap("root", "plan", refused_records=entries)]
    with pytest.raises(ValueError, match="stage_gaps lists at most"):
        RunCloseResponse.model_validate(with_gaps(*gaps))
    fits = [gap(None, "plan", refused_uploads=entries[:1]), gap("root", "plan", refused_records=entries[:1])]
    RunCloseResponse.model_validate(with_gaps(*fits))


def test_a_stage_listed_twice_for_a_unit_is_refused() -> None:
    with pytest.raises(ValueError, match="with no stage twice"):
        RunCloseResponse.model_validate(with_gaps(gap(), gap()))


@pytest.mark.parametrize("name", ["refused_records", "refused_uploads", "records_not_checked"])
def test_each_list_of_a_stage_gap_is_sorted_by_digest(name: str) -> None:
    reason = "run_ended_before_check" if name == "records_not_checked" else "not_json"
    entries = [refused("sha256:" + "2" * 64, reason), refused(_DIGEST, reason)]
    with pytest.raises(ValueError, match=f"{name} is sorted by digest"):
        RunCloseResponse.model_validate(with_gaps(gap(**{name: entries})))
    with pytest.raises(ValueError, match=f"{name} is sorted by digest"):
        RunCloseResponse.model_validate(with_gaps(gap(**{name: [entries[1], entries[1]]})))
    ordered = RunCloseResponse.model_validate(with_gaps(gap(**{name: [entries[1], entries[0]]})))
    assert len(getattr(ordered.stage_gaps[0], name)) == 2


def test_a_stage_gap_lists_at_most_the_limit_of_each_list() -> None:
    entries = [refused(f"sha256:{index:064x}") for index in range(MAX_UPLOADS_REFUSED_OR_NOT_CHECKED + 1)]
    with pytest.raises(ValidationError, match="at most"):
        StageGap.model_validate(gap(refused_uploads=entries))


def test_stage_gaps_that_list_more_than_the_limit_in_total_are_refused() -> None:
    half = MAX_UPLOADS_REFUSED_OR_NOT_CHECKED // 2 + 1
    entries = [refused(f"sha256:{index:064x}") for index in range(half)]
    gaps = [gap("root", "plan", refused_records=entries), gap("root", "pre_deploy", refused_uploads=entries)]
    with pytest.raises(ValueError, match="stage_gaps lists at most"):
        RunCloseResponse.model_validate(with_gaps(*gaps))


def test_a_record_not_checked_has_one_of_the_reasons_the_run_statement_names() -> None:
    entry = refused(_DIGEST, "lost")
    with pytest.raises(ValidationError, match="reason"):
        RunCloseResponse.model_validate(with_gaps(gap(records_not_checked=[entry])))
    assert set(get_args(RecordNotCheckedReason)) == {"check_did_not_finish", "run_ended_before_check"}


def test_a_stage_with_no_accepted_record_is_no_longer_a_missing_document() -> None:
    document = {"unit": "root", "stage": "pre_deploy", "document": "record", "reason": "not_received"}
    with pytest.raises(ValidationError, match="document"):
        RunCloseResponse.model_validate(close_answer(missing_documents=[document]))
    assert "record" not in get_args(MissingDocument.model_fields["document"].annotation)


def test_the_unresolved_resources_list_of_a_runtime_check_is_a_missing_document() -> None:
    document = {"unit": "root", "stage": "runtime", "document": "unresolved_resources", "reason": "refused"}
    answer = RunCloseResponse.model_validate(close_answer(missing_documents=[document]))
    assert answer.missing_documents[0].document == "unresolved_resources"


def test_results_rejected_is_no_longer_a_reason() -> None:
    answer = close_answer()
    answer["not_evaluated"][0]["reason"] = "results_rejected"
    with pytest.raises(ValidationError, match="reason"):
        RunCloseResponse.model_validate(answer)
    assert set(get_args(NotEvaluatedAssertion.model_fields["reason"].annotation)) == {
        "stage_not_run",
        "results_not_evaluated",
        "scanner_not_run",
    }


def test_the_upload_that_passed_the_budget_names_its_stage_unit_and_time() -> None:
    exceeded = {"stage": "plan", "unit": None, "received_at": "2026-09-16T19:00:00Z"}
    answer = RunCloseResponse.model_validate(close_answer(upload_budget_exceeded=exceeded))
    assert answer.upload_budget_exceeded is not None
    assert (answer.upload_budget_exceeded.stage, answer.upload_budget_exceeded.unit) == ("plan", None)


def test_an_answer_without_the_stage_gaps_or_the_budget_is_refused() -> None:
    for name in ("stage_gaps_count", "stage_gaps", "upload_budget_exceeded"):
        answer = close_answer()
        del answer[name]
        with pytest.raises(ValidationError, match=name):
            RunCloseResponse.model_validate(answer)
