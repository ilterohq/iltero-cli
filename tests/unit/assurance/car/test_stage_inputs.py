"""The parts of each evaluation input that replay compares with the record, by the record's activity."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import StageRecord
from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.server_held_parts import Approvals
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from pydantic import TypeAdapter

from iltero.assurance.car import stage_inputs
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.scope import cited_inputs
from tests.unit.assurance.context.test_server_reply import APPROVAL, READING
from tests.unit.commands.image.test_image_deploy_tracked import ACCEPTED_BUILD, Deployment


def test_every_activity_names_the_parts_its_inputs_carry() -> None:
    assert set(stage_inputs._PARTS_OF) == set(ACTIVITIES)


UNKNOWN = {"__unknown": True, "reason": "not_supplied_by_the_server"}


_APPROVALS: TypeAdapter[Any] = TypeAdapter(Approvals | NotSuppliedByTheServer)
_REVIEW: TypeAdapter[Any] = TypeAdapter(CommitReview | NotSuppliedByTheServer)


def _stage(approvals: Any = UNKNOWN, commit_review: Any = UNKNOWN) -> StageRecord:
    """A stage record that keeps ``approvals`` and ``commit_review``, and the apply job's details as unknown. Replay
    reads only those three fields."""
    return StageRecord.model_construct(
        approvals=_APPROVALS.validate_python(approvals),
        commit_review=_REVIEW.validate_python(commit_review),
        apply_job_details=NotSuppliedByTheServer.model_validate(UNKNOWN),
    )


def test_an_input_that_read_the_reply_the_stage_keeps_is_no_difference() -> None:
    document = {"approvals": UNKNOWN, "commit_review": UNKNOWN}
    assert stage_inputs._reply_mismatches(document, _stage(), ("approvals", "commit_review")) == []


def test_an_input_whose_apply_job_s_details_are_not_the_stage_s_differs() -> None:
    held = {"flow": "plan_and_apply_in_one_job"}
    (found,) = stage_inputs._reply_mismatches({"apply_job_details": held}, _stage(), ("apply_job_details",))
    assert found == ("apply_job_details", digest_of(UNKNOWN), digest_of(held))


def test_a_stage_that_reads_no_reply_compares_none() -> None:
    assert stage_inputs._reply_mismatches({}, _stage(), ()) == []


# A review the server served, which a stage record keeps whole.
REVIEW = READING | {"outcome": "no_review_starting_point"}


def test_an_input_that_read_the_approvals_and_review_the_stage_keeps_is_no_difference() -> None:
    document = {"approvals": [APPROVAL], "commit_review": REVIEW}
    stage = _stage([APPROVAL], REVIEW)
    assert stage_inputs._reply_mismatches(document, stage, ("approvals", "commit_review")) == []


def test_a_stage_that_keeps_no_approvals_where_its_input_held_the_marker_differs() -> None:
    document = {"approvals": UNKNOWN, "commit_review": UNKNOWN}
    (found,) = stage_inputs._reply_mismatches(document, _stage([]), ("approvals", "commit_review"))
    assert found == ("approvals", digest_of([]), digest_of(UNKNOWN))


def test_a_review_of_another_head_commit_than_its_input_s_differs() -> None:
    other = REVIEW | {"head_commit": "e" * 40}
    document = {"approvals": UNKNOWN, "commit_review": other}
    (found,) = stage_inputs._reply_mismatches(document, _stage(commit_review=REVIEW), ("approvals", "commit_review"))
    assert found == ("commit_review", digest_of(REVIEW), digest_of(other))


def test_an_input_that_read_another_well_formed_review_differs_by_digest() -> None:
    other = READING | {"outcome": "source_commit_not_verified_commit"}
    document = {"approvals": [APPROVAL], "commit_review": other}
    (found,) = stage_inputs._reply_mismatches(document, _stage([APPROVAL], REVIEW), ("approvals", "commit_review"))
    assert found == ("commit_review", digest_of(REVIEW), digest_of(other))


APPROVAL_CHECK = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Record:
    """The record of a pre-deploy check of an image in a run the server opened, with the review it served."""
    deployment = Deployment(tmp_path, monkeypatch, capsys)
    review = READING | {
        "outcome": "no_review_starting_point",
        "repository": ACCEPTED_BUILD["repository"],
        "head_commit": ACCEPTED_BUILD["verified_commit"],
    }
    deployment.reply_changes = {"commit_review": review}
    deployment.pre_deploy()
    return load_record(tmp_path / "out" / "units" / "root")


def _approval_event(record: Record) -> AssuranceEvent:
    return next(event for event in record.car.events if event.assertion.id == APPROVAL_CHECK)


def _input(record: Record) -> Any:
    digest = _approval_event(record).provenance.input_digest or ""
    return cited_inputs(record, {digest})[digest]


def _citing(record: Record, document: Any) -> Record:
    """The record with its approval check citing ``document``, kept beside its real input, instead of that input."""
    event = _approval_event(record)
    ref = next(ref for ref in record.car.evidence_refs if ref.digest == event.provenance.input_digest)
    data = canonical_bytes(document)
    other = ref.model_copy(update={"digest": digest(data), "path": ref.path + ".other"})
    (record.root / other.path).write_bytes(data)
    cited = event.model_copy(update={"provenance": event.provenance.model_copy(update={"input_digest": other.digest})})
    events = [cited if item is event else item for item in record.car.events]
    car = record.car.model_copy(update={"events": events, "evidence_refs": [*record.car.evidence_refs, other]})
    return dataclasses.replace(record, car=car)


def _refusal(document: Any, stage: Stage = Stage.PRE_DEPLOY) -> str | None:
    return stage_inputs.input_refusal(stage_inputs.contract_check(document), "image_deploy", stage)


def test_an_input_the_cli_wrote_is_one_the_contract_allows(tracked: Record) -> None:
    assert stage_inputs.stage_inputs(tracked) == []
    assert _refusal(_input(tracked)) is None


def _swapped(document: Any) -> Any:
    """``document`` with a review of another head commit than the accepted build's."""
    return document | {"commit_review": document["commit_review"] | {"head_commit": "e" * 40}}


def test_a_review_of_another_commit_than_the_accepted_build_is_refused_though_it_reads_the_same(
    tracked: Record,
) -> None:
    """The input alone shows the swap: its review names another commit than the build it carries."""
    document = _input(tracked)
    reason = _refusal(_swapped(document))
    assert reason is not None and reason.startswith("an input the contract does not allow: input: ")


def test_an_input_the_contract_refuses_is_one_difference_and_its_parts_are_not_compared(tracked: Record) -> None:
    forged = _citing(tracked, _swapped(_input(tracked)))
    (difference,) = stage_inputs.stage_inputs(forged)
    assert (difference.stage, difference.assertion_id, difference.field) == ("pre_deploy", APPROVAL_CHECK, "input")
    assert difference.recorded == _approval_event(forged).provenance.input_digest


def test_an_input_written_for_another_stage_is_a_difference_and_its_parts_are_not_read(tracked: Record) -> None:
    document = _input(tracked)
    assert _refusal(document, Stage.POST_DEPLOY) == "an input of the pre-deploy stage of an image deployment"
    other_stage = document | {"evaluation": document["evaluation"] | {"stage": "post_deploy"}}
    forged = _citing(tracked, other_stage)
    assert [difference.field for difference in stage_inputs.stage_inputs(forged)] == ["input"]


@pytest.mark.parametrize(
    ("part", "value"),
    [
        ("approvals", None),
        ("approvals", "approved"),
        ("approvals", [{"approved": True}]),
        ("approvals", {"__unknown": True, "reason": "made_up"}),
        ("approvals", {}),
        ("commit_review", None),
        ("commit_review", ["reviewed"]),
        ("commit_review", {"__unknown": True, "reason": "made_up"}),
        ("commit_review", {"__unknown": True}),
        ("commit_review", {"outcome": "commits_reviewed"}),
    ],
    ids=[
        "null approvals",
        "approvals as a string",
        "approvals that are not approvals",
        "an approvals marker with another reason",
        "an empty object as approvals",
        "no commit review",
        "a commit review as a list",
        "an unknown marker with another reason",
        "an unknown marker with no reason",
        "a review missing its fields",
    ],
)
def test_a_malformed_fact_is_refused_with_the_input(tracked: Record, part: str, value: Any) -> None:
    reason = _refusal(_input(tracked) | {part: value})
    assert reason is not None
    # A missing part is a problem of the whole input; any other names the part, or counts the problems.
    assert value is None or f": {part}" in reason or reason.endswith(" problems")
