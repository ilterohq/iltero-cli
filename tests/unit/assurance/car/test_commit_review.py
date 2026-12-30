"""The commit review line: what a record says about whether every commit the change ships was reviewed."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.models.common.accounts import ACCOUNT_KINDS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, OutOfScope, OutOfScopeReason
from iltero_schemas.models.common.commit_review import CommitReview, CommitReviewOutcome, NotReviewedReason
from iltero_schemas.models.common.commit_writers import OUTCOMES_NAMING_NO_ACCOUNT
from iltero_schemas.models.common.declared_in import DeclaredIn
from iltero_schemas.models.common.verification_results import COMMIT_REVIEW_RESULTS
from pydantic import TypeAdapter

from iltero.assurance.car.accounts import KIND_WORDS, NOT_LINKED_WORDS
from iltero.assurance.car.commit_review import (
    COMMIT_REVIEW_NOT_KEPT,
    COMMIT_REVIEW_OUT_OF_SCOPE,
    COMMIT_REVIEW_PENDING,
    COMMIT_REVIEW_UNKNOWN,
    COMMITS_NAMED,
    NO_REVIEW_STAGE,
    NOT_REVIEWED_BECAUSE,
    commit_review_line,
)
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import (
    COMMITS_REVIEWED_UNKNOWN,
    NO_COMMIT_REVIEW,
    REVIEW_UNCERTAIN,
    build_report,
)
from iltero.assurance.car.report.model import Items, Paragraph, Report
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.server_reply import NOT_SUPPLIED
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.conftest import expecting_pre_deploy, with_pre_deploy_stage

HEAD = "c84e7a1" + "0" * 33
START = "a" * 40
EARLIER = "b" * 40
READING_ID = "5f0c3a2e-7b1d-4c9a-8e2f-1a2b3c4d5e6f"
DECIDED_AT = "2026-09-16T18:29:00Z"
READING_DIGEST = "sha256:" + "9" * 64
READING = {
    "host_reading_id": READING_ID,
    "host_reading_digest": READING_DIGEST,
    "decided_at": DECIDED_AT,
    "repository": {"host": "github", "instance": "github.com", "repository_id": "7001"},
    "head_commit": HEAD,
    "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
}
STARTING_POINT = {
    "review_starting_point": {
        "commit": START,
        "set_by": {"provider": "iltero_user_id", "id": "6d0e9b52-7a41-4c3f-9e85-2b1f0c7a4d93"},
        "set_at": "2026-09-01T00:00:00Z",
        "reason": "the repository's first reviewed release",
    }
}
COUNTED = STARTING_POINT | {"counted_since": {"commit": START, "earlier_reading": None}, "commits_counted": 3}


def _commit(number: int) -> str:
    return f"{number:040x}"


def _not_reviewed(listed: int, *, counted: int, complete: bool) -> dict[str, Any]:
    entries = [{"commit": _commit(number + 1), "reason": "no_pull_request"} for number in range(listed)]
    return COUNTED | {
        "commits_counted": counted,
        "commits_not_reviewed": entries,
        "commits_not_reviewed_list_complete": complete,
    }


# One review of each outcome, and the words its line starts with.
REVIEWS: dict[str, tuple[dict[str, Any], str]] = {
    "reviewed": (COUNTED, "REVIEWED — the server reported every commit reviewed: 3 commits after the review"),
    "not_reviewed": (
        _not_reviewed(1, counted=3, complete=True),
        "NOT REVIEWED — of the 3 commits after the review starting point",
    ),
    "too_many_commits": (
        COUNTED | {"commits_counted": 101},
        "COULD NOT DECIDE — the server reported at least 101 commits",
    ),
    "no_review_starting_point": ({}, "NOT PERFORMED — the server reported that no administrator recorded"),
    "review_starting_point_not_in_history": (
        STARTING_POINT,
        f"NOT REVIEWED — the server reported that the review starting point {START}",
    ),
    "head_commit_before_review_starting_point": (
        STARTING_POINT,
        f"NOT REVIEWED — the server reported that head commit {HEAD} is older",
    ),
    "source_commit_not_verified_commit": (
        {},
        f"NOT REVIEWED — the server reported that the change's source commit is not {HEAD}",
    ),
    "build_commit_not_verified_commit": (
        {},
        f"NOT REVIEWED — the server reported that the image was not built from {HEAD}",
    ),
}


def _review(outcome: str, parts: dict[str, Any]) -> Any:
    return TypeAdapter(CommitReview).validate_python(READING | parts | {"outcome": outcome})


@pytest.fixture
def car(recorded: Path) -> CAR:
    return load_record(recorded / "units" / "root").car


def _keeping(car: CAR, review: object) -> CAR:
    """The record as if the server had opened its run and its pre-deploy stage had reported and kept ``review``."""
    return with_pre_deploy_stage(car, car.stages[Stage.PLAN].model_copy(update={"commit_review": review}))


def test_every_outcome_has_a_line() -> None:
    assert set(REVIEWS) == set(get_args(CommitReviewOutcome))


def test_every_reason_a_commit_was_not_reviewed_has_words() -> None:
    assert set(NOT_REVIEWED_BECAUSE) == set(get_args(NotReviewedReason))


@pytest.mark.parametrize("outcome", sorted(REVIEWS))
def test_the_line_states_the_outcome_and_names_its_repository_and_reading(car: CAR, outcome: str) -> None:
    parts, opening = REVIEWS[outcome]
    line = commit_review_line(_keeping(car, _review(outcome, parts)))
    assert line.startswith(opening)
    assert HEAD in line
    assert "The commits are in repository 7001 at github github.com." in line
    assert line.endswith(
        f"The server decided this at {DECIDED_AT} from its reading {READING_ID} (digest {READING_DIGEST}) of the git "
        "host. This is the server's report as the record keeps it. The record is not signed, so anyone who can edit "
        "it can change it"
    )


def test_a_review_with_no_commits_to_check_says_so(car: CAR) -> None:
    start = {"review_starting_point": STARTING_POINT["review_starting_point"] | {"commit": HEAD}}
    review = _review(
        "reviewed", start | {"counted_since": {"commit": HEAD, "earlier_reading": None}, "commits_counted": 0}
    )
    line = commit_review_line(_keeping(car, review))
    assert f"no commits to check: head commit {HEAD} is the review starting point {HEAD}" in line


def test_a_count_from_an_earlier_reading_names_that_reading_s_head_commit(car: CAR) -> None:
    earlier = {"host_reading_id": "6f0c3a2e-7b1d-4c9a-8e2f-1a2b3c4d5e6f", "host_reading_digest": "sha256:" + "8" * 64}
    since = {"commit": EARLIER, "earlier_reading": earlier | {"decided_at": "2026-09-10T00:00:00Z"}}
    review = _review("reviewed", COUNTED | {"counted_since": since})
    line = commit_review_line(_keeping(car, review))
    assert (
        f"after commit {EARLIER}, the head commit of the earlier reading {earlier['host_reading_id']} "
        f"(digest {earlier['host_reading_digest']}, decided at 2026-09-10T00:00:00Z)"
    ) in line


def test_the_line_names_the_first_commits_not_reviewed_and_counts_the_rest(car: CAR) -> None:
    review = _review("not_reviewed", _not_reviewed(COMMITS_NAMED + 2, counted=10, complete=True))
    line = commit_review_line(_keeping(car, review))
    assert f"{_commit(1)}, because {NOT_REVIEWED_BECAUSE['no_pull_request']}" in line
    assert _commit(COMMITS_NAMED + 1) not in line
    assert "the server reported 7 commits not reviewed" in line
    assert ". The record's pre-deploy stage lists 2 more." in line
    assert "may not have been reviewed" not in line


def test_an_incomplete_list_says_more_commits_may_not_be_reviewed(car: CAR) -> None:
    review = _review("not_reviewed", _not_reviewed(50, counted=60, complete=False))
    line = commit_review_line(_keeping(car, review))
    assert "the server reported at least 50 commits not reviewed" in line
    assert "listed only the first 50 it found walking back from the head commit, so more commits may not" in line


@pytest.mark.parametrize("outcome", sorted(REVIEWS))
def test_an_outcome_from_a_review_starting_point_says_who_set_it_and_when(car: CAR, outcome: str) -> None:
    review = _review(outcome, REVIEWS[outcome][0])
    named = (
        f"The review starting point {START} was set at 2026-09-01T00:00:00Z by user "
        "6d0e9b52-7a41-4c3f-9e85-2b1f0c7a4d93."
    )
    assert (named in commit_review_line(_keeping(car, review))) is ("review_starting_point" in REVIEWS[outcome][0])


def test_a_stage_that_kept_the_marker_says_the_review_is_unknown(car: CAR) -> None:
    assert commit_review_line(_keeping(car, NOT_SUPPLIED)) == COMMIT_REVIEW_UNKNOWN


def test_a_pre_deploy_stage_that_read_no_review_says_so(car: CAR) -> None:
    assert commit_review_line(_keeping(car, None)) == COMMIT_REVIEW_NOT_KEPT


def test_a_pre_deploy_stage_still_to_run_is_pending(car: CAR) -> None:
    pending = expecting_pre_deploy(car)
    assert Stage.PRE_DEPLOY in pending.expected_stages
    assert commit_review_line(pending) == COMMIT_REVIEW_PENDING


@pytest.mark.parametrize("reason", ["project_config", "needs_the_server", "environment_policy"])
def test_a_pre_deploy_stage_left_out_is_out_of_scope_for_the_reason_the_record_gives(
    car: CAR, reason: OutOfScopeReason
) -> None:
    expected = [stage for stage in car.expected_stages if stage != Stage.PRE_DEPLOY]
    declared_in = (
        DeclaredIn(path=".iltero/config.yml", digest="sha256:" + "c" * 64) if reason == "project_config" else None
    )
    left_out = OutOfScope(stage=Stage.PRE_DEPLOY, reason=reason, declared_in=declared_in)
    other = car.model_copy(update={"expected_stages": expected, "out_of_scope": [left_out]})
    assert commit_review_line(other) == COMMIT_REVIEW_OUT_OF_SCOPE.format(why=LEFT_OUT_BECAUSE[reason])


def test_a_kind_of_work_with_no_pre_deploy_stage_has_no_commit_review(car: CAR) -> None:
    change = car.change.model_copy(update={"activity": "image_build"})
    line = commit_review_line(car.model_copy(update={"change": change}))
    assert line == NO_REVIEW_STAGE.format(change="an image build")


def _report(recorded: Path, review: object) -> Report:
    """The report of the recorded run, as if its pre-deploy stage had kept ``review``."""
    record: Record = load_record(recorded / "units" / "root")
    changed = dataclasses.replace(record, car=_keeping(record.car, review))
    return build_report(
        changed,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )


def _uncertain(report: Report) -> tuple[str, ...]:
    (section,) = [section for section in report.sections if section.question == "What remains uncertain?"]
    return tuple(item for block in section.blocks if isinstance(block, Items) for item in block.items)


@pytest.mark.parametrize("outcome", sorted(REVIEWS))
def test_the_report_shows_the_line_and_says_what_its_outcome_leaves_uncertain(recorded: Path, outcome: str) -> None:
    review = _review(outcome, REVIEWS[outcome][0])
    report = _report(recorded, review)
    (happened,) = [section for section in report.sections if section.question == "What happened?"]
    line = commit_review_line(_keeping(load_record(recorded / "units" / "root").car, review))
    assert Paragraph(f"Commit review: {line}") in happened.blocks
    state = COMMIT_REVIEW_RESULTS[outcome][0]
    said = [sentence for sentence in REVIEW_UNCERTAIN.values() if sentence in _uncertain(report)]
    assert said == ([REVIEW_UNCERTAIN[state]] if state in REVIEW_UNCERTAIN else [])


def test_the_report_says_a_kept_marker_leaves_the_review_unknown(recorded: Path) -> None:
    items = _uncertain(_report(recorded, NOT_SUPPLIED))
    assert COMMITS_REVIEWED_UNKNOWN in items and NO_COMMIT_REVIEW not in items


def test_the_report_says_a_stage_that_kept_no_review_recorded_none(recorded: Path) -> None:
    items = _uncertain(_report(recorded, None))
    assert NO_COMMIT_REVIEW in items and COMMITS_REVIEWED_UNKNOWN not in items


def _writer(role: str, outcome: str, kind: str | None = None, account_id: str = "9100001") -> dict[str, Any]:
    if outcome == "named":
        account = {"provider": "github", "id": account_id, "account_kind": kind}
        return {"role": role, "outcome": outcome, "account": account}
    return {"role": role, "outcome": outcome}


def _written_by(car: CAR, writers: list[dict[str, Any]]) -> str:
    return commit_review_line(_keeping(car, _review("reviewed", COUNTED | {"written_by": writers})))


def test_every_kind_of_account_has_words() -> None:
    assert set(KIND_WORDS) == set(ACCOUNT_KINDS)


def test_every_writer_the_git_host_did_not_link_has_words() -> None:
    assert set(NOT_LINKED_WORDS) == OUTCOMES_NAMING_NO_ACCOUNT


def test_the_line_names_each_account_once_with_its_kind(car: CAR) -> None:
    writers = [
        _writer("commit_author", "named", "user"),
        _writer("commit_committer", "named", "user"),
        _writer("merge_commit_author", "named", "app", "77"),
    ]
    assert (
        " The server reported that the git host links the commits it counted, and their pull requests, to "
        "github app account 77 and github user account 9100001. "
    ) in _written_by(car, writers)


def test_a_machine_user_is_named_as_one(car: CAR) -> None:
    writers = [_writer("commit_author", "named", "machine_user"), _writer("commit_committer", "named", "machine_user")]
    assert "to github machine user account 9100001. The server decided" in _written_by(car, writers)


def test_a_writer_the_git_host_did_not_link_is_named_in_words(car: CAR) -> None:
    writers = [
        _writer("commit_author", "named", "user"),
        _writer("merge_commit_author", "account_of_another_kind"),
        _writer("merge_commit_author", "no_account"),
        _writer("merge_commit_committer", "deleted_account"),
    ]
    assert (
        "to github user account 9100001, a commit author with no account, a deleted account and an account that is "
        "neither a user nor an app, such as an organization. "
    ) in _written_by(car, writers)


def test_a_review_that_counted_no_commit_names_no_writer(car: CAR) -> None:
    start = {"review_starting_point": STARTING_POINT["review_starting_point"] | {"commit": HEAD}}
    counted = {"counted_since": {"commit": HEAD, "earlier_reading": None}, "commits_counted": 0}
    review = _review("reviewed", start | counted | {"written_by": []})
    line = commit_review_line(_keeping(car, review))
    assert " The server counted no commits, so it named no writer. " in line


def test_a_review_without_the_writers_says_the_server_did_not_say(car: CAR) -> None:
    line = commit_review_line(_keeping(car, _review("reviewed", COUNTED)))
    assert " The server did not say who wrote the commits. The server decided this at " in line
