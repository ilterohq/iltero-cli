"""What a record says about the commit review: whether every commit the change ships was reviewed.

The pre-deploy stage keeps the commit review the server served for the change, or the unknown marker in its place.
The commit review line states the server's outcome and the head commit it is about. It names the repository, the
commit the count starts after, and the review starting point with who set it and when. It also names the server's
reading of the git host by its id and digest, and when the server decided. The record is not signed, so the line says
that the outcome is the server's report as the record keeps it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final, assert_never

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.commit_review import (
    MAX_COMMITS_CHECKED,
    BuildCommitNotVerifiedCommit,
    CommitReview,
    CommitsNotReviewed,
    CommitsReviewed,
    CountedSince,
    HeadCommitBeforeReviewStartingPoint,
    NoReviewStartingPoint,
    NotReviewedReason,
    ReviewStartingPointNotInHistory,
    SourceCommitNotVerifiedCommit,
    TooManyCommits,
)
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer

from iltero.assurance.car.accounts import writers_words
from iltero.assurance.car.completeness import left_out_because
from iltero.assurance.run.explain import change_words, plural

# Where to look for the reviews of a change the record does not evidence.
_WHERE_TO_LOOK = "at the change's pull requests and their reviews at the git host"
_LOOK_ELSEWHERE = f"Look {_WHERE_TO_LOOK}"
# What the line says for a record whose kind of work has no pre-deploy stage, such as an image build.
NO_REVIEW_STAGE = "NOT APPLICABLE — a record about {change} has no pre-deploy stage, so it holds no commit review"
# The commit review line of a record that leaves the pre-deploy stage out of scope. ``{why}`` is the reason the record
# gives, in words.
COMMIT_REVIEW_OUT_OF_SCOPE = (
    "NOT EVIDENCED — the pre-deploy stage is out of scope because {why}; look " + _WHERE_TO_LOOK
)
COMMIT_REVIEW_PENDING = f"NOT EVIDENCED — the pre-deploy stage is in scope but has not run. {_LOOK_ELSEWHERE}"
COMMIT_REVIEW_UNKNOWN = (
    "NOT EVIDENCED — the record says the commit review is unknown. Either no pre-deploy check "
    f"read a reply from a server, or the server could not read a commit review. {_LOOK_ELSEWHERE}"
)
COMMIT_REVIEW_NOT_READ = (
    f"NOT EVIDENCED — no pre-deploy check read the commit review, so the record keeps none. {_LOOK_ELSEWHERE}"
)
COMMIT_REVIEW_NOT_KEPT = f"NOT EVIDENCED — the pre-deploy stage kept no commit review. {_LOOK_ELSEWHERE}"
# The most commits not reviewed that the line names. It counts the others.
COMMITS_NAMED: Final = 5

# Why the server found a commit not reviewed, in words.
NOT_REVIEWED_BECAUSE: Final[Mapping[NotReviewedReason, str]] = {
    "no_pull_request": "it was pushed to the branch directly, not merged from a pull request",
    "pull_request_not_merged": "its pull request was not merged",
    "pull_request_not_read_in_full": (
        "the git host did not return all of its pull request's commits, approvals or changed files"
    ),
    "merged_commits_not_one_line": (
        "merging its pull request did not add its commits to the branch as one straight line"
    ),
    "no_qualifying_approval": "its pull request has no approval that counts",
    "approved_after_merge": "its pull request was approved only after the merge",
    "changed_after_approval": "the merge changed files the approved pull request did not",
}

# The outcomes decided from a review starting point, which name it.
_FROM_STARTING_POINT = (
    CommitsReviewed,
    CommitsNotReviewed,
    TooManyCommits,
    ReviewStartingPointNotInHistory,
    HeadCommitBeforeReviewStartingPoint,
)


def _since(counted: CountedSince) -> str:
    """The commit the count starts after, and what it is."""
    earlier = counted.earlier_reading
    if earlier is None:
        return f"the review starting point {counted.commit}"
    return (
        f"commit {counted.commit}, the head commit of the earlier reading {earlier.host_reading_id} "
        f"(digest {earlier.host_reading_digest}, decided at {earlier.decided_at}), which found every commit reviewed"
    )


def _not_reviewed(review: CommitsNotReviewed) -> str:
    named = "; ".join(
        f"{entry.commit}, because {NOT_REVIEWED_BECAUSE[entry.reason]}"
        for entry in review.commits_not_reviewed[:COMMITS_NAMED]
    )
    listed = len(review.commits_not_reviewed)
    more = f". The record's pre-deploy stage lists {listed - COMMITS_NAMED} more" if listed > COMMITS_NAMED else ""
    complete = review.commits_not_reviewed_list_complete
    count = plural(listed, "commit", "commits") if complete else f"at least {listed} commits"
    if not complete:
        more += (
            f". The server listed only the first {listed} it found walking back from the head commit, so more "
            "commits may not have been reviewed"
        )
    return (
        f"NOT REVIEWED — of the {review.commits_counted} commits after {_since(review.counted_since)} up to head "
        f"commit {review.head_commit}, the server reported {count} not reviewed: {named}{more}"
    )


def _outcome(review: CommitReview) -> str:
    """What the server reported, in words."""
    head = review.head_commit
    if isinstance(review, CommitsReviewed) and review.commits_counted == 0:
        return (
            f"REVIEWED — the server reported no commits to check: head commit {head} is {_since(review.counted_since)}"
        )
    if isinstance(review, CommitsReviewed):
        return (
            f"REVIEWED — the server reported every commit reviewed: "
            f"{plural(review.commits_counted, 'commit', 'commits')} after {_since(review.counted_since)} up to "
            f"head commit {head}"
        )
    if isinstance(review, CommitsNotReviewed):
        return _not_reviewed(review)
    if isinstance(review, TooManyCommits):
        return (
            f"COULD NOT DECIDE — the server reported at least {review.commits_counted} commits after "
            f"{_since(review.counted_since)} up to head commit {head}, more than the {MAX_COMMITS_CHECKED} it checks"
        )
    if isinstance(review, NoReviewStartingPoint):
        return (
            "NOT PERFORMED — the server reported that no administrator recorded a review starting point for the "
            f"repository, so it checked no commit up to head commit {head}"
        )
    if isinstance(review, ReviewStartingPointNotInHistory):
        return (
            f"NOT REVIEWED — the server reported that the review starting point {review.review_starting_point.commit} "
            f"is not in the history of head commit {head}, so it had no commits to check"
        )
    if isinstance(review, HeadCommitBeforeReviewStartingPoint):
        return (
            f"NOT REVIEWED — the server reported that head commit {head} is older than the review starting point "
            f"{review.review_starting_point.commit}, so no review covered it"
        )
    if isinstance(review, SourceCommitNotVerifiedCommit):
        return (
            f"NOT REVIEWED — the server reported that the change's source commit is not {head}, the commit it "
            "verified for the job that opened the run"
        )
    if isinstance(review, BuildCommitNotVerifiedCommit):
        return (
            f"NOT REVIEWED — the server reported that the image was not built from {head}, the commit it verified "
            "for its build"
        )
    assert_never(review)


def _starting_point(review: CommitReview) -> str:
    """Who set the review starting point, and when, for an outcome decided from one."""
    if not isinstance(review, _FROM_STARTING_POINT):
        return ""
    start = review.review_starting_point
    return (
        f" The review starting point {start.commit} was set at {start.set_at} by user "
        f"{start.set_by.id}. The record keeps the reason they gave."
    )


def _written_by(review: CommitReview) -> str:
    """Who wrote the commits the server counted, as it reported them, or that it did not say."""
    if isinstance(review.written_by, NotSuppliedByTheServer):
        return " The server did not say who wrote the commits."
    if not review.written_by:
        return " The server counted no commits, so it named no writer."
    return (
        " The server reported that the git host links the commits it counted, and their pull requests, to "
        f"{writers_words(review.written_by)}."
    )


def commit_review_line(car: CAR) -> str:
    """What the record says about the commit review: the server's outcome, or why the record holds none."""
    activity = car.change.activity
    if Stage.PRE_DEPLOY not in ACTIVITIES[activity].stages:
        return NO_REVIEW_STAGE.format(change=change_words(activity))
    if Stage.PRE_DEPLOY not in car.expected_stages:
        return COMMIT_REVIEW_OUT_OF_SCOPE.format(why=left_out_because(car, Stage.PRE_DEPLOY))
    if Stage.PRE_DEPLOY not in car.stages:
        return COMMIT_REVIEW_PENDING
    review = car.stages[Stage.PRE_DEPLOY].commit_review
    if isinstance(review, NotReadByTheStage):
        return COMMIT_REVIEW_NOT_READ
    if isinstance(review, NotSuppliedByTheServer):
        return COMMIT_REVIEW_UNKNOWN
    if review is None:
        return COMMIT_REVIEW_NOT_KEPT
    repository = review.repository
    return (
        f"{_outcome(review)}. The commits are in repository {repository.repository_id} at {repository.host} "
        f"{repository.instance}.{_starting_point(review)}{_written_by(review)} The server decided this at "
        f"{review.decided_at} from its reading {review.host_reading_id} (digest {review.host_reading_digest}) of the "
        "git host. This is the server's report as the record keeps it. The record is not signed, so anyone who can "
        "edit it can change it"
    )
