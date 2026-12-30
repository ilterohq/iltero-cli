"""The pre-deploy stage in a run the server opened: whether an approver is an author of the change."""

from __future__ import annotations

from iltero.assurance.car.completeness import authorization
from iltero.core.exit_codes import ExitCode
from tests.smoke.tracked_vectors import commit_review
from tests.unit.cloud.conftest import RUN_ID, served_approval
from tests.unit.commands.iac.test_iac_check_pre_deploy_tracked import PRE_DEPLOY, _out, _reply, _snapshot
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head

RUN_SUBJECT = {"kind": "run", "id": RUN_ID}
AUTHOR_PERMITTED = {"authorship": "author_permitted_by_policy", "policy_version": "7"}


def test_car_verify_names_the_policy_that_permitted_an_approval_by_an_author(tracked: Tracked) -> None:
    terms = tracked.terms
    terms["run_settings"]["change_author_approvals"] = "counted_by_policy"
    tracked.serve_terms(terms)
    tracked.reply = _reply(tracked, approvals=[served_approval(RUN_SUBJECT, **AUTHOR_PERMITTED)])
    tracked.tracked(stage=PRE_DEPLOY)
    assert "an approval by an author of the change, permitted by policy version 7" in authorization(tracked.record())


def test_car_verify_says_when_the_server_could_not_tell_whether_the_approver_is_an_author(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[served_approval(RUN_SUBJECT)])
    tracked.tracked(stage=PRE_DEPLOY)
    assert "the server could not tell whether the approver is an author of the change" in authorization(
        tracked.record()
    )


def test_car_verify_says_it_in_one_clause_when_the_server_could_tell_neither_who_started_the_run_nor_the_authors(
    tracked: Tracked,
) -> None:
    tracked.reply = _reply(tracked, approvals=[served_approval(RUN_SUBJECT, independence="could_not_tell")])
    tracked.tracked(stage=PRE_DEPLOY)
    assert (
        ", and the server could not tell whether the approver also started the run or this attempt of it, "
        "or is an author of the change"
    ) in authorization(tracked.record())


def test_car_verify_says_nothing_of_authorship_for_an_approver_who_is_not_an_author(tracked: Tracked) -> None:
    tracked.reply = _reply(
        tracked,
        approvals=[served_approval(RUN_SUBJECT, authorship="not_an_author")],
        commit_review=commit_review(_head(tracked.project), "7001"),
    )
    tracked.tracked(stage=PRE_DEPLOY)
    assert "author" not in authorization(tracked.record())


def test_an_approval_that_says_its_approver_is_not_an_author_beside_an_unknown_commit_review_is_refused(
    tracked: Tracked,
) -> None:
    """The commit review the server sent is the unknown marker, so the server cannot have read every author."""
    tracked.reply = _reply(tracked, approvals=[served_approval(RUN_SUBJECT, authorship="not_an_author")])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert "so the server did not read every author" in " ".join(output.split())
    assert _snapshot(_out(tracked)) == before


def test_an_approval_by_an_author_is_refused_when_the_run_s_settings_do_not_count_one(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[served_approval(RUN_SUBJECT, **AUTHOR_PERMITTED)])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR and "do not count an approval by an author" in " ".join(output.split())
    assert _snapshot(_out(tracked)) == before
