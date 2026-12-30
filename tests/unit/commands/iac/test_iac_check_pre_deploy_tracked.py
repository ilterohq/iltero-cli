"""``iltero iac check --stage pre_deploy`` in a run the server opened. The reply come from the server, for this run.

The server is the same fake as in ``test_iac_check_tracked.py``. It serves the
reply of the terms' run and stage, every part unknown, unless a test sets
others. No evaluator runs here.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, change_digest, digest_of
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_plan
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

from iltero.assurance.car.completeness import AUTHORIZATION_APPROVALS_UNKNOWN, AUTHORIZATION_NO_APPROVAL, authorization
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import sha256_of
from tests.conftest import TERRAFORM_FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.unit.cloud.conftest import JOB_ID, RUN_ID, json_response, runner_issues
from tests.unit.cloud.signing import DESCRIPTOR
from tests.unit.commands.iac.test_iac_check_tracked import PLAN, Tracked, _head, _terms
from tests.written_vectors import sample_record

PRE_DEPLOY = ("--stage", "pre_deploy", "--plan", str(PLAN))
# A run other than the one whose plan stage wrote the record.
OTHER_RUN_ID = "0f6b1d7e-4c2a-4e8b-9d3f-5a7c2e1b8f40"
REPLY_PATH = "/v1/assurance/replies"


def _out(tracked: Tracked) -> Path:
    return tracked.tmp_path / "out"


def _snapshot(out: Path) -> dict[str, bytes]:
    return {str(path.relative_to(out)): path.read_bytes() for path in sorted(out.rglob("*")) if path.is_file()}


def _reply(tracked: Tracked, **changes: Any) -> dict[str, Any]:
    return {**tracked.served_reply(), **changes}


def test_pre_deploy_reads_its_reply_from_the_server_and_extends_the_tracked_record(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    car = tracked.record()
    assert set(car.stages) == {Stage.PLAN, Stage.PRE_DEPLOY}
    assert car.stages[Stage.PRE_DEPLOY].coverage.assertions_required.origin == "server_pinned"
    events = [event for event in car.events if event.evaluation.stage is Stage.PRE_DEPLOY]
    assert events and {event.provenance.served_by for event in events} == {"server"}
    assert REPLY_PATH in [request.url.path for request in tracked.server.requests]


def _approval_identity(tracked: Tracked) -> tuple[str, str | None]:
    record = load_record(_out(tracked) / "units" / "root")
    result = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).verification.properties.approval_identity
    return result.state, result.reason


def test_the_record_says_whether_the_change_was_approved_is_unknown_when_the_server_served_the_marker(
    tracked: Tracked,
) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert authorization(tracked.record()) == AUTHORIZATION_APPROVALS_UNKNOWN
    assert _approval_identity(tracked) == ("could_not_decide", "not_supplied_by_the_server")


def test_the_record_says_the_server_reported_no_approval_when_it_served_none(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[])
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert authorization(tracked.record()) == AUTHORIZATION_NO_APPROVAL
    assert _approval_identity(tracked) == ("not_performed", "no_approval_served")


def test_the_contexts_hold_the_reply_the_server_served(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    contexts = list((_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir())
    unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    for path in contexts:
        document = json.loads(path.read_bytes())
        assert (document["approvals"], document["evaluations"]) == (unknown,) * 2
        assert "exceptions" not in document


def test_only_the_pre_deploy_stage_downloads_reply(tracked: Tracked) -> None:
    paths = [request.url.path for request in tracked.server.requests]
    assert paths and REPLY_PATH not in paths  # the plan stage ran in the fixture


@pytest.mark.parametrize(
    "changes",
    [
        {"run_id": "00000000-0000-4000-8000-0000000000ff"},
        # Reply of another stage hold no commit review and no verified source, so the answer has the right shape and
        # names the wrong stage.
        {"stage": "post_deploy", "commit_review": None, "apply_job_details": None, "verified_source": None},
        {"scope": {"stack_id": "00000000-0000-4000-8000-0000000000ff"}},
        {"scope": {"environment_key": "staging"}},
    ],
    ids=["another run", "another stage", "another stack", "another environment"],
)
def test_a_reply_issued_for_anything_else_is_refused_and_the_record_stays(
    tracked: Tracked, changes: dict[str, Any]
) -> None:
    reply = _reply(tracked)
    scope = changes.pop("scope", None)
    reply |= changes
    if scope is not None:
        reply["scope"] = {**reply["scope"], **scope}
    tracked.reply = reply
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "reply issued for another" in output
    assert _snapshot(_out(tracked)) == before


def test_a_reply_issued_for_another_change_is_refused_and_the_record_stays(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, scope={**tracked.served_reply()["scope"], "change_digest": "sha256:" + "a" * 64})
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "sent its reply for change" in output
    assert _snapshot(_out(tracked)) == before


def test_the_reply_request_names_the_unit_and_the_content_its_record_checked(tracked: Tracked) -> None:
    """The plan by its digest, the version of the digest rule and the tool: all the change digest covers."""
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    asked = next(request for request in tracked.server.requests if request.url.path == REPLY_PATH)
    plan = tracked.record().change.plan
    checked = {"kind": "plan", "digest": plan.digest, "digest_version": plan.digest_version, "tool": plan.tool}
    # A job that gives no saved plan file names none. It always names the plan rendered from it, keyed by the run.
    rendered = {"digest": plan.digest, "digest_version": plan.digest_version, "tool": plan.tool}
    sent = json.loads(asked.content)
    # The keyed digests of the plan's addresses are checked in test_iac_check_pre_deploy_addresses.py.
    addresses = sent.pop("addresses_named_in_the_plan")
    assert addresses and all(digest.startswith("hmac-sha256:") for digest in addresses)
    body = {"unit": "root", "checked_content": checked, "saved_plan_file_digest": None, "rendered_plan": rendered}
    assert (asked.method, sent) == ("POST", body)


def test_a_reply_issued_for_this_change_is_accepted(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert tracked.record().change.digest == tracked.served_reply()["scope"]["change_digest"]


def test_a_reply_issued_for_no_change_breaks_the_server_s_shape(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, scope={**tracked.served_reply()["scope"], "change_digest": None})
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert Stage.PRE_DEPLOY not in tracked.record().stages


def test_a_refused_reply_request_says_re_planning_needs_a_new_run(tracked: Tracked) -> None:
    tracked.server.routes[("POST", REPLY_PATH)] = lambda request: json_response(401, {"detail": "refused"})
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED, output
    assert "may already hold other content for unit root" in output and "New content requires a new run" in output
    assert Stage.PRE_DEPLOY not in tracked.record().stages


def test_a_unit_with_no_record_sends_nothing(tracked: Tracked) -> None:
    sent = len(tracked.server.requests)
    code, output = tracked.tracked("--unit", "network", stage=PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT, output
    assert len(tracked.server.requests) == sent


def test_a_record_that_fails_its_checks_sends_nothing(tracked: Tracked) -> None:
    """The first reply request fixes the record's plan for the whole run, so an unverified plan is never sent."""
    car_file = _out(tracked) / "units" / "root" / "car.json"
    document = json.loads(car_file.read_bytes())
    document["change"]["digest"] = "sha256:" + "f" * 64
    car_file.write_bytes(canonical_bytes(document))
    sent = len(tracked.server.requests)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "does not verify" in output
    assert len(tracked.server.requests) == sent


def test_a_record_of_another_environment_sends_nothing(tracked: Tracked) -> None:
    """Spending the identity token can open a run, so a record that cannot belong to the run asked for stops first."""
    sent = len(tracked.server.requests)
    code, output = tracked.run("--environment", "staging", stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "The record is for environment production, not staging" in output
    assert len(tracked.server.requests) == sent


def test_a_record_of_a_local_run_sends_nothing(tracked: Tracked) -> None:
    out = _out(tracked)
    shutil.rmtree(out)
    code, output = tracked.local()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    sent = len(tracked.server.requests)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    # A run the CLI opened leaves the pre-deploy stage out, so its record cannot take one.
    assert code == ExitCode.INVALID_INPUT and "does not expect a pre-deploy stage" in output
    assert LEFT_OUT_BECAUSE["needs_the_server"] in output
    assert len(tracked.server.requests) == sent


def test_a_record_of_another_run_never_reaches_the_reply_request(tracked: Tracked) -> None:
    """The server gave this job another run, so the record's plan must not be fixed in it."""
    terms = _terms(_head(tracked.project), stage="pre_deploy")
    store = terms["artifact_store"]
    if store is not None:
        store["uri_prefix"] = store["uri_prefix"].replace(terms["run_id"], OTHER_RUN_ID)
    tracked.serve_terms({**terms, "run_id": OTHER_RUN_ID})
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and f"but the server gave this job run {OTHER_RUN_ID}" in output
    assert not [request for request in tracked.server.requests if request.url.path == REPLY_PATH]
    assert _snapshot(_out(tracked)) == before


def _approval(subject: dict[str, Any]) -> dict[str, Any]:
    """One approval as the server serves it, of ``subject``."""
    return {
        "id": "approval-1",
        "actor": {"provider": "github", "id": "4242", "account_kind": "user"},
        "roles": [],
        "status": "approved",
        "subject": subject,
        "method": "ci_deployment_review",
        "bound_to": {"ci_run_id": "9001", "ci_run_attempt": 1, "ci_job_id": "deploy"},
        "independence": "independent",
        "authorship": "could_not_tell",
        "policy_version": None,
        "timestamp": "2026-09-16T18:40:00Z",
        "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-16T18:40:00Z"},
    }


@pytest.mark.parametrize(
    ("bound_to", "said"),
    [("missing", "bound_to"), (None, "an approval names the CI job it approved exactly when")],
    ids=["no bound_to", "a CI deployment review bound to no job"],
)
def test_an_approval_that_does_not_name_the_job_it_approved_is_a_malformed_answer(
    tracked: Tracked, bound_to: str | None, said: str
) -> None:
    """A CI deployment review's approval names the CI job it approved. Without it the answer breaks its shape."""
    approval = _approval({"kind": "run", "id": RUN_ID})
    if bound_to == "missing":
        del approval["bound_to"]
    else:
        approval["bound_to"] = bound_to
    tracked.reply = _reply(tracked, approvals=[approval])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR and said in " ".join(output.split()), output
    assert _snapshot(_out(tracked)) == before


def test_the_stage_lists_the_approvals_its_checks_read(tracked: Tracked) -> None:
    approval = _approval({"kind": "run", "id": RUN_ID})
    tracked.reply = _reply(tracked, approvals=[approval])
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    stages = tracked.record().stages
    listed = stages[Stage.PRE_DEPLOY].approvals
    assert listed is not None and [item.model_dump(mode="json") for item in listed] == [approval]
    assert stages[Stage.PLAN].approvals is None


def test_car_verify_says_an_approval_of_a_run_does_not_approve_the_plan(
    tracked: Tracked,
) -> None:
    tracked.reply = _reply(tracked, approvals=[_approval({"kind": "run", "id": RUN_ID})])
    tracked.tracked(stage=PRE_DEPLOY)
    said = authorization(tracked.record())
    assert (
        said.startswith("LISTED, NOT SIGNED")
        and "the server reported approval 'approval-1' by github user account 4242" in said
    )
    assert "through the CI system's deployment review, which verifies no role" in said
    assert f"approving run {RUN_ID}, which does not approve the content of its plan" in said


def test_car_verify_names_the_policy_that_permitted_a_self_approval(tracked: Tracked) -> None:
    approval = _approval({"kind": "run", "id": RUN_ID}) | {
        "independence": "self_permitted_by_policy",
        "policy_version": "7",
    }
    tracked.reply = _reply(tracked, approvals=[approval])
    tracked.tracked(stage=PRE_DEPLOY)
    assert "a self-approval permitted by policy version 7" in authorization(tracked.record())


def test_car_verify_names_the_kind_of_the_approver_s_account(tracked: Tracked) -> None:
    approval = _approval({"kind": "run", "id": RUN_ID})
    tracked.reply = _reply(tracked, approvals=[approval | {"actor": approval["actor"] | {"account_kind": "app"}}])
    tracked.tracked(stage=PRE_DEPLOY)
    assert "by github app account 4242" in authorization(tracked.record())


def test_car_verify_says_when_the_server_could_not_tell_whether_the_approver_started_the_run(
    tracked: Tracked,
) -> None:
    approval = _approval({"kind": "run", "id": RUN_ID}) | {"independence": "could_not_tell"}
    tracked.reply = _reply(tracked, approvals=[approval])
    tracked.tracked(stage=PRE_DEPLOY)
    assert "the server could not tell whether the approver also started the run or this attempt of it" in authorization(
        tracked.record()
    )


def test_the_report_calls_listed_approvals_the_writer_s_claim(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[_approval({"kind": "run", "id": RUN_ID})])
    tracked.tracked(stage=PRE_DEPLOY)
    record = load_record(_out(tracked) / "units" / "root")
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).verification
    assert dict(report.properties)["approval_identity"].model_dump() == {
        "state": "claimed_by_record",
        "reason": "approvals_listed",
        "detail": None,
    }


def test_an_approval_of_the_unit_s_own_change_is_read_and_named(tracked: Tracked) -> None:
    car = tracked.record()
    own = car.change.digest
    assert own == change_digest("iac_change", "root", car.subject.environment_name, _checked(car.change.plan.digest))
    tracked.reply = _reply(tracked, approvals=[_approval({"kind": "change", "digest": own})])
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert f"approving change {own}" in authorization(tracked.record())


def test_a_served_marker_is_kept_and_lists_no_approval(tracked: Tracked) -> None:
    tracked.tracked(stage=PRE_DEPLOY)
    kept = tracked.record().stages[Stage.PRE_DEPLOY]
    assert isinstance(kept.approvals, NotSuppliedByTheServer) and kept.listed_approvals == []


def test_each_input_names_the_run_the_server_issued(tracked: Tracked) -> None:
    tracked.tracked(stage=PRE_DEPLOY)
    contexts = list((_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir())
    assert contexts and all(json.loads(path.read_bytes())["run"] == {"id": RUN_ID} for path in contexts)


@pytest.mark.parametrize(
    ("approvals", "said"),
    [
        ([{"kind": "run", "id": "0" * 8 + "-0000-4000-8000-" + "0" * 12}], "for a different change or run"),
        ([{"kind": "run", "id": RUN_ID}, {"kind": "run", "id": RUN_ID}], "the same approval twice"),
    ],
    ids=["another-run", "twice"],
)
def test_approvals_a_record_could_not_list_are_refused(
    tracked: Tracked, approvals: list[dict[str, Any]], said: str
) -> None:
    tracked.reply = _reply(tracked, approvals=[_approval(subject) for subject in approvals])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and said in output
    assert _snapshot(_out(tracked)) == before


def test_a_fact_that_looks_like_a_secret_stops_the_stage_and_names_where(tracked: Tracked) -> None:
    """Redaction would hide it, and the hidden item is no longer an approval, so the stage stops and says why."""
    approval = _approval({"kind": "run", "id": RUN_ID}) | {"id": "ilt_" + "a" * 20}
    tracked.reply = _reply(tracked, approvals=[approval])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "looks like a secret at approvals" in output
    assert _snapshot(_out(tracked)) == before


def test_the_report_says_a_tracked_run_relied_on_none_of_the_exceptions_it_was_served(tracked: Tracked) -> None:
    """The plan stage kept the server's exceptions, none of which covered a failure, and the kept copy holds."""
    tracked.tracked(stage=PRE_DEPLOY)
    record = load_record(_out(tracked) / "units" / "root")
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).verification
    assert dict(report.properties)["exceptions"].model_dump() == {
        "state": "claimed_by_record",
        "reason": "served_exceptions_not_relied_on",
        "detail": None,
    }


def test_an_approval_of_another_change_is_refused_and_the_record_stays(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[_approval({"kind": "change", "digest": "sha256:" + "0" * 64})])
    before = _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "for a different change or run" in output
    assert _snapshot(_out(tracked)) == before


def test_a_reply_that_breaks_the_server_s_own_shape_is_refused(tracked: Tracked) -> None:
    tracked.reply = _reply(tracked, approvals=[{"id": "approval-1"}])
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert Stage.PRE_DEPLOY not in tracked.record().stages


def test_a_reply_download_that_fails_never_falls_back_to_a_run_of_its_own(tracked: Tracked) -> None:
    tracked.server.routes[("POST", REPLY_PATH)] = lambda request: json_response(503, {"detail": "busy"})
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED, output
    assert Stage.PRE_DEPLOY not in tracked.record().stages


def test_a_busy_reply_request_is_sent_again_with_the_same_body(tracked: Tracked) -> None:
    """The request only reads, so it may be sent again when Iltero Platform asks the CLI to wait."""
    served = tracked.server.routes[("POST", REPLY_PATH)]
    busy = [json_response(503, {"detail": "busy"}, {"Retry-After": "0"})]
    tracked.server.routes[("POST", REPLY_PATH)] = lambda request: busy.pop() if busy else served(request)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    bodies = [request.content for request in tracked.server.requests if request.url.path == REPLY_PATH]
    assert len(bodies) == 2 and bodies[0] == bodies[1]


def test_upload_at_pre_deploy_sends_the_stage_s_results_and_the_record(tracked: Tracked) -> None:
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload", stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert [request.url.path for request in server.requests] == ["/v1/assurance/records", "/v1/assurance/events"]
    sent = json.loads(server.requests[1].content)
    assert (sent["run_id"], sent["stage"]) == (RUN_ID, "pre_deploy")
    # The server matches the checks with the server's reply it served by this digest.
    assert sent["reply_digest"] == digest_of(tracked.served_reply())


def test_the_record_keeps_no_envelope_of_the_reply(tracked: Tracked) -> None:
    """The server reply is the server's message. The upload names its digest; the record does not."""
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    document = json.loads((tracked.tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    assert "reply_received" not in document["stages"]["pre_deploy"]
    assert tracked.record().stages[Stage.PRE_DEPLOY].enforcement_mode == "enforcing"


def _checked(plan_digest: str) -> dict[str, str]:
    """The checked content a Terraform plan with ``plan_digest`` names, as the change digest takes it."""
    content: dict[str, str] = checked_plan(plan_digest, "1", "terraform").model_dump(mode="json")
    return content


def test_the_stage_keeps_the_marker_when_the_server_served_the_marker(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    stages = tracked.record().stages
    assert isinstance(stages[Stage.PRE_DEPLOY].commit_review, NotSuppliedByTheServer)
    assert stages[Stage.PLAN].commit_review is None
    contexts = (_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir()
    unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert all(json.loads(path.read_bytes())["commit_review"] == unknown for path in contexts)


def test_the_stage_keeps_the_commit_review_the_server_served(tracked: Tracked) -> None:
    repository = {"host": "github", "instance": "github.com", "repository_id": "7001"}
    review = {
        "outcome": "no_review_starting_point",
        "host_reading_id": "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "host_reading_digest": "sha256:" + "9" * 64,
        "decided_at": "2026-09-16T18:29:00Z",
        "repository": repository,
        "head_commit": _head(tracked.project),
        "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
    }
    tracked.reply = _reply(tracked, commit_review=review)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    kept = tracked.record().stages[Stage.PRE_DEPLOY].commit_review
    # The stage keeps the whole review, its head commit and when it was decided included.
    assert kept is not None and kept.model_dump(mode="json", by_alias=True) == review
    contexts = (_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir()
    assert all(json.loads(path.read_bytes())["commit_review"] == review for path in contexts)


def test_every_pre_deploy_input_holds_the_verified_source_the_server_served(tracked: Tracked) -> None:
    served = tracked.verified_source()
    tracked.reply = _reply(tracked, verified_source=served)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    contexts = list((_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir())
    assert contexts
    assert all(json.loads(path.read_bytes())["verified_source"] == served for path in contexts)
    assert served["job_definition"]["path"] == ".github/workflows/deploy.yml"


_ANOTHER_PIPELINE_DEFINITION = "a pipeline definition for this stage's job that differs from this job's"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"commit": "d" * 40}, "a different CI job for this stage from this job"),
        ({"repository_id": "1"}, "a different CI job for this stage from this job"),
        ({"ci_run_id": "1"}, "a different CI job for this stage from this job"),
        ({"ci_run_attempt": 2}, "a different CI job for this stage from this job"),
        ({"job_definition": {"commit": "d" * 40}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"path": ".github/workflows/other.yml"}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"ref": "refs/heads/other"}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"repository": "acme/other"}}, _ANOTHER_PIPELINE_DEFINITION),
    ],
    ids=[
        "commit",
        "repository",
        "ci_run",
        "ci_run_attempt",
        "job_workflow_commit",
        "job_workflow_path",
        "job_workflow_ref",
        "job_workflow_repository",
    ],
)
def test_a_verified_source_that_is_not_this_pre_deploy_job_s_is_refused(
    tracked: Tracked, changes: dict[str, Any], message: str
) -> None:
    served = tracked.verified_source()
    if "job_definition" in changes:
        served["job_definition"] = served["job_definition"] | changes["job_definition"]
    else:
        served |= changes
    tracked.reply = _reply(tracked, verified_source=served)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and message in output


def test_every_pre_deploy_input_holds_the_unknown_marker_when_the_server_could_not_supply_the_verified_source(
    tracked: Tracked,
) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    contexts = list((_out(tracked) / "units" / "root" / "pre_deploy" / "contexts").iterdir())
    assert contexts
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert all(json.loads(path.read_bytes())["verified_source"] == marker for path in contexts)


def _serve_apply_job_details_and_review(tracked: Tracked, *, issued_in_hours: int, decided_in_hours: int) -> None:
    """Serve reply about this job, issued ``issued_in_hours`` from now, and a commit review decided
    ``decided_in_hours`` from now. Both times are after the runner's clock, which the plan stage read."""
    accepted_at, issued_at, decided_at = (
        (datetime.now(UTC) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for hours in (issued_in_hours - 1, issued_in_hours, decided_in_hours)
    )
    served = _reply(tracked)
    plan = tracked.record().change.plan
    apply_job = sample_record("iac/tracked_run_deployed.json")["stages"]["pre_deploy"]["apply_job_details"] | {
        "accepted_plan_stage_record": {
            "run_id": served["run_id"],
            "change_digest": served["scope"]["change_digest"],
            "plan_digest": plan.digest,
            "artifact_digest": plan.artifact_digest,
        },
        "pinned_plan_digest": plan.digest,
        "apply_job": {
            "ci_run_id": tracked.terms["ci_identity"]["ci_run_id"],
            "ci_run_attempt": 1,
            "ci_job_id": tracked.terms["ci_identity"]["ci_job_id"],
        },
        "flow": "plan_and_apply_in_one_job",
        "received_plan_file_digest": None,
        "rendered_plan": None,
        "plan_stage_record_accepted_at": accepted_at,
        "reply_issued_at": issued_at,
    }
    review = {
        "outcome": "no_review_starting_point",
        "host_reading_id": "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "host_reading_digest": "sha256:" + "9" * 64,
        "decided_at": decided_at,
        "repository": {"host": "github", "instance": "github.com", "repository_id": "7001"},
        "head_commit": _head(tracked.project),
        "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
    }
    tracked.reply = served | {"issued_at": issued_at, "commit_review": review, "apply_job_details": apply_job}


def test_a_review_decided_after_the_time_the_server_gave_with_the_apply_job_s_details_stops_the_stage_with_9(
    tracked: Tracked,
) -> None:
    """The stage's reference time is the time the server issued the apply job's details. A review decided after it is
    refused, and the message names the server's time, not the runner's clock."""
    _serve_apply_job_details_and_review(tracked, issued_in_hours=2, decided_in_hours=3)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "which the server gave with its reply" in " ".join(output.split())
    assert not (_out(tracked) / "units" / "root" / "pre_deploy").exists()


def test_a_review_decided_after_the_runner_s_clock_but_by_the_server_s_time_is_kept(tracked: Tracked) -> None:
    """A review decided after the runner's clock, but no later than the time the server issued the apply job's
    reply, is decided by the stage's reference time. The stage keeps it."""
    _serve_apply_job_details_and_review(tracked, issued_in_hours=2, decided_in_hours=1)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    pre_deploy = tracked.record().stages[Stage.PRE_DEPLOY]
    assert pre_deploy.reference_time.source == "server"
    assert pre_deploy.commit_review is not None and not isinstance(pre_deploy.commit_review, NotSuppliedByTheServer)


def test_run_settings_without_the_apply_job_s_checks_are_refused_and_name_each_missing_one(tracked: Tracked) -> None:
    missing = sorted(IAC_CHANGE.always_evaluated[Stage.PRE_DEPLOY])[:2]
    owed = [(a.id, a.version, a.digest) for a in DESCRIPTOR.assertions if a.id not in missing]
    pins = {
        "required_assertions": [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed],
        "required_assertion_digest": required_assertion_digest(owed),
    }
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy", **pins))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and f"do not include {', '.join(missing)}," in " ".join(output.split())


def test_the_reply_request_names_the_saved_plan_file_the_job_gave_by_its_digest(
    tracked: Tracked, tmp_path: Path
) -> None:
    saved = tmp_path / "plan.bin"
    saved.write_bytes(b"the saved plan file the job will apply")
    tracked.tracked(stage=(*PRE_DEPLOY, "--saved-plan", str(saved)))
    asked = next(request for request in tracked.server.requests if request.url.path == REPLY_PATH)
    assert json.loads(asked.content)["saved_plan_file_digest"] == "sha256:" + sha256_of(saved)


def test_the_pre_deploy_stage_without_the_rendered_plan_is_a_usage_error_before_any_token_or_request(
    tracked: Tracked,
) -> None:
    asked = runner_issues(tracked.monkeypatch, {"check_run_id": int(JOB_ID)})
    sent, before = len(tracked.server.requests), _snapshot(_out(tracked))
    code, output = tracked.tracked(stage=("--stage", "pre_deploy"))
    assert code == ExitCode.USAGE_ERROR, output
    assert (
        "The pre-deploy stage requires --plan. Give the plan the IaC tool renders from the saved plan file the job "
        "will apply. For example, run `terraform show -json PLANFILE`."
        in " ".join(output.replace("\u2502", " ").split())
    )
    assert asked == [] and len(tracked.server.requests) == sent and _snapshot(_out(tracked)) == before


def test_a_run_that_plans_and_applies_in_one_job_is_given_the_rendered_plan_and_reports_it(tracked: Tracked) -> None:
    _serve_apply_job_details_and_review(tracked, issued_in_hours=2, decided_in_hours=1)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    asked = next(request for request in tracked.server.requests if request.url.path == REPLY_PATH)
    plan = tracked.record().change.plan
    assert json.loads(asked.content)["rendered_plan"] == {
        "digest": plan.digest,
        "digest_version": plan.digest_version,
        "tool": plan.tool,
    }


def test_a_rendered_plan_that_is_not_the_evaluated_plan_is_refused_once_the_run_token_arrives(
    tracked: Tracked,
) -> None:
    """The rendered plan's digest is keyed with the run's key, which comes with the run token. The CLI compares it
    then, and asks for nothing else: no bundle and no reply."""
    sent = len(tracked.server.requests)
    before = _snapshot(_out(tracked))
    other = TERRAFORM_FIXTURES / "plan-move.json"
    code, output = tracked.tracked(stage=(*PRE_DEPLOY, "--plan", str(other)))
    assert code == ExitCode.INTEGRITY_FAILED and "content differs from the plan the plan stage checked" in " ".join(
        output.split()
    )
    asked = [request.url.path for request in tracked.server.requests[sent:]]
    assert len(asked) == 1 and asked[0] == "/v1/runs/tokens" and REPLY_PATH not in asked
    assert _snapshot(_out(tracked)) == before


def test_a_saved_plan_file_that_is_not_the_one_the_plan_stage_checked_is_refused_before_the_server_is_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    evaluated, other = tmp_path / "evaluated.bin", tmp_path / "other.bin"
    evaluated.write_bytes(b"the saved plan file the plan stage was given")
    other.write_bytes(b"another saved plan file")
    job = Tracked(tmp_path, monkeypatch, capsys)
    code, output = job.tracked(stage=("--stage", "plan", "--plan", str(PLAN), "--saved-plan", str(evaluated)))
    assert code == ExitCode.COVERAGE_GAP, output
    job.serve_terms(_terms(_head(job.project), stage="pre_deploy"))
    sent = len(job.server.requests)
    before = _snapshot(_out(job))
    code, output = job.tracked(stage=(*PRE_DEPLOY, "--saved-plan", str(other)))
    assert code == ExitCode.INTEGRITY_FAILED and "is not the saved plan file the plan stage checked" in " ".join(
        output.split()
    )
    assert len(job.server.requests) == sent and _snapshot(_out(job)) == before


def test_the_rendered_plan_of_the_evaluated_plan_is_accepted(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=(*PRE_DEPLOY, "--plan", str(TERRAFORM_FIXTURES / "plan-create.json")))
    assert code == ExitCode.COVERAGE_GAP, output


@pytest.mark.parametrize("option", ["--saved-plan", "--plan"])
@pytest.mark.parametrize("problem", ["missing", "a link"])
def test_an_unreadable_or_linked_apply_job_file_is_refused_before_the_server_is_asked(
    tracked: Tracked, tmp_path: Path, option: str, problem: str
) -> None:
    sent = len(tracked.server.requests)
    given = tmp_path / "given"
    if problem == "a link":
        given.symlink_to(TERRAFORM_FIXTURES / "plan-create.json")
    code, output = tracked.tracked(stage=(*PRE_DEPLOY, option, str(given)))
    assert code == ExitCode.INVALID_INPUT, output
    assert len(tracked.server.requests) == sent


def test_an_advisory_run_whose_server_could_not_supply_the_apply_job_s_details_keeps_the_marker_and_the_runner_s_clock(
    tracked: Tracked,
) -> None:
    """No evaluator runs here, so the stage exits 6 in any mode. The smoke test
    ``test_advisory_run_settings_never_waive_an_apply_job_check_that_is_undecided`` in
    ``tests/smoke/iac/test_pre_deploy.py`` proves that advisory mode does not waive the apply job's checks."""
    advisory = {"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True}
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy", policy=advisory))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.COVERAGE_GAP, output
    pre_deploy = tracked.record().stages[Stage.PRE_DEPLOY]
    assert isinstance(pre_deploy.apply_job_details, NotSuppliedByTheServer)
    # With the marker, the stage keeps the runner's clock.
    assert pre_deploy.reference_time.source == "runner_clock"


# A check the server added to the list that stops the stage in advisory mode, which no activity fixes.
ADDED_CHECK = "ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"


def test_the_record_and_the_summary_keep_the_list_of_checks_the_server_served(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every stage before the deployment of a run names the same list, so the server serves it at both."""
    served = sorted([ADDED_CHECK, *IAC_CHANGE.enforced_in_advisory_mode])
    job = Tracked(tmp_path, monkeypatch, capsys)
    for stage in ("plan", "pre_deploy"):
        job.serve_terms(_terms(_head(job.project), stage=stage, checks_enforced_in_advisory_mode=served))
        stage_arguments = PRE_DEPLOY if stage == "pre_deploy" else ("--stage", "plan", "--plan", str(PLAN))
        code, output = job.tracked(stage=stage_arguments)
        assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE, ExitCode.OK), output
    assert job.record().stages[Stage.PRE_DEPLOY].checks_enforced_in_advisory_mode == served
    summary = json.loads((tmp_path / "out" / "units" / "root" / "pre_deploy" / "summary.json").read_bytes())
    assert summary["checks_enforced_in_advisory_mode"] == served
