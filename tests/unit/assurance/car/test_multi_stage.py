"""Reading back a record with two stages: verify, replay's checks and the bundle, one rule at a time.

The record is written by the real command, plan stage then post-deploy, with
no evaluator. Replay's re-evaluation needs the evaluator; it is covered in
``tests/smoke/iac/test_post_deploy.py``.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID, BUILT_FROM_RUN_COMMIT_ID
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import ACTIVITIES, IAC_CHANGE
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.tools.terraform import DeposedDelete

from iltero import cli
from iltero.assurance.car import claims as claims_module
from iltero.assurance.car import verify as verify_module
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_package import write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.rederive import rederive
from iltero.assurance.car.replay import compiler_skew
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.model import Paragraph, Table
from iltero.assurance.car.report.rechecked import stage_code
from iltero.assurance.car.report.sections import (
    ADVISORY_BLOCKED,
    ADVISORY_STAGE,
    FAILS_THE_STEP,
    IN_ADVISORY_MODE,
    WHO_ALLOWED,
    advisory_blocked_by,
    happened_section,
    unapproved_deployment,
    waived,
)
from iltero.assurance.car.report.text import MAX_CHANGES
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.car.scope import NOT_RETAINED, expected_subjects
from iltero.assurance.car.stage_inputs import stage_inputs
from iltero.assurance.car.verified import verify_record
from iltero.assurance.context.subjects import subject_ref, unit_subject_identity
from iltero.assurance.iac.car.binding import BINDING_NOT_CHECKED, binding_problems, deployment_line, plan_binding
from iltero.assurance.iac.run import plan_stage, post_deploy_stage
from iltero.assurance.iac.settled import UNSETTLED
from iltero.assurance.run.enforcement import ADVISORY
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source
from tests.stage_outcomes import with_outcome
from tests.unit.assurance.car.conftest import with_pre_deploy_stage

APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture applies started on 2026-09-23 (UTC). A plan stage has to run before its apply starts.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"


def _never_read(path: Path) -> tuple[str, ...]:
    raise AssertionError("a compiled rule is re-derived, never read back by the evaluator")


@pytest.fixture
def out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Path:
    """The ``--out`` of a plan stage over ``create``, then a post-deploy stage over the ``change`` apply."""
    monkeypatch.chdir(git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"))
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(post_deploy_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    target = tmp_path / "out"

    def run(*argv: str) -> None:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", *argv])
        cli._run()
        capsys.readouterr()

    run("--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(target))
    files = ("--apply-log", str(APPLY / "change.apply.ndjson"), "--state", str(APPLY / "change.state.json"))
    run("--stage", "post_deploy", "--plan", str(APPLY / "change.plan.json"), *files, "--out", str(target))
    return target


@pytest.fixture
def record(out: Path) -> Record:
    return load_record(out / "units" / "root")


def _claim(record: Record, key: str) -> str:
    return next(
        claim.value
        for claim in verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).claims
        if claim.key == key
    )


def _verdict(value: str, reason: str | None) -> str:
    """A verdict as a sentence names it, built from the contract's words."""
    words = DISPLAY_WORDS.verdicts[value]
    word = words.word[:1].lower() + words.word[1:]
    if reason is None:
        return word
    why = words.reasons[reason].text.rstrip(".")
    return f"{word} ({why[:1].lower()}{why[1:]})"


def test_a_record_with_both_stages_verifies(record: Record) -> None:
    assert list(record.car.stages) == [Stage.PLAN, Stage.POST_DEPLOY]
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_verify_says_the_binding_check_was_not_decided_and_why(record: Record) -> None:
    line = _claim(record, "plan_binding")
    assert line.startswith(
        "NOT DECIDED — the check that compares the two plans was not evaluated (evaluator unavailable)"
    )
    assert line.endswith("Whether the applied plan is the checked plan is unknown")


def test_verify_says_the_binding_was_not_checked_only_before_post_deploy(record: Record) -> None:
    stages = {Stage.PLAN: record.car.stages[Stage.PLAN]}
    events = [e for e in record.car.events if e.assertion.id != APPLIED_PLAN_MATCHES_ID]
    plan_only = record.car.model_copy(
        update={"stages": stages, "events": events, "change": record.car.change.model_copy(update={"deployment": None})}
    )
    assert plan_binding(plan_only) == BINDING_NOT_CHECKED and binding_problems(plan_only) == []


def test_a_post_deploy_stage_without_its_binding_check_is_a_problem_not_an_answer(record: Record) -> None:
    events = [e for e in record.car.events if e.assertion.id != APPLIED_PLAN_MATCHES_ID]
    assert binding_problems(record.car.model_copy(update={"events": events}))


def test_two_binding_checks_or_one_about_another_subject_are_a_problem(record: Record) -> None:
    (binding,) = [e for e in record.car.events if e.assertion.id == APPLIED_PLAN_MATCHES_ID]
    twice = record.car.model_copy(update={"events": [*record.car.events, binding]})
    network = [unit_subject_identity("network")]
    subject = binding.subject.model_copy(
        update={"identities": network, "key": subject_ref(TargetKind.DEPLOYMENT, network).key}
    )
    other = binding.model_copy(update={"subject": subject})
    elsewhere = record.car.model_copy(update={"events": [other if e is binding else e for e in record.car.events]})
    assert binding_problems(record.car) == []
    assert binding_problems(twice) and binding_problems(elsewhere)


def test_a_binding_rule_other_than_the_shipped_one_fails_verification(
    record: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verify_module, "shipped_check_digest", lambda assertion_id: "sha256:" + "a" * 64)
    wheres = [
        problem.where
        for problem in verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    ]
    assert APPLIED_PLAN_MATCHES_ID in wheres


def test_a_shipped_check_the_record_s_activity_does_not_evaluate_there_fails_verification(
    record: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The binding check is shipped, but an activity that evaluates another check at post-deploy makes it foreign."""
    other = dataclasses.replace(IAC_CHANGE, always_evaluated={Stage.POST_DEPLOY: BUILT_FROM_RUN_COMMIT_ID})
    monkeypatch.setattr(verify_module, "ACTIVITIES", {**ACTIVITIES, IAC_CHANGE.name: other})
    wheres = [
        problem.where
        for problem in verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    ]
    assert APPLIED_PLAN_MATCHES_ID in wheres


def test_verify_says_what_the_apply_did(record: Record) -> None:
    deployment = record.car.change.deployment
    assert deployment is not None
    applied = sum(1 for change in deployment.apply.changes if change.outcome == "applied")
    line = _claim(record, "deployment")
    assert (
        line.startswith(f"{plural(len(deployment.apply.changes), 'change', 'changes')}: ")
        and f"{applied} applied" in line
    )


def test_verify_gives_one_coverage_line_per_stage(record: Record) -> None:
    line = _claim(record, "coverage")
    said = "; post_deploy: 1 assertion from the project's files, over 1 subject (the deployment of the unit)"
    assert line.startswith("plan: ") and said in line


def test_every_stage_keeps_its_own_summary(out: Path) -> None:
    unit = out / "units" / "root"
    assert (unit / "plan" / "summary.json").is_file() and (unit / "post_deploy" / "summary.json").is_file()


def test_the_kept_applied_plan_and_apply_log_reading_are_named_by_their_part(record: Record) -> None:
    names = {ref.ref_id for ref in record.car.evidence_refs}
    assert {"post_deploy/applied-plan", "post_deploy/apply-log-reading"} <= names


def test_replay_re_derives_the_rules_of_each_stage_on_their_own(record: Record) -> None:
    rules = rederive(record, _never_read)
    assert rules.problems == []
    assert rules.stages[Stage.POST_DEPLOY] == (APPLIED_PLAN_MATCHES_ID,)
    assert APPLIED_PLAN_MATCHES_ID not in rules.stages[Stage.PLAN]


def test_the_one_subject_of_a_post_deploy_rule_is_the_unit_s_deployment(record: Record) -> None:
    expected, unknown = expected_subjects(record, rederive(record, _never_read), None)
    assert unknown == [] and expected[APPLIED_PLAN_MATCHES_ID] == {"root"}


def test_a_stage_that_counts_its_subjects_another_way_is_a_difference_not_skipped(record: Record) -> None:
    stage = record.car.stages[Stage.POST_DEPLOY]
    scope = stage.coverage.subjects_in_scope.model_copy(update={"counted_from": "some_future_basis"})
    coverage = stage.coverage.model_copy(update={"subjects_in_scope": scope})
    stages = {**record.car.stages, Stage.POST_DEPLOY: stage.model_copy(update={"coverage": coverage})}
    other = dataclasses.replace(record, car=record.car.model_copy(update={"stages": stages}))
    _, (difference,) = expected_subjects(other, rederive(record, _never_read), None)
    assert (difference.stage, difference.field) == ("post_deploy", "scope")


def test_without_the_retained_plan_the_plan_stage_s_scope_is_a_difference(record: Record) -> None:
    plan = record.car.change.plan.model_copy(update={"context_digest": "sha256:" + "b" * 64})
    other = dataclasses.replace(
        record, car=record.car.model_copy(update={"change": record.car.change.model_copy(update={"plan": plan})})
    )
    _, (difference,) = expected_subjects(other, rederive(record, _never_read), None)
    assert (difference.stage, difference.replayed) == ("plan", NOT_RETAINED)


def test_post_deploy_inputs_carry_the_deployment_the_record_describes(record: Record) -> None:
    assert stage_inputs(record) == []
    deployment = record.car.change.deployment
    assert deployment is not None
    other = deployment.model_copy(update={"apply": deployment.apply.model_copy(update={"timing": None})})
    altered = dataclasses.replace(
        record, car=record.car.model_copy(update={"change": record.car.change.model_copy(update={"deployment": other})})
    )
    (difference,) = stage_inputs(altered)
    assert (difference.stage, difference.assertion_id, difference.field) == (
        "post_deploy",
        APPLIED_PLAN_MATCHES_ID,
        "deployment",
    )


def test_a_post_deploy_input_cut_from_another_plan_is_a_difference(record: Record) -> None:
    plan = record.car.change.plan.model_copy(update={"digest": "sha256:" + "c" * 64})
    other = dataclasses.replace(
        record, car=record.car.model_copy(update={"change": record.car.change.model_copy(update={"plan": plan})})
    )
    (difference,) = stage_inputs(other)
    assert (difference.field, difference.recorded) == ("plan.digest", digest_of("sha256:" + "c" * 64))


def test_a_post_deploy_input_the_record_does_not_retain_is_a_difference(record: Record) -> None:
    refs = [ref for ref in record.car.evidence_refs if "/post_deploy/contexts/" not in ref.path]
    other = dataclasses.replace(record, car=record.car.model_copy(update={"evidence_refs": refs}))
    (difference,) = stage_inputs(other)
    assert difference.replayed == NOT_RETAINED


def test_a_rule_named_by_two_stages_is_refused_when_re_derived(record: Record) -> None:
    plan = record.car.stages[Stage.PLAN]
    post = record.car.stages[Stage.POST_DEPLOY].model_copy(update={"assertions": plan.assertions})
    doubled = dataclasses.replace(
        record, car=record.car.model_copy(update={"stages": {**record.car.stages, Stage.POST_DEPLOY: post}})
    )
    problems = rederive(doubled, _never_read).problems
    assert problems and all("more than once" in problem.message for problem in problems)


def test_a_stage_compiled_by_another_version_is_named(record: Record) -> None:
    stage = record.car.stages[Stage.POST_DEPLOY]
    older = stage.model_copy(update={"compiler": stage.compiler.model_copy(update={"version": "0.0.0"})})
    stages = {**record.car.stages, Stage.POST_DEPLOY: older}
    (problem,) = compiler_skew(record.car.model_copy(update={"stages": stages}))
    assert problem.where == "stages.post_deploy.compiler"


def test_a_bundle_refuses_two_stages_that_name_the_same_assertion_file(record: Record, tmp_path: Path) -> None:
    plan = record.car.stages[Stage.PLAN]
    post = record.car.stages[Stage.POST_DEPLOY].model_copy(update={"assertions": plan.assertions})
    stages = {**record.car.stages, Stage.POST_DEPLOY: post}
    doubled = record.car.model_copy(update={"stages": stages})
    with pytest.raises(IntegrityError, match="name this assertion file more than once"):
        write_record_package(doubled, source_root=record.root, dest=tmp_path / "bundle")


def test_a_binding_answer_not_given_by_the_evaluator_is_a_problem(record: Record) -> None:
    """With no evaluator the check was not evaluated; a record that turns that into a pass is refused."""
    events = [
        e.model_copy(update={"evaluation": e.evaluation.model_copy(update={"status": "pass", "status_reason": None})})
        if e.assertion.id == APPLIED_PLAN_MATCHES_ID
        else e
        for e in record.car.events
    ]
    forged = record.car.model_copy(update={"events": events})
    assert binding_problems(forged) == [(APPLIED_PLAN_MATCHES_ID, "the binding answer must come from the evaluator")]
    assert plan_binding(forged).startswith(
        "NOT DECIDED — the check that compares the two plans does not agree with the record"
    )


def test_an_index_this_version_cannot_read_is_a_problem_not_a_crash(record: Record) -> None:
    plan = record.car.stages[Stage.PLAN]
    events_ref = plan.events
    assertions = plan.assertions.model_copy(update={"digest": events_ref.digest, "index": events_ref.path})
    stages = {**record.car.stages, Stage.PLAN: plan.model_copy(update={"assertions": assertions})}
    other = dataclasses.replace(record, car=record.car.model_copy(update={"stages": stages}))
    messages = [problem.message for problem in verify_module._assertions(other)]
    assert "is not a plan assertion index this version can read" in messages


def test_the_coverage_line_follows_the_order_stages_run(record: Record) -> None:
    reversed_stages = dict(reversed(list(record.car.stages.items())))
    line = claims_module._coverage(record.car.model_copy(update={"stages": reversed_stages}))
    assert line.index("plan:") < line.index("post_deploy:")


def test_verify_counts_the_deletes_of_deposed_objects_apart(record: Record) -> None:
    """An old copy a replacement set aside is not a resource of its own, so it is not a change of its own."""
    deployment = record.car.change.deployment
    assert deployment is not None
    gone = DeposedDelete(address=deployment.apply.changes[-1].address, key="bb9fd791", outcome="applied")
    tool_data = deployment.apply.tool_data.model_copy(update={"deposed": [gone]})
    apply = deployment.apply.model_copy(update={"tool_data": tool_data})
    car = record.car.model_copy(
        update={
            "change": record.car.change.model_copy(
                update={"deployment": deployment.model_copy(update={"apply": apply})}
            )
        }
    )
    line = deployment_line(car)
    assert line.startswith(f"{plural(len(deployment.apply.changes), 'change', 'changes')}: ")
    assert line.endswith("; 1 deposed object: 1 applied")


def _report_text(record: Record) -> str:
    return render_markdown(
        build_report(
            record,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        )
    )


def test_the_report_lists_the_stages_in_the_order_they_run(record: Record) -> None:
    """The record keeps its stages sorted by name, so post-deploy would come first if the report followed it."""
    reordered = dataclasses.replace(
        record, car=record.car.model_copy(update={"stages": dict(sorted(record.car.stages.items(), reverse=True))})
    )
    happened = next(
        s
        for s in build_report(
            reordered,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ).sections
        if s.question == "What happened?"
    )
    (stages, *_) = [block for block in happened.blocks if isinstance(block, Table)]
    assert [row[0] for row in stages.rows] == ["Plan", "Post-deploy"]


def test_the_report_says_what_the_deployment_did_by_the_apply_log(record: Record) -> None:
    text = _report_text(record)
    assert "According to the apply log the pipeline supplied" in text
    assert "Nothing observed the apply independently." in text


def test_the_report_calls_out_a_deployment_with_no_pre_deploy_stage(record: Record) -> None:
    assert record.car.stages[Stage.PLAN].verdict.value == "met"
    assert (
        unapproved_deployment(record.car)
        == f"A deployment is recorded although no pre-deploy stage is recorded. {WHO_ALLOWED}"
    )
    text = _report_text(record)
    assert f"The pre-deploy stage is not in scope: {LEFT_OUT_BECAUSE['needs_the_server']}." in text


def _advisory_plan(record: Record, exit_code: ExitCode) -> CAR:
    plan = with_outcome(record.car.stages[Stage.PLAN], exit_code)
    advisory = plan.model_copy(update={"enforcement_mode": ADVISORY})
    return record.car.model_copy(update={"stages": {**record.car.stages, Stage.PLAN: advisory}})


def test_a_deployment_after_an_advisory_gate_whose_failure_was_waived_is_called_out(record: Record) -> None:
    car = _advisory_plan(record, ExitCode.ASSERTION_FAILED)
    warning = unapproved_deployment(car)
    assert warning is not None and f"the plan stage's verdict was checks not met{IN_ADVISORY_MODE}" in warning
    assert ADVISORY_STAGE.format(stage="plan") in _report_text(dataclasses.replace(record, car=car))


def test_an_advisory_gate_with_a_code_advisory_mode_does_not_waive_is_not_said_to_be_waived(record: Record) -> None:
    car = _advisory_plan(record, ExitCode.COVERAGE_GAP)
    warning = unapproved_deployment(car)
    assert (
        warning is not None
        and f"the plan stage's verdict was {_verdict('incomplete', 'not_evaluated')}{FAILS_THE_STEP}" in warning
    )
    assert ADVISORY_STAGE.format(stage="plan") not in _report_text(dataclasses.replace(record, car=car))


# A check of the apply job, which advisory mode never waives unless it passed or did not apply.
APPLY_JOB_CHECK = sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]


def _advisory_pre_deploy(record: Record, status: str) -> CAR:
    """The record as if a server-opened run's advisory pre-deploy stage had ended undecided, with one check of the apply
    job ending as ``status``."""
    pre_deploy = with_outcome(record.car.stages[Stage.PLAN], ExitCode.INDETERMINATE)
    car = with_pre_deploy_stage(record.car, pre_deploy.model_copy(update={"enforcement_mode": ADVISORY}))
    event = car.events[0]
    check = event.model_copy(
        update={
            "assertion": event.assertion.model_copy(update={"id": APPLY_JOB_CHECK}),
            "evaluation": event.evaluation.model_copy(update={"stage": Stage.PRE_DEPLOY, "status": status}),
        }
    )
    return car.model_copy(update={"events": [*car.events, check]})


def _paragraphs(car: CAR) -> list[str]:
    """The paragraphs the report's "What happened?" section gives for ``car``."""
    return [block.text for block in happened_section(car).blocks if isinstance(block, Paragraph)]


def test_an_advisory_pre_deploy_stage_whose_apply_job_check_is_undecided_is_not_waived(record: Record) -> None:
    car = _advisory_pre_deploy(record, "unknown")
    assert stage_code(car, Stage.PRE_DEPLOY) is ExitCode.INDETERMINATE
    assert not waived(car, Stage.PRE_DEPLOY)
    warning = unapproved_deployment(car)
    assert (
        warning is not None
        and f"the pre-deploy stage's verdict was {_verdict('undecided', None)}{FAILS_THE_STEP}" in warning
    )
    said = _paragraphs(car)
    assert ADVISORY_STAGE.format(stage="pre-deploy") not in said
    assert ADVISORY_BLOCKED.format(stage="pre-deploy", checks=APPLY_JOB_CHECK) in said


def test_an_advisory_pre_deploy_stage_whose_apply_job_check_passed_is_waived(record: Record) -> None:
    car = _advisory_pre_deploy(record, "pass")
    assert stage_code(car, Stage.PRE_DEPLOY) is ExitCode.OK
    assert waived(car, Stage.PRE_DEPLOY)
    said = _paragraphs(car)
    assert ADVISORY_STAGE.format(stage="pre-deploy") in said
    assert not [text for text in said if "Advisory mode does not waive" in text]


def _advisory_pre_deploy_listing(record: Record, status: str) -> tuple[CAR, str]:
    """The record as if a server-opened run's advisory pre-deploy stage had ended undecided, and also named one more
    check as enforced in advisory mode, as an administrator may choose, which ended as ``status``. Returns the record
    and that check's id."""
    car = _advisory_pre_deploy(record, "pass")
    event = car.events[0]
    chosen = event.assertion.id
    stage = car.stages[Stage.PRE_DEPLOY]
    listed = sorted({*(stage.checks_enforced_in_advisory_mode or []), chosen})
    car = with_pre_deploy_stage(car, stage.model_copy(update={"checks_enforced_in_advisory_mode": listed}))
    check = event.model_copy(
        update={"evaluation": event.evaluation.model_copy(update={"stage": Stage.PRE_DEPLOY, "status": status})}
    )
    return car.model_copy(update={"events": [*car.events, check]}), chosen


def test_a_check_the_stage_lists_as_enforced_in_advisory_mode_blocks_the_waiver_though_no_activity_fixes_it(
    record: Record,
) -> None:
    car, chosen = _advisory_pre_deploy_listing(record, "fail")
    assert chosen not in IAC_CHANGE.enforced_in_advisory_mode
    assert stage_code(car, Stage.PRE_DEPLOY) is ExitCode.INDETERMINATE
    assert not waived(car, Stage.PRE_DEPLOY)
    assert advisory_blocked_by(car, Stage.PRE_DEPLOY) == [chosen]


def test_a_check_the_stage_lists_that_passed_lets_the_waiver_stand(record: Record) -> None:
    car, _ = _advisory_pre_deploy_listing(record, "pass")
    assert stage_code(car, Stage.PRE_DEPLOY) is ExitCode.OK
    assert advisory_blocked_by(car, Stage.PRE_DEPLOY) == []


def test_a_deployment_after_a_gate_that_was_required_to_check_nothing_is_called_out(record: Record) -> None:
    """Such a gate is met, because it failed nothing, but its step fails. A deployment after it is not gated."""
    coverage = record.car.stages[Stage.PLAN].coverage
    required = coverage.assertions_required.model_copy(update={"value": 0})
    plan = with_outcome(record.car.stages[Stage.PLAN], ExitCode.OK, assertions_required=required)
    car = record.car.model_copy(update={"stages": {**record.car.stages, Stage.PLAN: plan}})
    assert plan.verdict.value == "met"
    warning = unapproved_deployment(car)
    assert warning is not None and f"the plan stage was required to evaluate no assertion{FAILS_THE_STEP}" in warning


def test_the_report_lists_at_most_fifty_changes_and_says_how_many_more(record: Record) -> None:
    assert record.car.change.deployment is not None
    apply = record.car.change.deployment.apply
    many = apply.model_copy(update={"changes": [apply.changes[0]] * (MAX_CHANGES + 1)})
    deployment = record.car.change.deployment.model_copy(update={"apply": many})
    text = _report_text(
        dataclasses.replace(
            record,
            car=record.car.model_copy(
                update={"change": record.car.change.model_copy(update={"deployment": deployment})}
            ),
        )
    )
    assert "1 more change is in the record." in text


def test_a_change_whose_outcome_the_log_lost_says_so(record: Record) -> None:
    assert record.car.change.deployment is not None
    apply = record.car.change.deployment.apply
    lost = apply.model_copy(update={"changes": [apply.changes[0].model_copy(update={"outcome": UNSETTLED})]})
    deployment = record.car.change.deployment.model_copy(update={"apply": lost})
    text = _report_text(
        dataclasses.replace(
            record,
            car=record.car.model_copy(
                update={"change": record.car.change.model_copy(update={"deployment": deployment})}
            ),
        )
    )
    assert "not known: the apply log lost it" in text
