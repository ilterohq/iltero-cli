"""A record's findings as SARIF, each pointing at the line that declares its resource or at the unit's folder."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, OutOfScope, StageRecord
from iltero_schemas.models.common.coverage_gaps import PlanFlagGap
from iltero_schemas.models.common.declared_in import DeclaredIn
from iltero_schemas.models.common.evidence_status import SUBSTITUTED_REASON, GapReason, evidence_status
from iltero_schemas.models.common.units_file import UnitsFile

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report import display
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.location import CodeLine, UnitLocation, resource_lines, unit_location
from iltero.assurance.car.report.model import FindingList, Paragraph, Report, Section
from iltero.assurance.car.report.rechecked import (
    COVERAGE_GAP,
    COVERAGE_GAPS_NAMED,
    STAGE_EVIDENCE_HAS_GAPS,
    STAGE_MISSING,
    not_rechecked,
    record_exit_code,
)
from iltero.assurance.car.report.sarif import FINGERPRINT, OUT_OF_SCOPE, SARIF_VERSION, message_text, render_sarif
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.run.findings import NO_SUBJECT, Finding
from iltero.config.load import load
from iltero.config.units import project_units
from iltero.core.exceptions import IntegrityError, UsageError
from iltero.core.exit_codes import ExitCode
from iltero.version import TOOL_NAME
from tests.conftest import PROJECT_CONFIG, TERRAFORM, TERRAFORM_FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.stage_outcomes import with_outcome
from tests.unit.assurance.car.conftest import expecting_pre_deploy

LOCATION = UnitLocation("network", "infra/network", Path("/repo/infra/network"), Path("/repo"))
FAILED = Finding(
    status="fail",
    subject="aws_s3_bucket.logs",
    assertion_id="ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED",
    title="S3 bucket blocks all public access",
    why=("block_public_acls is false. It must be true.",),
    reason=None,
    detail=None,
    remediation="Turn on every public access block setting.",
    engine="opa",
    subject_key="aws_s3_bucket.logs",
)
UNDECIDED = Finding(
    status="unknown",
    subject=NO_SUBJECT,
    assertion_id="ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    title="RDS instance not publicly accessible",
    why=("A value it reads was hidden by redaction.",),
    reason="value_redacted",
    detail="publicly_accessible",
    remediation=None,
    engine="opa",
    subject_key=None,
)
NAMES = {"Plan": Stage.PLAN, "Pre-deploy": Stage.PRE_DEPLOY, "Post-deploy": Stage.POST_DEPLOY}


@pytest.fixture
def record(recorded: Path) -> Record:
    """The recorded run, as if the server had opened it, so that every stage of the lifecycle is expected or left out by
    the project."""
    loaded = load_record(recorded / "units" / "root")
    return replace(loaded, car=expecting_pre_deploy(loaded.car))


def _stage(
    entry: StageRecord,
    stage: Stage,
    *,
    exit_code: ExitCode = ExitCode.OK,
    reasons: tuple[GapReason, ...] = (),
    **changes: Any,
) -> StageRecord:
    """A stage whose counts give ``exit_code``, with ``changes`` made to it and ``reasons`` added to its evidence."""
    coverage = {"gaps": changes.pop("gaps", []), "sampled": changes.pop("sampled", False)}
    shaped = with_outcome(entry, exit_code, **coverage)
    status = evidence_status([*shaped.evidence_status.reasons, *reasons])
    return shaped.model_copy(update={"stage": stage, "evidence_status": status, **changes})


def _car(record: Record, *stages: Stage, **changes: Any) -> CAR:
    """The record with ``stages`` recorded, each re-checking everything unless ``changes`` say otherwise."""
    plan = record.car.stages[Stage.PLAN]
    return record.car.model_copy(update={"stages": {stage: _stage(plan, stage, **dict(changes)) for stage in stages}})


def _report(*findings: Finding, stages: tuple[str, ...] = ("Plan",), verified: bool = True) -> Report:
    blocks = (
        tuple(FindingList(stage, findings, {}) for stage in stages) if findings else (Paragraph("No check failed."),)
    )
    return Report("title", "status", (), (Section("What was checked?", blocks),), verified, ())


def _runs(
    report: Report, car: CAR, location: UnitLocation = LOCATION, lines: dict[str, CodeLine] | None = None
) -> list[dict[str, Any]]:
    document = json.loads(render_sarif(report, car, location, lines or {}))
    assert document["version"] == SARIF_VERSION
    return list(document["runs"])


def _run(report: Report, record: Record, location: UnitLocation = LOCATION) -> dict[str, Any]:
    """The plan stage's run, for a report whose findings are all of the stages it names."""
    stages = {NAMES[block.stage] for s in report.sections for block in s.blocks if isinstance(block, FindingList)}
    (run, *_) = _runs(report, _car(record, Stage.PLAN, *sorted(stages - {Stage.PLAN})), location)
    return run


def _results(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [result for run in runs for result in run["results"]]


def test_a_failed_check_is_an_error_and_an_undecided_one_a_warning(record: Record) -> None:
    results = _run(_report(FAILED, UNDECIDED), record)["results"]
    assert [(result["ruleId"], result["level"]) for result in results] == [
        (FAILED.assertion_id, "error"),
        (UNDECIDED.assertion_id, "warning"),
    ]


def test_each_assertion_is_one_rule_with_its_title_and_suggested_action(record: Record) -> None:
    run = _run(_report(FAILED, replace(FAILED, subject="aws_s3_bucket.data"), UNDECIDED), record)
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == [FAILED.assertion_id, UNDECIDED.assertion_id]
    assert rules[0]["shortDescription"]["text"] == FAILED.title
    assert rules[0]["help"]["text"] == f"Suggested action: {FAILED.remediation}"
    assert "help" not in rules[1]
    assert [result["ruleIndex"] for result in run["results"]] == [0, 0, 1]


def test_the_tool_is_this_cli_and_each_stage_of_each_unit_of_each_project_is_its_own_category(record: Record) -> None:
    run = _run(_report(FAILED), record)
    assert run["tool"]["driver"]["name"] == TOOL_NAME
    assert run["automationDetails"]["id"] == f"{TOOL_NAME}/infra/network/network/production/plan/"
    other_project = _run(_report(FAILED), record, replace(LOCATION, uri="other/network"))
    assert other_project["automationDetails"]["id"] != run["automationDetails"]["id"]
    plan, pre_deploy = _runs(_report(), _car(record, Stage.PLAN, Stage.PRE_DEPLOY))
    assert pre_deploy["automationDetails"]["id"] == f"{TOOL_NAME}/infra/network/network/production/pre_deploy/"


def test_a_stage_that_ran_or_is_out_of_scope_has_a_run_and_one_not_yet_run_has_none(record: Record) -> None:
    runs = _runs(_report(), _car(record, Stage.PLAN))
    assert [run["properties"]["stage"] for run in runs] == ["Plan"]
    file = DeclaredIn(path=".iltero/config.yml", digest="sha256:" + "a" * 64)
    declared = OutOfScope(stage=Stage.POST_VERIFY, reason="project_config", declared_in=file)
    expected = [stage for stage in record.car.expected_stages if stage is not Stage.POST_VERIFY]
    left_out = _car(record, Stage.PLAN).model_copy(update={"out_of_scope": [declared], "expected_stages": expected})
    runs = _runs(_report(), left_out)
    assert [run["properties"]["stage"] for run in runs] == ["Plan", "Post-verify"]
    assert [result["ruleId"] for result in runs[1]["results"]] == [OUT_OF_SCOPE]
    # A stage that did not run has no verdict or enforcement mode of its own.
    assert "enforcement_mode" not in runs[1]["properties"]


def test_a_run_says_how_complete_the_record_is_for_a_reader(record: Record) -> None:
    car = _car(record, Stage.PLAN)
    (plan,) = _runs(_report(), car)
    expected = car.stages[Stage.PLAN].coverage.assertions_required
    assert plan["properties"] == {
        "stage": "Plan",
        "all_expected_stages_reported": False,
        "evidence_status": record.car.evidence_status.value,
        "evidence_gap_reasons": [gap.reason for gap in record.car.evidence_status.reasons],
        "record_verdict": record.car.verdict.value,
        "record_verdict_reason": record.car.verdict.reason,
        "stage_verdict": "met",
        "stage_verdict_reason": None,
        "enforcement_mode": "enforcing",
        "required_assertion_digest": expected.required_assertion_digest,
        "assertions_origin": expected.origin,
    }


def test_findings_of_a_stage_the_record_does_not_hold_are_refused(record: Record) -> None:
    with pytest.raises(ValueError, match="does not hold"):
        _runs(_report(FAILED, stages=("Pre-deploy",)), _car(record, Stage.PLAN))


def test_a_finding_points_at_the_units_folder_and_names_its_resource(record: Record) -> None:
    failed, undecided = _run(_report(FAILED, UNDECIDED), record)["results"]
    (where,) = failed["locations"]
    assert where["physicalLocation"] == {"artifactLocation": {"uri": "infra/network"}}
    assert where["logicalLocations"] == [{"fullyQualifiedName": "aws_s3_bucket.logs"}]
    assert "logicalLocations" not in undecided["locations"][0]


def test_a_finding_whose_resource_has_a_line_points_at_that_line(record: Record) -> None:
    lines = {FAILED.subject: CodeLine("infra/network/main.tf", 12)}
    (plan,) = _runs(_report(FAILED), _car(record, Stage.PLAN), lines=lines)
    (where,) = plan["results"][0]["locations"]
    assert where["physicalLocation"] == {
        "artifactLocation": {"uri": "infra/network/main.tf"},
        "region": {"startLine": 12},
    }
    (at_folder,) = _runs(_report(FAILED), _car(record, Stage.PLAN))
    assert at_folder["results"][0]["partialFingerprints"] == plan["results"][0]["partialFingerprints"]


def test_the_line_of_each_resource_is_named_from_the_repository_root() -> None:
    fixtures = TERRAFORM_FIXTURES.resolve().parent
    shapes = fixtures / "terraform" / "plan-shapes"
    location = UnitLocation("root", "terraform/plan-shapes", shapes, fixtures)
    found = resource_lines(location, TERRAFORM, ["module.p.aws_kms_key.k", "aws_s3_bucket.gone", NO_SUBJECT])
    assert found == {"module.p.aws_kms_key.k": CodeLine("terraform/plan-shapes/modules/p/main.tf", 17)}


def test_the_message_says_in_sentences_what_happened_to_which_resource_and_why(record: Record) -> None:
    failed, undecided = _run(_report(FAILED, UNDECIDED), record)["results"]
    assert failed["message"]["text"] == (
        "The resource aws_s3_bucket.logs does not pass this assertion at the plan stage. "
        "block_public_acls is false. It must be true."
    )
    assert undecided["message"]["text"] == (
        "This assertion could not be decided at the plan stage, and no resource was checked. "
        "A value it reads was hidden by redaction. It concerns publicly_accessible."
    )
    named = replace(UNDECIDED, subject="aws_db_instance.main")
    (_, pre_deploy) = _runs(_report(named, stages=("Pre-deploy",)), _car(record, Stage.PLAN, Stage.PRE_DEPLOY))
    assert pre_deploy["results"][0]["message"]["text"].startswith(
        "This assertion could not be decided for the resource aws_db_instance.main at the pre-deploy stage."
    )


def test_the_message_leaves_the_title_and_id_to_the_rule_beside_it(record: Record) -> None:
    (result,) = _run(_report(FAILED), record)["results"]
    assert FAILED.title not in result["message"]["text"]
    assert FAILED.assertion_id not in result["message"]["text"]


def test_a_message_escapes_what_would_read_as_a_link_or_a_placeholder(record: Record) -> None:
    assert message_text(r"[click](1) \ end") == r"\[click\](1) \\ end"
    assert message_text("{0} and {x}") == "{{0}} and {{x}}"
    hostile = replace(FAILED, subject='aws_s3_bucket.this["[click](1)"]')
    (result,) = _run(_report(hostile), record)["results"]
    assert "\\[click\\](1)" in result["message"]["text"]


def test_findings_keep_apart_by_unit_assertion_and_subject_and_are_the_same_on_every_run(record: Record) -> None:
    other_subject = replace(FAILED, subject="aws_s3_bucket.data")
    first, second = _run(_report(FAILED, other_subject), record)["results"]
    assert first["partialFingerprints"][FINGERPRINT] != second["partialFingerprints"][FINGERPRINT]
    (again,) = _run(_report(FAILED), record)["results"]
    assert again["partialFingerprints"] == first["partialFingerprints"]
    (elsewhere,) = _run(_report(FAILED), record, replace(LOCATION, unit="compute"))["results"]
    assert elsewhere["partialFingerprints"] != first["partialFingerprints"]


def test_no_two_findings_share_a_fingerprint(record: Record) -> None:
    both = _car(record, Stage.PLAN, Stage.PRE_DEPLOY)
    across_stages = _results(_runs(_report(FAILED, stages=("Plan", "Pre-deploy")), both))
    no_subject = _run(_report(UNDECIDED, UNDECIDED), record)["results"]
    for results in (across_stages, no_subject):
        assert len({result["partialFingerprints"][FINGERPRINT] for result in results}) == 2


def test_a_record_that_failed_verification_gets_no_sarif_report(record: Record) -> None:
    with pytest.raises(IntegrityError, match="writes no SARIF report"):
        render_sarif(_report(FAILED, verified=False), record.car, LOCATION, {})


def test_a_record_that_re_checked_everything_and_found_nothing_has_no_results_and_no_rules(record: Record) -> None:
    run = _run(_report(), record)
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []


def test_a_recorded_run_lists_the_same_findings_as_the_report_then_what_it_did_not_re_check(recorded: Path) -> None:
    record = load_record(recorded / "units" / "root")
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    listed = [f for s in report.sections for b in s.blocks if isinstance(b, FindingList) for f in b.findings]
    (plan, _) = _runs(report, record.car)
    found = [(r["ruleId"], r["level"]) for r in plan["results"]]
    assert found == [(f.assertion_id, "warning") for f in listed] + [
        (COVERAGE_GAP, "error"),
        (COVERAGE_GAPS_NAMED, "error"),
    ]


# What a record did not re-check.


def _reasons(car: CAR) -> list[tuple[str, Stage]]:
    return [(reason.rule_id, reason.stage) for reason in not_rechecked(car)]


def test_a_stage_with_a_coverage_gap_did_not_re_check_everything(record: Record) -> None:
    assert _reasons(_car(record, Stage.PLAN, exit_code=ExitCode.COVERAGE_GAP)) == [(COVERAGE_GAP, Stage.PLAN)]


def test_an_incomplete_stage_did_not_re_check_everything(record: Record) -> None:
    substituted = GapReason(
        reason=SUBSTITUTED_REASON, stage=None, detail="upstream inputs replaced with placeholders: 1"
    )
    (reason,) = not_rechecked(_car(record, Stage.PLAN, reasons=(substituted,)))
    assert (reason.rule_id, reason.stage) == (STAGE_EVIDENCE_HAS_GAPS, Stage.PLAN)
    assert "The evidence of the plan stage has gaps. Upstream inputs replaced with placeholders: 1." in reason.message


def test_a_stage_that_names_gaps_or_checked_a_sample_did_not_re_check_everything(record: Record) -> None:
    (named,) = not_rechecked(_car(record, Stage.PLAN, gaps=[PlanFlagGap(kind="plan_incomplete", value=NOT_REPORTED)]))
    assert named.rule_id == COVERAGE_GAPS_NAMED and "The plan does not say whether it is complete." in named.message
    (sampled,) = not_rechecked(_car(record, Stage.PLAN, sampled=True))
    assert sampled.rule_id == COVERAGE_GAPS_NAMED and "Only a sample of the resources was checked." in sampled.message


def test_a_plan_that_does_not_say_it_is_complete_is_one_alert(record: Record) -> None:
    """The stage is incomplete because of the gap, so the gap alone names it."""
    gaps = [PlanFlagGap(kind="plan_incomplete", value=NOT_REPORTED)]
    assert _reasons(_car(record, Stage.PLAN, gaps=gaps)) == [(COVERAGE_GAPS_NAMED, Stage.PLAN)]


def test_a_stage_skipped_before_a_later_one_did_not_re_check_everything(record: Record) -> None:
    assert _reasons(_car(record, Stage.PLAN, Stage.POST_DEPLOY)) == [(STAGE_MISSING, Stage.PRE_DEPLOY)]


def test_a_stage_that_has_not_run_yet_is_not_a_reason(record: Record) -> None:
    assert _reasons(_car(record, Stage.PLAN)) == []


def test_each_reason_is_an_error_at_the_units_folder_that_stays_open_from_run_to_run(record: Record) -> None:
    car = _car(record, Stage.PLAN, exit_code=ExitCode.COVERAGE_GAP)
    (plan,) = _runs(_report(), car)
    (result,) = plan["results"]
    assert (result["ruleId"], result["level"]) == (COVERAGE_GAP, "error")
    assert result["locations"] == [{"physicalLocation": {"artifactLocation": {"uri": "infra/network"}}}]
    assert "an alert that this upload closes may not be fixed" in result["message"]["text"]
    assert plan["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == COVERAGE_GAP
    (again,) = _runs(_report(FAILED), car)
    assert again["results"][-1]["partialFingerprints"] == result["partialFingerprints"]


def test_a_skipped_stage_is_listed_by_the_next_stage_that_ran_so_its_own_alerts_stay_open(record: Record) -> None:
    runs = _runs(_report(), _car(record, Stage.PLAN, Stage.POST_DEPLOY))
    assert [run["properties"]["stage"] for run in runs] == ["Plan", "Post-deploy"]
    assert [result["ruleId"] for result in runs[1]["results"]] == [STAGE_MISSING]
    assert runs[1]["results"][0]["properties"] == {"stage": "Pre-deploy"}


# The exit code that takes the record into account.


def test_the_record_exit_code_is_the_verifications_when_it_outranks_the_record(record: Record) -> None:
    car = _car(record, Stage.PLAN, exit_code=ExitCode.ASSERTION_FAILED)
    assert record_exit_code(ExitCode.INTEGRITY_FAILED, car) is ExitCode.INTEGRITY_FAILED
    assert record_exit_code(ExitCode.OK, car) is ExitCode.ASSERTION_FAILED


def test_the_record_exit_code_keeps_the_waiver_each_stage_ran_under(record: Record) -> None:
    stages = (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY)
    advisory = _car(record, *stages, exit_code=ExitCode.ASSERTION_FAILED, enforcement_mode="advisory")
    plan_only = advisory.model_copy(update={"stages": {Stage.PLAN: advisory.stages[Stage.PLAN]}})
    assert record_exit_code(ExitCode.OK, plan_only) is ExitCode.OK
    assert record_exit_code(ExitCode.OK, advisory) is ExitCode.ASSERTION_FAILED


@pytest.mark.parametrize(
    ("status", "code"), [("unknown", ExitCode.INDETERMINATE), ("pass", ExitCode.OK)], ids=["undecided", "passed"]
)
def test_the_record_exit_code_keeps_a_pre_deploy_stage_whose_apply_job_check_blocks_the_waiver(
    record: Record, status: str, code: ExitCode
) -> None:
    """Advisory mode waives the stage only when every check of the apply job passed or did not apply."""
    car = _car(record, Stage.PLAN, Stage.PRE_DEPLOY, exit_code=ExitCode.INDETERMINATE, enforcement_mode="advisory")
    event = car.events[0]
    check = event.model_copy(
        update={
            "assertion": event.assertion.model_copy(update={"id": sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]}),
            "evaluation": event.evaluation.model_copy(update={"stage": Stage.PRE_DEPLOY, "status": status}),
        }
    )
    assert record_exit_code(ExitCode.OK, car.model_copy(update={"events": [*car.events, check]})) is code


def test_a_record_that_re_checked_everything_keeps_its_code_and_one_that_did_not_exits_6(
    record: Record,
) -> None:
    assert record_exit_code(ExitCode.OK, _car(record, Stage.PLAN)) is ExitCode.OK
    assert record_exit_code(ExitCode.OK, _car(record, Stage.PLAN, sampled=True)) is ExitCode.COVERAGE_GAP


@pytest.mark.parametrize("stage_code", [ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE, ExitCode.EVALUATOR_ERROR])
def test_a_record_that_did_not_re_check_everything_exits_with_the_coverage_gap_code_where_it_outranks(
    record: Record, stage_code: ExitCode
) -> None:
    partial = _car(record, Stage.PLAN, exit_code=stage_code, sampled=True)
    assert record_exit_code(ExitCode.OK, partial) is ExitCode.COVERAGE_GAP
    assert record_exit_code(ExitCode.INTEGRITY_FAILED, partial) is ExitCode.INTEGRITY_FAILED


# Where the unit's code is.


def _project(root: Path, *, repository: Path | None = None) -> Path:
    (root / ".iltero").mkdir(parents=True)
    (root / ".iltero" / "config.yml").write_text(PROJECT_CONFIG, encoding="utf-8")
    if repository is not None:
        (repository / ".git").mkdir()
    return root


def _with_units(root: Path, *units: tuple[str, str]) -> None:
    listed = [{"name": name, "depends_on": [], "working_directory": folder} for name, folder in units]
    (root / ".iltero" / "units.json").write_text(json.dumps({"version": 1, "units": listed}), encoding="utf-8")
    for _, folder in units:
        (root / folder).mkdir(parents=True)


def _units_file(root: Path, unit: str) -> UnitsFile:
    digest = project_units(load(root)).digest
    assert digest is not None
    return UnitsFile(
        path=".iltero/units.json", digest=digest, units=[{"name": unit, "directory": unit, "depends_on": []}]
    )


def test_a_project_without_units_keeps_its_one_units_code_at_its_root(tmp_path: Path, record: Record) -> None:
    root = _project(tmp_path / "repo", repository=tmp_path / "repo")
    assert unit_location(load(root), record.car) == UnitLocation("root", ".", root.resolve(), root.resolve())


def _of_project(record: Record, directory: str) -> CAR:
    subject = record.car.subject.model_copy(update={"project_directory": directory})
    return record.car.model_copy(update={"subject": subject})


def test_the_folder_is_named_from_the_repository_root(tmp_path: Path, record: Record) -> None:
    root = _project(tmp_path / "repo" / "stacks" / "payments", repository=tmp_path / "repo")
    assert unit_location(load(root), _of_project(record, "stacks/payments")).uri == "stacks/payments"


def test_a_record_of_another_project_in_the_repository_is_refused(tmp_path: Path, record: Record) -> None:
    """Two projects of one repository both have no units file, so only the record's folder tells them apart."""
    root = _project(tmp_path / "repo" / "stacks" / "network", repository=tmp_path / "repo")
    with pytest.raises(UsageError, match="The record is of the project in stacks/payments"):
        unit_location(load(root), _of_project(record, "stacks/payments"))


def test_a_unit_of_the_units_file_points_at_its_own_folder(tmp_path: Path, record: Record) -> None:
    root = _project(tmp_path / "repo", repository=tmp_path / "repo")
    _with_units(root, ("network", "units/my network"), ("compute", "units/compute"))
    car = record.car.model_copy(update={"unit": "network", "units_file": _units_file(root, "network")})
    located = unit_location(load(root), car)
    assert (located.unit, located.uri, located.folder) == ("network", "units/my%20network", root / "units/my network")


def test_a_unit_the_units_file_does_not_list_is_refused(tmp_path: Path, record: Record) -> None:
    root = _project(tmp_path / "repo", repository=tmp_path / "repo")
    _with_units(root, ("network", "units/network"))
    car = record.car.model_copy(update={"unit": "compute", "units_file": _units_file(root, "compute")})
    with pytest.raises(UsageError, match="does not list the record's unit 'compute'"):
        unit_location(load(root), car)


def test_a_units_file_that_is_not_the_records_is_refused(tmp_path: Path, record: Record) -> None:
    root = _project(tmp_path / "repo", repository=tmp_path / "repo")
    _with_units(root, ("network", "units/network"))
    with pytest.raises(UsageError, match="is not the one the record names"):
        unit_location(load(root), record.car)


def test_sarif_needs_the_project_and_its_repository(tmp_path: Path, record: Record) -> None:
    with pytest.raises(UsageError, match="Run the command inside the project"):
        unit_location(None, record.car)
    root = _project(tmp_path / "no-repo")
    with pytest.raises(UsageError, match="is in none"):
        unit_location(load(root), record.car)


def test_each_environment_of_a_unit_is_its_own_category_with_its_own_fingerprints(record: Record) -> None:
    production = _car(record, Stage.PLAN)
    staging = production.model_copy(
        update={
            "subject": production.subject.model_copy(
                update={"environment": production.subject.environment.model_copy(update={"name": "staging"})}  # type: ignore[union-attr]
            )
        }
    )
    nowhere = production.model_copy(update={"subject": production.subject.model_copy(update={"environment": None})})
    (prod_run,) = _runs(_report(FAILED), production)
    (staging_run,) = _runs(_report(FAILED), staging)
    (none_run,) = _runs(_report(FAILED), nowhere)
    assert staging_run["automationDetails"]["id"] == f"{TOOL_NAME}/infra/network/network/staging/plan/"
    assert none_run["automationDetails"]["id"] == f"{TOOL_NAME}/infra/network/network/-/plan/"
    fingerprints = {run["results"][0]["partialFingerprints"][FINGERPRINT] for run in (prod_run, staging_run, none_run)}
    assert len(fingerprints) == 3


def test_the_units_name_is_one_part_of_the_category_whatever_it_holds(record: Record) -> None:
    (plan,) = _runs(_report(), _car(record, Stage.PLAN), replace(LOCATION, unit="a/b c"))
    assert plan["automationDetails"]["id"] == f"{TOOL_NAME}/infra/network/a%2Fb%20c/production/plan/"


def test_a_stage_the_project_put_out_of_scope_says_so_in_a_note(record: Record) -> None:
    file = DeclaredIn(path=".iltero/config.yml", digest="sha256:" + "a" * 64)
    declared = OutOfScope(stage=Stage.PRE_DEPLOY, reason="project_config", declared_in=file)
    car = _car(record, Stage.PLAN).model_copy(update={"out_of_scope": [*record.car.out_of_scope, declared]})
    runs = _runs(_report(), car)
    (pre_deploy,) = [run for run in runs if run["properties"]["stage"] == "Pre-deploy"]
    (note,) = pre_deploy["results"]
    assert (note["ruleId"], note["level"]) == (OUT_OF_SCOPE, "note")
    assert "declares it in .iltero/config.yml" in note["message"]["text"]
    assert "not because they were fixed" in note["message"]["text"]


def test_a_run_the_cli_opened_says_in_a_note_that_its_pre_deploy_stage_needs_the_server(recorded: Path) -> None:
    car = load_record(recorded / "units" / "root").car
    runs = _runs(_report(), car)
    assert [run["properties"]["stage"] for run in runs] == ["Plan", "Pre-deploy"]
    (note,) = runs[1]["results"]
    assert (note["ruleId"], note["level"]) == (OUT_OF_SCOPE, "note")
    assert LEFT_OUT_BECAUSE["needs_the_server"] in note["message"]["text"]


def test_a_pre_deploy_stage_the_environment_s_policy_left_out_says_who_decided_in_a_note(record: Record) -> None:
    left_out = OutOfScope(stage=Stage.PRE_DEPLOY, reason="environment_policy", declared_in=None)
    expected = [stage for stage in record.car.expected_stages if stage is not Stage.PRE_DEPLOY]
    car = _car(record, Stage.PLAN).model_copy(update={"expected_stages": expected, "out_of_scope": [left_out]})
    (pre_deploy,) = [run for run in _runs(_report(), car) if run["properties"]["stage"] == "Pre-deploy"]
    (note,) = pre_deploy["results"]
    assert (note["ruleId"], note["level"]) == (OUT_OF_SCOPE, "note")
    assert "the environment's policy leaves it out" in note["message"]["text"]


def test_a_gap_that_leaves_every_resource_checked_is_not_a_reason(record: Record) -> None:
    descriptive = [PlanFlagGap(kind="plan_not_applyable", value=False)]
    assert _reasons(_car(record, Stage.PLAN, gaps=descriptive)) == []


def test_the_lines_beside_a_failed_check_are_in_its_message_and_leave_its_fingerprint_alone(record: Record) -> None:
    line = display.finding_not_excepted_line(
        {
            "vulnerability_id": "CVE-2026-1",
            "package_name": "zlib",
            "installed_version": "1.0",
            "platform": "linux/amd64",
        }
    )
    plain = _run(_report(FAILED), record)["results"][0]
    lined = _run(
        Report(
            "title",
            "status",
            (),
            (Section("What was checked?", (FindingList("Plan", (FAILED,), {FAILED.assertion_id: (line,)}),)),),
            True,
            (),
        ),
        record,
    )["results"][0]
    assert lined["message"]["text"] == f"{plain['message']['text']} {line.text()}"
    assert lined["partialFingerprints"] == plain["partialFingerprints"]
