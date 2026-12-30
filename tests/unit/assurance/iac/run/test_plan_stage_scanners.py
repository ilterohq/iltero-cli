"""A plan stage given scanner reports: it keeps them, records the scanners' verdicts, and verify checks them."""

from __future__ import annotations

import copy
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.models.iac.exception_evidence import LEFT_OUT, NOT_GIVEN, NOT_KEPT
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.car.exit_code import stage_exit_code
from iltero.assurance.car.kept_files import decided_by_scanner
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.record_package import CAR_FILE, read_record, write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.scanners import incomplete_reports
from iltero.assurance.car.verified import verify_record
from iltero.assurance.context.subjects import named_in
from iltero.assurance.evaluation.compile import compile_all
from iltero.assurance.iac.run.local_exceptions import project_exceptions
from iltero.assurance.iac.run.plan_scanners import check_requirements_can_be_met
from iltero.assurance.iac.run.scanner_check_mappings import project_scanner_check_mapping
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.enforcement import waivable
from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode, downgrade
from tests.conftest import (
    FIXTURES,
    PROJECT_FILE_SOURCES,
    STARTER_FILES,
    TERRAFORM,
    TERRAFORM_FIXTURES,
    own,
    own_copy,
)
from tests.signing_keys_helper import signing_keys_source
from tests.unit.conftest import record_plan_stage


def test_a_record_with_scanner_verdicts_verifies(recorded_with_scans: Path) -> None:
    record = load_record(recorded_with_scans / "units" / "root")
    scanners = record.car.stages[next(iter(record.car.stages))].scanners
    assert scanners is not None
    assert [applied.origin for applied in scanners.scanner_check_mappings] == ["shipped"]
    assert [report.tool for report in scanners.reports] == ["checkov", "trivy"]
    assert any(decided_by_scanner(event) for event in record.car.events)
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_record_whose_kept_report_holds_a_redaction_marker_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A check's title that quotes a value the plan marks sensitive is hidden, and the record still holds together."""
    secret = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json").sensitive_values[0]
    document = json.loads((FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json").read_bytes())
    framework = document if isinstance(document, dict) else document[0]
    framework["results"]["failed_checks"][0]["check_name"] = f"Ensure the password is not {secret}"
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    out = record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, scans=(("checkov", report),))
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    assert secret.encode() not in b"".join(path.read_bytes() for path in out.rglob("*") if path.is_file())


def test_a_record_that_miscounts_the_values_hidden_in_a_kept_report_fails_verification(
    recorded_with_scans: Path,
) -> None:
    """The record says how many values the CLI hid in each kept report, and a reader counts them again."""
    record = load_record(recorded_with_scans / "units" / "root")
    plan = record.car.stages[Stage.PLAN]
    scanners = plan.scanners
    assert scanners is not None and scanners.reports[0].redacted_values == {}
    miscounted = scanners.reports[0].model_copy(update={"redacted_values": {"sensitive_value_reuse": 1}})
    changed = scanners.model_copy(update={"reports": [miscounted, *scanners.reports[1:]]})
    stages = {**record.car.stages, Stage.PLAN: plan.model_copy(update={"scanners": changed})}
    edited = dataclasses.replace(record, car=record.car.model_copy(update={"stages": stages}))
    messages = [
        p.message
        for p in verify_record(
            edited, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    ]
    assert "does not count, for each reason, the redacted values the report the stage kept holds" in messages


def test_without_scanner_reports_the_record_names_no_scanners(recorded: Path) -> None:
    car = json.loads((recorded / "units" / "root" / "car.json").read_bytes())
    assert car["stages"]["plan"]["scanners"] is None


# The one shipped plan assertion only scanners decide, and a real Checkov report over IAM policies, from the contract's
# scanner report vectors.
FULL_ADMIN = "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"
IAM_REPORT = Path(str(VECTORS / "scanner_reports" / "iac")) / "iam_checkov.json"
# Every policy the report fails the mapped check of, the one it passes, and one it does not name. A failure tied to no
# resource of the plan would leave every pass unknown.
POLICIES = (
    "aws_iam_group_policy.admin",
    "aws_iam_policy.absent",
    "aws_iam_policy.admin",
    "aws_iam_policy.from_document",
    "aws_iam_policy.scoped",
    "aws_iam_role_policy.admin",
    "aws_iam_user_policy.admin",
)


def _plan_with_policies(tmp_path: Path) -> Path:
    """The plan fixture with IAM policies the report names added, and one it does not, so its results resolve."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    bucket = next(change for change in plan["resource_changes"] if change["address"] == "aws_s3_bucket.logs")
    for address in POLICIES:
        kind, name = address.split(".")
        policy = copy.deepcopy(bucket)
        policy.update({"address": address, "type": kind, "name": name})
        # The policy's text is known, so a scanner's pass of it is not left unresolved.
        after = {"name": name, "policy": json.dumps({"Version": "2012-10-17", "Statement": []})}
        policy["change"].update({"after": after, "after_unknown": {}, "after_sensitive": {}})
        plan["resource_changes"].append(policy)
    path = tmp_path / "plan-with-policies.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


def test_an_assertion_only_scanners_decide_takes_the_bound_report_s_verdicts_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The writer and the reader agree on which resources the assertion is about and what each verdict is."""
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=(("checkov", IAM_REPORT),),
        plan=_plan_with_policies(tmp_path),
    )
    record = load_record(out / "units" / "root")
    verdicts = {
        named_in(event.subject.model_dump(mode="json")): event.evaluation.status
        for event in record.car.events
        if event.assertion.id == FULL_ADMIN
    }
    assert verdicts == {
        "aws_iam_policy.scoped": "pass",
        "aws_iam_policy.admin": "fail",
        "aws_iam_policy.from_document": "fail",
        "aws_iam_group_policy.admin": "fail",
        "aws_iam_role_policy.admin": "fail",
        "aws_iam_user_policy.admin": "fail",
        # The report holds no result of the bound check for this policy, so it stays unknown, never passed.
        "aws_iam_policy.absent": "unknown",
    }
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_without_its_bound_report_an_assertion_only_scanners_decide_is_not_evaluated_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, plan=_plan_with_policies(tmp_path))
    record = load_record(out / "units" / "root")
    reasons = {event.evaluation.status_reason for event in record.car.events if event.assertion.id == FULL_ADMIN}
    assert reasons == {"no_scanner_report"}
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_required_scanner_that_gave_no_report_is_recorded_as_a_gap_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkov_only = (("checkov", FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"),)
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=checkov_only,
        scanner_requirements=(frozenset({"trivy"}),),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    scanners = record.car.stages[next(iter(record.car.stages))].scanners
    assert scanners is not None and [group.any_of for group in scanners.scanner_requirements] == [["trivy"]]
    assert any(event.evaluation.status_reason == "scanner_not_run" for event in record.car.events)
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_required_scanner_alone_still_keeps_the_scanner_check_mappings_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Requiring a scanner is enough to read scanner evidence, even with no report given."""
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scanner_requirements=(frozenset({"checkov"}),),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    scanners = record.car.stages[next(iter(record.car.stages))].scanners
    assert (
        scanners is not None
        and scanners.reports == []
        and [group.any_of for group in scanners.scanner_requirements] == [["checkov"]]
    )
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


# When the test runs, to the second. A project's own exception holds for a year at most.
NOW = datetime.now(UTC).replace(microsecond=0)


def _iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


SKIPPED_REPORT = Path(str(VECTORS / "scanner_reports" / "iac")) / "rds_skipped_checkov.json"


def _suppressed_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A plan stage whose Checkov report suppressed a check that a project exception covers, and that file."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    payments = next(change for change in plan["resource_changes"] if change["address"] == "aws_db_instance.payments")
    database = copy.deepcopy(payments)
    database.update({"address": "aws_db_instance.noncompliant", "name": "noncompliant"})
    plan["resource_changes"].append(database)
    plan_file = tmp_path / "plan-with-database.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    grant = {
        "id": "ex-1",
        "status": "approved",
        "scope": {
            "assertion": {"id": "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"},
            "environment": "production",
            "resources": [
                {"scheme": "terraform_address", "scope": {"unit": "root"}, "value": "aws_db_instance.noncompliant"}
            ],
        },
        # The stage judges the exception at its own clock, so the window is set around the time the test runs.
        "valid_from": _iso(NOW - timedelta(days=30)),
        "expires_at": _iso(NOW + timedelta(days=300)),
        "approved_by": {"provider": "github", "id": "42"},
        "reason": "Encrypted by a key the plan cannot show.",
    }
    exceptions_file = tmp_path / "exceptions.json"
    exceptions_file.write_text(
        json.dumps(
            {
                "apiVersion": "iltero.com/v1",
                "kind": "LocalExceptions",
                "metadata": {"name": "payments"},
                "spec": {"exceptions": [grant]},
            }
        ),
        encoding="utf-8",
    )
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=(("checkov", SKIPPED_REPORT),),
        plan=plan_file,
        local_exceptions=project_exceptions(exceptions_file, policy_from_config(None), tmp_path),
    )
    return out, exceptions_file


def test_a_suppressed_result_names_the_project_s_exception_it_rests_on_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The result stays not evaluated. The record names the exception, and keeps the file it is in."""
    out, exceptions_file = _suppressed_run(tmp_path, monkeypatch)
    record = load_record(out / "units" / "root")
    (suppressed,) = [
        event
        for event in record.car.events
        if event.evaluation.status_reason == "suppressed_in_source"
        and named_in(event.subject.model_dump(mode="json")) == "aws_db_instance.noncompliant"
    ]
    assert suppressed.evaluation.status == "not_evaluated"
    named = suppressed.provenance.evaluator.local_exception  # type: ignore[union-attr]
    assert named is not None and named.id == "ex-1" and named.file_digest == digest(exceptions_file.read_bytes())
    assert "plan/local-exceptions.json" in {ref.ref_id for ref in record.car.evidence_refs}
    used = record.car.stages[Stage.PLAN].scanners.local_exceptions  # type: ignore[union-attr]
    assert used is not None and (used.file_path, used.digest) == ("exceptions.json", named.file_digest)
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


@pytest.mark.parametrize(
    ("named", "problem"),
    [
        ({"id": "ex-9"}, NOT_GIVEN),
        (None, LEFT_OUT),
    ],
    ids=["an exception the file does not hold", "an exception left out"],
)
def test_an_exception_reference_the_kept_file_does_not_give_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: dict[str, str] | None, problem: str
) -> None:
    """Naming another exception claims an approval nobody gave. Leaving one out hides an approval the project gave."""
    out, _ = _suppressed_run(tmp_path, monkeypatch)
    record = load_record(out / "units" / "root")
    events = []
    for event in record.car.events:
        ran = event.provenance.evaluator
        found = getattr(ran, "local_exception", None)
        if found is not None:
            replaced = None if named is None else found.model_copy(update=named)
            changed = ran.model_copy(update={"local_exception": replaced})  # type: ignore[union-attr]
            event = event.model_copy(update={"provenance": event.provenance.model_copy(update={"evaluator": changed})})
        events.append(event)
    edited = dataclasses.replace(record, car=record.car.model_copy(update={"events": events}))
    assert problem in [
        each.message
        for each in verify_record(
            edited, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    ]


def test_the_package_of_a_record_that_applied_an_exceptions_file_names_the_copy_it_holds_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A package keeps every file under a name of its own, so the record names the exceptions copy by that name."""
    out, _ = _suppressed_run(tmp_path, monkeypatch)
    car, document = read_record(out / "units" / "root" / CAR_FILE)
    package = write_record_package(car, source_root=out, dest=tmp_path / "package")
    record = load_record(package.directory / CAR_FILE)
    used = record.car.stages[Stage.PLAN].scanners.local_exceptions  # type: ignore[union-attr]
    assert used is not None and used.copy_path.startswith("artifacts/")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_kept_exceptions_file_that_changed_after_the_stage_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, _ = _suppressed_run(tmp_path, monkeypatch)
    kept = out / "units" / "root" / "plan" / "local-exceptions.json"
    kept.write_bytes(b"{not json")
    problems = [
        each.message
        for each in verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
    ]
    assert NOT_KEPT in problems


REPORTS = Path(str(VECTORS / "scanner_reports" / "iac"))


def _full_admin_results(out: Path) -> set[tuple[str, str | None]]:
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    return {
        (event.evaluation.status, event.evaluation.status_reason)
        for event in record.car.events
        if event.assertion.id == FULL_ADMIN
    }


def test_a_checkov_report_of_a_plan_it_checked_nothing_in_leaves_each_resource_not_evaluated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checkov writes only its summary when it checked nothing. Given for a plan with resources, it never passes them:
    it did not evaluate them."""
    scans = (("checkov", REPORTS / "no_change_checkov.json"),)
    out = record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, scans=scans, plan=_plan_with_policies(tmp_path))
    assert _full_admin_results(out) == {("not_evaluated", "no_result_in_the_report")}


def test_a_required_checkov_report_that_checked_nothing_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A required Checkov report with no result has not checked the plan's resources. The gap cancels the passes of
    the assertions' own rules and gives the stage exit 6, which --advisory never lowers."""
    scans = (("checkov", REPORTS / "no_change_checkov.json"),)
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=scans,
        plan=_plan_with_policies(tmp_path),
        scanner_requirements=(frozenset({"checkov"}),),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    coverage = record.car.stages[Stage.PLAN].coverage
    assert stage_exit_code(coverage) is ExitCode.COVERAGE_GAP
    assert downgrade(stage_exit_code(coverage), waivable(Stage.PLAN)) is ExitCode.COVERAGE_GAP


def test_a_required_trivy_report_with_no_result_of_the_mapped_checks_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A required Trivy report that holds no result of an assertion's checks has not checked its resources. The gap
    gives the stage exit 6, which --advisory never lowers."""
    scans = (("trivy", REPORTS / "no_change_trivy.json"),)
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=scans,
        scanner_requirements=(frozenset({"trivy"}),),
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    reasons = {event.evaluation.status_reason for event in record.car.events if event.provenance.evaluator is not None}
    assert "no_result_of_the_mapped_checks" in reasons
    coverage = record.car.stages[Stage.PLAN].coverage
    assert stage_exit_code(coverage) is ExitCode.COVERAGE_GAP
    assert downgrade(stage_exit_code(coverage), waivable(Stage.PLAN)) is ExitCode.COVERAGE_GAP


@pytest.mark.parametrize(
    ("summary", "refused"),
    [
        ({"passed": 1}, "whose counts are not all the number 0"),
        ({"resource_count": "<redacted>"}, "count"),
    ],
    ids=["a count that is not 0", "a count that is not a number"],
)
def test_a_checkov_summary_that_is_not_all_zero_counts_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, summary: dict[str, object], refused: str
) -> None:
    document = {**json.loads((REPORTS / "no_change_checkov.json").read_bytes()), **summary}
    report = tmp_path / "checkov.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match=refused):
        record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, scans=(("checkov", report),))


def _quiet_checkov_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    report: str = "rds_quiet_checkov.json",
    scanner_requirements: ScannerRequirements = (),
) -> Path:
    """A plan stage given a report Checkov wrote with --quiet, of a plan holding the database it names."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    payments = next(change for change in plan["resource_changes"] if change["address"] == "aws_db_instance.payments")
    database = copy.deepcopy(payments)
    database.update({"address": "aws_db_instance.compliant", "name": "compliant"})
    plan["resource_changes"].append(database)
    plan_file = tmp_path / "plan-with-database.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=(("checkov", REPORTS / report),),
        plan=plan_file,
        scanner_requirements=scanner_requirements,
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    return out


def test_a_quiet_checkov_report_is_read_as_incomplete_and_counts_what_it_leaves_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checkov with --quiet lists only failures, while its summary still counts the passes. The record says how many
    results the report leaves out, and no resource is passed on such a report."""
    out = _quiet_checkov_run(tmp_path, monkeypatch)
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    scanners = record.car.stages[Stage.PLAN].scanners
    assert scanners is not None
    (report,) = scanners.reports
    assert report.results_not_listed is not None and report.results_not_listed > 0
    checkov = [event for event in record.car.events if event.engine == "checkov"]
    assert checkov and all(event.evaluation.status != "pass" for event in checkov)
    assert any(event.evaluation.status_reason == "scanner_report_incomplete" for event in checkov)
    # The stage never passes on such a report.
    assert stage_exit_code(record.car.stages[Stage.PLAN].coverage) is not ExitCode.OK


def test_a_required_quiet_checkov_report_where_every_check_passed_is_undecided_and_advisory_may_lower_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A quiet report lists no pass, so it shows no result even when every check passed. It is read as incomplete,
    never as a report that checked nothing: each resource Checkov would decide is unknown, which leaves the stage
    undecided (exit 3, which --advisory may lower), never a gap of the required scanner (exit 6)."""
    out = _quiet_checkov_run(
        tmp_path,
        monkeypatch,
        "rds_quiet_all_passing_checkov.json",
        scanner_requirements=(frozenset({"checkov"}),),
    )
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    checkov = [event for event in record.car.events if event.engine == "checkov"]
    assert checkov
    assert {(event.evaluation.status, event.evaluation.status_reason) for event in checkov} == {
        ("unknown", "scanner_report_incomplete")
    }


def test_the_report_says_how_many_results_a_quiet_checkov_report_leaves_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _quiet_checkov_run(tmp_path, monkeypatch)
    (sentence,) = incomplete_reports(load_record(out / "units" / "root").car.stages[Stage.PLAN], "plan")
    assert "results the report does not list" in sentence


def test_a_scanner_group_mapped_to_no_assertion_of_the_run_is_refused() -> None:
    """Such a group requires nothing, which is never what a project means."""
    with pytest.raises(UsageError, match="The run requires Checkov, but that requirement names no scanner"):
        check_requirements_can_be_met((frozenset({"checkov"}),), [], None, None)


def test_a_scanner_group_that_can_never_be_met_for_an_assertion_is_a_warning_and_the_stage_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Trivy names a resource only when it fails, so it never passes an assertion only scanners decide. No shipped plan
    assertion of that kind is mapped to Trivy, so a project's own is."""
    assertion = tmp_path / f"{own(FULL_ADMIN)}.yaml"
    assertion.write_bytes(own_copy(FULL_ADMIN))
    (compiled,) = compile_all(load_assertions([assertion]).assertions, (), ()).assertions
    check = {
        "tool": "trivy",
        "stage": "plan",
        "rule_ids": ["AWS-0057"],
        "tool_version_constraint": ">=0.50,<1",
        "input_kind": "plan",
        "subject_match": "exact_address",
        "paths_read": ["policy"],
    }
    named = {"id": compiled.id, "version": compiled.version, "digest": compiled.document_digest}
    mapping = tmp_path / "mapping.json"
    mapping.write_text(
        json.dumps(
            {
                "apiVersion": "iltero.com/v1",
                "kind": "ScannerCheckMapping",
                "metadata": {"id": "ACME.SCANNER_CHECKS.IAM", "version": "1.0.0"},
                "spec": {"assertion_mappings": [{"assertion": named, "scanner_checks": [check]}]},
            }
        ),
        encoding="utf-8",
    )
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        [assertion],
        scans=(("trivy", REPORTS / "no_change_trivy.json"),),
        scanner_requirements=(frozenset({"trivy"}),),
        requirement_sources=PROJECT_FILE_SOURCES,
        scanner_check_mapping=project_scanner_check_mapping(mapping, tmp_path),
    )
    assert f"can never give {compiled.id} a pass" in capsys.readouterr().err
    assert (
        verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


BOTH = (frozenset({"checkov", "trivy"}),)


def test_a_group_of_two_scanners_is_written_as_one_requirement_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checkov read the plan, so the group is met where Checkov counts. Trivy gave no report, so each check mapped to
    Trivy still names it as not run."""
    checkov_only = (("checkov", FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"),)
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        STARTER_FILES,
        scans=checkov_only,
        scanner_requirements=BOTH,
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    scanners = record.car.stages[Stage.PLAN].scanners
    assert scanners is not None and [group.any_of for group in scanners.scanner_requirements] == [["checkov", "trivy"]]
    assert any(
        event.engine == "trivy" and event.evaluation.status_reason == "scanner_not_run" for event in record.car.events
    )
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )


def test_a_group_none_of_whose_scanners_gave_a_report_is_a_gap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = record_plan_stage(
        tmp_path, monkeypatch, STARTER_FILES, scanner_requirements=BOTH, requirement_sources=PROJECT_FILE_SOURCES
    )
    record = load_record(out / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    assert stage_exit_code(record.car.stages[Stage.PLAN].coverage) is ExitCode.COVERAGE_GAP


def test_a_run_that_requires_no_scanner_reads_no_assertion_document_for_the_check() -> None:
    """The check runs only when there is a requirement, so a stage with none never fails on it."""

    class Unreadable:
        ast = b""
        declaration = ("broken.yaml", b"not: [an assertion")

    check_requirements_can_be_met((), [Unreadable()], None, None)  # type: ignore[list-item]


def test_a_report_the_pipeline_gave_is_recorded_as_run_by_the_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local run reads the reports the pipeline gives, so the record names nothing of what ran."""
    checkov_only = (("checkov", FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"),)
    out = record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, scans=checkov_only)
    record = load_record(out / "units" / "root")
    scanners = record.car.stages[Stage.PLAN].scanners
    assert scanners is not None
    (report,) = scanners.reports
    assert report.ran_by == "pipeline"
    assert (report.scanner_digest, report.scanner_platform, report.python_version, report.outbound_network) == (
        None,
    ) * 4
