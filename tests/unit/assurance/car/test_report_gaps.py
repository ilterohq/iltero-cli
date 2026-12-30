"""The words a record's report gives a gap in a stage's coverage."""

from __future__ import annotations

import json
from typing import get_args

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import STATUSES
from iltero_schemas.models.common.coverage_gaps import CountGap, EvaluatorDidNotDecideGap, ProviderSourceGap
from iltero_schemas.models.common.redaction import RedactionReason
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.common.served_exceptions import ServedExceptionsUsed
from iltero_schemas.models.iac.local_exceptions import LocalExceptionsUsed
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.report.collect import _stage_uncertain, _status
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.model import Table
from iltero.assurance.car.report.postponed import postponed_section
from iltero.assurance.car.report.scanners import incomplete_reports, scanner_lines, scanner_setup_lines
from iltero.assurance.car.report.words import (
    DESCRIPTIVE_GAPS,
    GAP_UNITS,
    PLAN_GAPS,
    REDACTION_REASONS,
    gap_sentence,
)


def test_an_evaluator_that_could_not_decide_is_named_with_its_reason_and_count() -> None:
    """The record says which evaluator did not decide, and why. The report says it too."""
    gap = EvaluatorDidNotDecideGap.model_validate(
        {
            "stage": None,
            "kind": "evaluator_did_not_decide",
            "engine": "checkov",
            "reason": "scanner_version_not_allowed",
            "count": 1,
        }
    )
    assert gap_sentence(gap) == (
        "Checkov could not decide an assertion about a resource once. The result shown does not say so, because it "
        "came from another evaluator or records another outcome. "
        "The version of the scanner that ran is not one its rule allows."
    )


def test_an_evaluation_no_evaluator_could_run_is_worded_as_such() -> None:
    gap = EvaluatorDidNotDecideGap.model_validate(
        {
            "stage": None,
            "kind": "evaluator_did_not_decide",
            "engine": "none",
            "reason": "evaluator_unavailable",
            "count": 2,
        }
    )
    assert gap_sentence(gap) == ("No evaluator was available for an assertion about a resource 2 times.")


def test_the_policy_evaluator_is_named_as_opa() -> None:
    gap = EvaluatorDidNotDecideGap.model_validate(
        {"stage": None, "kind": "evaluator_did_not_decide", "engine": "opa", "reason": "evaluator_timeout", "count": 1}
    )
    assert gap_sentence(gap).startswith("OPA could not decide an assertion about a resource once")


def test_checks_postponed_until_after_the_deployment_are_counted_in_words() -> None:
    gap = CountGap.model_validate({"stage": None, "kind": "checked_after_deployment", "count": 2})
    assert gap_sentence(gap) == (
        "Some checks read a value that is known only after the deployment. They are checked again at post-verify. "
        "(2 checks)"
    )


def test_checks_only_a_server_decides_are_counted_in_words_of_their_own() -> None:
    gap = CountGap.model_validate({"stage": None, "kind": "value_only_a_server_supplies", "count": 1})
    assert gap_sentence(gap) == (
        "Some checks could not be decided, because they require a value that only a server supplies, and no server "
        "opened this run. (1 check)"
    )


# The contract's record, written by hand, of a plan stage that postponed its storage encryption check.
POSTPONED = VECTORS / "records" / "iac" / "local_run_postponed_storage_encryption.json"


def test_the_headline_of_a_record_with_an_open_check_says_it_is_open() -> None:
    car = CAR.model_validate(json.loads(POSTPONED.read_bytes()))
    assert "2 checks are postponed until after the deployment, with no result so far." in _status(
        car, held=True, not_decided=None, confirmed=True
    )


def test_an_open_postponed_check_is_listed_as_not_checked_yet_and_not_as_undecided() -> None:
    car = CAR.model_validate(json.loads(POSTPONED.read_bytes()))
    section = postponed_section(car)
    assert section is not None
    table = next(block for block in section.blocks if isinstance(block, Table))
    assert [row[3] for row in table.rows] == ["not checked yet", "not checked yet"]
    undecided = [line for line in _stage_uncertain(car, Stage.PLAN) if "could not be decided" in line]
    # The vector's plan stage left 3 checks unknown, and postponed 2 of them.
    assert undecided == ["At the plan stage, 1 evaluation could not be decided."]


def test_a_record_that_postponed_nothing_has_no_postponed_section() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run.json").read_bytes()))
    assert postponed_section(car) is None


def test_a_scanner_report_names_each_kind_of_result_it_could_not_read_beside_its_count() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    changed = _with_plan_scanners(
        car, report={"malformed_results": 2, "redacted_results": 3, "results_about_other_inputs": 4}
    )
    assert scanner_lines(changed)[0].endswith(", 2 unreadable, 3 hidden by redaction, 4 about other inputs")
    only_one = _with_plan_scanners(car, report={"results_about_other_inputs": 1})
    assert scanner_lines(only_one)[0].endswith(", 1 about other inputs")
    assert not any("unreadable" in line or "hidden by redaction" in line for line in scanner_lines(only_one))
    assert not any("unreadable" in line or "redaction" in line or "other inputs" in line for line in scanner_lines(car))


def _with_plan_scanners(car: CAR, **changes: object) -> CAR:
    scanners = car.stages[Stage.PLAN].scanners
    assert scanners is not None
    first = scanners.reports[0].model_copy(update=changes.get("report", {}))  # type: ignore[arg-type]
    updated = scanners.model_copy(
        update={"reports": [first, *scanners.reports[1:]], **changes.get("scanners", {})}  # type: ignore[dict-item]
    )
    plan = car.stages[Stage.PLAN].model_copy(update={"scanners": updated})
    return car.model_copy(update={"stages": {**car.stages, Stage.PLAN: plan}})


def test_a_scanner_the_run_requires_is_marked_as_required() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    tool = car.stages[Stage.PLAN].scanners.reports[0].tool  # type: ignore[union-attr]
    lines = scanner_lines(
        _with_plan_scanners(car, scanners={"scanner_requirements": [ScannerRequirement(any_of=[tool])]})
    )
    assert f"{tool} " in lines[0] and "(required)" in lines[0]
    assert not any("(required)" in line for line in scanner_lines(car))


def test_a_report_the_stage_could_not_read_in_full_explains_the_unknown_verdicts() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    changed = _with_plan_scanners(
        car, report={"malformed_results": 1, "tool_parsing_errors": 2, "results_not_listed": 1}
    )
    tool = car.stages[Stage.PLAN].scanners.reports[0].tool  # type: ignore[union-attr]
    (sentence,) = incomplete_reports(changed.stages[Stage.PLAN], "plan")
    assert sentence == (
        f"The plan stage could not read the {tool} report in full. It holds 1 result the stage "
        f"could not read. {tool} could not parse 2 files. Its summary counts 1 result the report does not "
        f"list. So {tool}'s verdict is unknown for every resource the report does not fail."
    )
    assert incomplete_reports(car.stages[Stage.PLAN], "plan") == []


def test_a_report_that_holds_redacted_and_other_input_results_says_so_in_its_own_sentences() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    changed = _with_plan_scanners(car, report={"redacted_results": 2, "results_about_other_inputs": 1})
    tool = car.stages[Stage.PLAN].scanners.reports[0].tool  # type: ignore[union-attr]
    (sentence,) = incomplete_reports(changed.stages[Stage.PLAN], "plan")
    assert "It holds 2 results the stage could not read because the CLI hid a value in them." in sentence
    assert "It holds 1 result about inputs that no scanner check of the run reads." in sentence
    assert f"{tool}'s verdict is unknown" in sentence


def test_values_the_cli_hid_in_a_report_are_named_beside_it_and_as_the_cause_is_not_repeated() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    hidden = {"sensitive_value_reuse": 1}
    changed = _with_plan_scanners(car, report={"redacted_results": 1, "redacted_values": hidden})
    assert scanner_lines(changed)[0].endswith(
        ", 1 hidden by redaction, 1 value the CLI hid (it repeats a sensitive value)"
    )
    (sentence,) = incomplete_reports(changed.stages[Stage.PLAN], "plan")
    assert "hidden value may be why" not in sentence
    only_hidden = _with_plan_scanners(car, report={"redacted_values": hidden})
    assert incomplete_reports(only_hidden.stages[Stage.PLAN], "plan") == []


def test_every_status_and_every_redaction_reason_has_words_of_its_own() -> None:
    """A code printed as it is reads like a word but stays a code, so each one the report shows has a table entry."""
    assert all(status_word(status) == DISPLAY_WORDS.result_statuses[status].word for status in STATUSES)
    assert set(REDACTION_REASONS) == {reason for group in get_args(RedactionReason) for reason in get_args(group)}


def test_the_report_names_the_scanner_check_mappings_and_the_exceptions_file_a_stage_read_its_scanners_with() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    lines = scanner_setup_lines(car)
    starter = next(each for each in car.stages[Stage.PLAN].scanners.scanner_check_mappings if each.file_path is None)  # type: ignore[union-attr]
    assert (
        f"Plan stage: scanner check mapping {starter.id} {starter.version} (shipped with Iltero), mapping "
        f"{starter.assertions_mapped} assertions"
    ) in lines
    assert any("the project's own, from payments.json" in line for line in lines)
    used = LocalExceptionsUsed(file_path="policy/exceptions.yaml", digest="sha256:" + "1" * 64, copy_path="x.yaml")
    with_file = _with_plan_scanners(car, scanners={"local_exceptions": used})
    assert (
        f"Plan stage: the project's exceptions file policy/exceptions.yaml, digest {used.digest}"
        in scanner_setup_lines(with_file)
    )


def test_the_report_names_the_served_exceptions_a_stage_kept_and_each_failure_they_cover() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run.json").read_bytes()))
    failed = next(event for event in car.events if event.evaluation.status == "fail")
    failure = {
        "kind": "resources",
        "assertion": failed.assertion.model_dump(mode="json"),
        "resource": failed.subject.identities[0].model_dump(mode="json"),
        "engine": "opa",
        "exception_id": "exc_0001",
    }
    used = {"digest": "sha256:" + "2" * 64, "copy_path": "units/root/plan/served-exceptions.json"}
    plan = car.stages[Stage.PLAN].model_copy(
        update={"served_exceptions": ServedExceptionsUsed.model_validate(used | {"excepted_failures": [failure]})}
    )
    lines = scanner_setup_lines(car.model_copy(update={"stages": {**car.stages, Stage.PLAN: plan}}))
    assert f"Plan stage: the exceptions the server sent, digest {used['digest']}, cover 1 failed result" in lines
    assert (
        f"Plan stage: exception exc_0001 covers the failure of {failed.assertion.id} {failed.assertion.version} "
        f"for {failed.subject.identities[0].value} (OPA)"
    ) in lines


def test_the_report_names_a_failed_check_of_findings_the_served_exceptions_cover() -> None:
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run.json").read_bytes()))
    cases = json.loads((VECTORS / "vulnerability_exceptions" / "cases.json").read_bytes())
    failure = next(case["expected"]["excepted_failure"] for case in cases if case["expected"]["excepted_failure"])
    used = {"digest": "sha256:" + "2" * 64, "copy_path": "units/root/pre_deploy/served-exceptions.json"}
    pre_deploy = car.stages[Stage.PLAN].model_copy(
        update={"served_exceptions": ServedExceptionsUsed.model_validate(used | {"excepted_failures": [failure]})}
    )
    lines = scanner_setup_lines(car.model_copy(update={"stages": {Stage.PRE_DEPLOY: pre_deploy}}))
    count = len(failure["excepted_findings"])
    findings = "its 1 finding" if count == 1 else f"all {count} of its findings"
    assertion = failure["assertion"]
    assert (
        f"Pre-deploy stage: exceptions cover the failure of {assertion['id']} {assertion['version']}, for {findings} "
        "(OPA)"
    ) in lines


def test_a_required_scanner_with_no_result_in_the_record_is_named() -> None:
    """Such a scanner leaves no gap, so the report says it decided nothing. One that has results is not named."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    assert "checkov" in {event.engine for event in car.events}
    required = _with_plan_scanners(car, scanners={"scanner_requirements": [ScannerRequirement(any_of=["checkov"])]})
    assert not any("requires" in line for line in scanner_setup_lines(required))
    without = car.model_copy(update={"events": [event for event in car.events if event.engine != "checkov"]})
    lines = scanner_setup_lines(
        _with_plan_scanners(without, scanners={"scanner_requirements": [ScannerRequirement(any_of=["checkov"])]})
    )
    assert any(
        line.startswith("Plan stage: the run requires Checkov, but no assertion in this record was decided with it")
        for line in lines
    )


def test_a_redaction_reason_this_cli_does_not_name_still_reads_as_words() -> None:
    """A record from another writer may give a reason the table does not hold, and the report still prints it."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    changed = _with_plan_scanners(car, report={"redacted_values": {"some_new_reason": 2}})
    assert scanner_lines(changed)[0].endswith(", 2 values the CLI hid (some new reason)")


def test_the_report_names_a_served_scanner_check_mapping_as_served() -> None:
    """A served mapping names no file, like the shipped one, but the report never calls it shipped."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes()))
    plan = car.stages[Stage.PLAN]
    assert plan.scanners is not None
    starter = next(each for each in plan.scanners.scanner_check_mappings if each.origin == "shipped")
    served = starter.model_copy(update={"origin": "served", "id": "ILT.SCANNER_CHECKS.CATALOG"})
    record = _with_plan_scanners(car, scanners={"scanner_check_mappings": [served]})
    lines = scanner_setup_lines(record)
    assert any(
        "ILT.SCANNER_CHECKS.CATALOG" in line and "(sent by the server that opened the run)" in line for line in lines
    )
    assert not any("shipped with Iltero" in line for line in lines)


@pytest.mark.parametrize(
    ("kind", "why"),
    [
        (
            "provider_has_no_resource_categories",
            "No check that selects resources by category can reach some resources,",
        ),
        ("provider_source_not_reviewed", "The list of resource categories may not describe some resources,"),
    ],
)
def test_a_provider_source_gap_names_why_its_source_and_how_many(kind: str, why: str) -> None:
    gap = ProviderSourceGap(stage=None, kind=kind, provider_source="registry.terraform.io/hashicorp/local", count=2)
    sentence = gap_sentence(gap)
    assert sentence.startswith(why)
    assert sentence.endswith("(2 resources from registry.terraform.io/hashicorp/local)")


def test_a_stage_that_left_out_assertions_names_each_with_the_reason() -> None:
    car = CAR.model_validate(json.loads(POSTPONED.read_bytes()))
    entries = [
        {"id": id_, "version": "1.0.0", "digest": "sha256:" + "a" * 64, "reason": "outside_the_activity"}
        for id_ in ("ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT", "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN")
    ]
    document = json.loads(POSTPONED.read_bytes())
    document["stages"]["plan"]["excluded_assertions"] = entries
    left_out = CAR.model_validate(document)
    lines = [line for line in _stage_uncertain(left_out, Stage.PLAN) if "left out" in line]
    assert lines == [
        "At the plan stage, 2 assertions were left out because a run of this kind of change does not evaluate them: "
        "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT, ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN."
    ]
    assert not [line for line in _stage_uncertain(car, Stage.PLAN) if "left out" in line]


def test_a_setting_paired_by_inference_is_worded_and_is_not_a_part_left_unchecked() -> None:
    sentence = gap_sentence(CountGap(kind="settings_matched_by_inference", count=2))
    assert sentence == (
        "The plan does not show which resource some settings belong to. Each was paired with a resource by its index "
        "or key. A pairing can be wrong, so a check that reads one can have read a setting of another resource. "
        "(2 pairings)"
    )
    assert "settings_matched_by_inference" in DESCRIPTIVE_GAPS


def test_every_count_gap_the_plan_stage_names_has_words() -> None:
    assert {"settings_matched_by_inference", "unresolved_references"} <= set(PLAN_GAPS) & set(GAP_UNITS)
