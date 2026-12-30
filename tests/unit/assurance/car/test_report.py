"""A record's report: five questions answered from the record alone, opened by what integrity does not show."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, OutOfScope
from iltero_schemas.models.common.context_parts import Named
from iltero_schemas.models.common.coverage import (
    VERDICT_RANKING,
    Verdict,
    every_required_check_made,
)
from iltero_schemas.models.common.coverage_gaps import PlanFlagGap
from iltero_schemas.models.common.coverage_parts import Excluded, ExclusionReason
from iltero_schemas.models.common.event import OpaEvaluator
from iltero_schemas.models.common.evidence_status import PLAN_REASON, EvidenceStatus, GapReason
from iltero_schemas.models.common.reference_time import ReferenceTimeSource

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.clock import CLOCKS
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import (
    APPLY_JOB_UNKNOWN,
    APPROVALS_UNKNOWN,
    INTEGRITY_IS_NOT_AUTHORIZATION,
    MEMORY_NOT_ENFORCED,
    NO_APPROVAL,
    NO_FRAMEWORK,
    UNSIGNED,
    build_report,
    check_out_dir,
)
from iltero.assurance.car.report.display import verdict_sentence, verdict_word
from iltero.assurance.car.report.evidence import BY_HAND, MATCHES, NOT_ESTABLISHED, evidence_section
from iltero.assurance.car.report.html import escape as html_escape
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.markdown import escape as markdown_escape
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.model import Facts, FindingList, Items, Paragraph, Report, Section, Table
from iltero.assurance.car.report.text import plain
from iltero.assurance.car.report.words import (
    EXCLUSIONS,
    HIDDEN_ADDRESS,
    LEFT_OUT_BECAUSE,
    MAX_SHOWN_ADDRESS,
    PLAN_FLAGS_NOT_REPORTED,
    PLAN_GAPS,
    TOOL_VERSION_NOT_REPORTED,
    gap_sentence,
    shown_address,
    verdict_words,
)
from iltero.assurance.car.verified import verify_record
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.evaluation.custom_policy import CUSTOM_REGO
from iltero.assurance.iac.car import report as iac_report
from iltero.assurance.iac.car.report import NO_POST_VERIFY, PLAN_BINDING, PLAN_BINDING_KEPT_VALUES
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.stage_outcomes import with_outcome
from tests.unit.assurance.car.conftest import with_pre_deploy_stage

QUESTIONS = [
    "What change was evaluated?",
    "What was checked?",
    "What happened?",
    "Does the evidence match?",
    "What remains uncertain?",
]


@pytest.fixture
def record(recorded: Path) -> Record:
    return load_record(recorded / "units" / "root")


def _report(record: Record, **car: Any) -> Report:
    """The report of ``record``, with parts of its record replaced, verified as the record it came from."""
    changed = dataclasses.replace(record, car=record.car.model_copy(update=car)) if car else record
    return build_report(
        changed,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )


def _section(report: Report, question: str) -> Section:
    return next(section for section in report.sections if section.question == question)


def _items(report: Report, question: str) -> tuple[str, ...]:
    blocks = _section(report, question).blocks
    return tuple(item for block in blocks if isinstance(block, Items) for item in block.items)


def _facts(report: Report, question: str = QUESTIONS[0]) -> dict[str, str]:
    (facts,) = [block for block in _section(report, question).blocks if isinstance(block, Facts)]
    return dict(facts.rows)


def _paragraphs(report: Report, question: str) -> list[str]:
    return [block.text for block in _section(report, question).blocks if isinstance(block, Paragraph)]


def _lower(text: str) -> str:
    """Contract words as they read inside a sentence."""
    return text[:1].lower() + text[1:]


def test_the_report_answers_the_five_questions_in_order(record: Record) -> None:
    assert [section.question for section in _report(record).sections] == QUESTIONS


def test_the_report_opens_with_what_integrity_does_not_show(record: Record) -> None:
    report = _report(record)
    assert report.verified and report.notice == (INTEGRITY_IS_NOT_AUTHORIZATION, UNSIGNED)
    assert report.status.endswith(
        "Integrity: the record's files agree. It is unsigned, and only its writer vouches for it."
    )


def test_the_status_says_which_stage_decided_the_verdict_and_why(record: Record) -> None:
    status = _report(record).status
    assert status.startswith(
        f"Verdict: {_lower(DISPLAY_WORDS.verdicts['incomplete'].word)}. At the plan stage, "
        f"{_lower(DISPLAY_WORDS.verdicts['incomplete'].reasons['not_evaluated'].text)}"
    )


def test_every_verdict_and_reason_is_worded_by_the_contract() -> None:
    for value, reason in VERDICT_RANKING:
        assert verdict_word(value) == DISPLAY_WORDS.verdicts[value].word
        expected = DISPLAY_WORDS.verdicts[value].reasons.get(reason) if reason else None
        assert verdict_sentence(value, reason) == (expected or DISPLAY_WORDS.verdicts[value].sentence).text


def test_a_record_that_does_not_verify_says_so_first_and_establishes_nothing(recorded: Path) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    report = _report(load_record(recorded / "units" / "root"))
    assert not report.verified and report.title.startswith("UNVERIFIED: ")
    assert report.notice[0].startswith("This record failed verification")
    assert "Integrity: verification FAILED" in report.status
    assert _items(report, QUESTIONS[4])[0] == "Verification failed. Nothing in this report is established."
    assert render_markdown(report).splitlines()[2].startswith("## ✗ This record failed verification")
    assert '<div class="failed" role="alert">' in render_html(report)


def test_the_change_section_states_the_record_as_its_writer_states_it(record: Record) -> None:
    report = _report(record)
    assert isinstance(_section(report, QUESTIONS[0]).blocks[0], Paragraph)
    facts = _facts(report)
    assert facts["Record id"] == record.car.metadata.uuid and facts["Repository"] == "Not recorded"
    assert facts["Retention"] == "The record does not say how long it is kept."


def test_the_repository_is_shown_when_the_record_names_one(record: Record) -> None:
    source = record.car.subject.source.model_copy(update={"repository": Named(name="acme/infra")})
    subject = record.car.subject.model_copy(update={"source": source})
    assert _facts(_report(record, subject=subject))["Repository"] == "acme/infra"


def test_a_resource_left_out_is_named_by_its_position_and_its_address_or_said_to_be_hidden(record: Record) -> None:
    excluded = [
        Excluded(plan_index=0, id="aws_s3_bucket.old", reason="deposed"),
        Excluded(plan_index=1, id=None, reason="identity_redacted"),
        Excluded(plan_index=2, id=None, reason="identity_redacted"),
    ]
    in_scope = record.car.coverage.subjects_in_scope.model_copy(update={"excluded": excluded})
    coverage = record.car.coverage.model_copy(update={"subjects_in_scope": in_scope})
    items = _items(_report(record, coverage=coverage), QUESTIONS[1])
    deposed, hidden = EXCLUSIONS["deposed"], EXCLUSIONS["identity_redacted"]
    assert f"aws_s3_bucket.old, at position 0 in the plan, was left out of the evaluation: {deposed}." in items
    assert f"{HIDDEN_ADDRESS}, at position 1 in the plan, was left out of the evaluation: {hidden}." in items
    assert f"{HIDDEN_ADDRESS}, at position 2 in the plan, was left out of the evaluation: {hidden}." in items


def test_an_address_shows_every_character_that_does_not_show_as_its_code() -> None:
    assert shown_address("a\u200bb") == "a\\u200bb"
    assert shown_address("a\u00a0b") != shown_address("a b")
    assert shown_address("\u202e") == "\\u202e"
    assert shown_address("a\\u200bb") == "a\\\\u200bb"
    assert shown_address("x\U000e0041") == "x\\U000e0041"


def test_a_long_address_is_cut_short_so_the_reason_still_shows() -> None:
    assert shown_address("a" * (MAX_SHOWN_ADDRESS + 1)) == "a" * MAX_SHOWN_ADDRESS + "…"
    assert shown_address("a" * MAX_SHOWN_ADDRESS) == "a" * MAX_SHOWN_ADDRESS


def test_every_exclusion_reason_and_clock_the_contract_allows_has_words() -> None:
    assert set(EXCLUSIONS) == set(get_args(ExclusionReason))
    assert set(CLOCKS) == set(get_args(ReferenceTimeSource))


def test_the_titles_come_from_the_assertions_the_record_keeps(record: Record) -> None:
    (assertions, *_) = [b for b in _section(_report(record), QUESTIONS[1]).blocks if isinstance(b, Table)]
    titles = {row[1]: row[3] for row in assertions.rows}
    assert (
        titles["ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS"]
        == "An RDS instance keeps automated backups for at least seven days"
    )


def test_checks_that_could_not_be_decided_are_listed_with_their_reason(record: Record) -> None:
    (listed,) = [b for b in _section(_report(record), QUESTIONS[1]).blocks if isinstance(b, FindingList)]
    assert listed.stage == "Plan"
    assert {finding.why for finding in listed.findings} == {
        (DISPLAY_WORDS.status_reasons["not_evaluated"]["evaluator_unavailable"].sentence.text,),
    }


def test_the_no_failure_line_is_never_shown_over_a_coverage_gap(record: Record) -> None:
    paragraphs = [b.text for b in _section(_report(record), QUESTIONS[1]).blocks if isinstance(b, Paragraph)]
    assert "No check failed, and none was left undecided." not in paragraphs


def test_what_remains_uncertain_names_the_missing_stages_the_approval_and_the_framework(record: Record) -> None:
    items = _items(_report(record), QUESTIONS[4])
    assert f"The pre-deploy stage is not in scope: {LEFT_OUT_BECAUSE['needs_the_server']}." in items
    assert "The record has no post-deploy stage." in items
    assert NO_APPROVAL not in items and items[-1] == NO_FRAMEWORK


def test_what_remains_uncertain_names_the_subjects_no_assertion_reached_and_the_hidden_values(record: Record) -> None:
    plan = record.car.stages[Stage.PLAN]
    passing = with_outcome(plan, ExitCode.OK)
    items = _items(_report(record, stages={Stage.PLAN: passing}), QUESTIONS[4])
    unchecked = plan.coverage.subjects_in_scope.value - plan.coverage.subjects_evaluated
    in_scope = plan.coverage.subjects_in_scope.value
    assert f"At the plan stage, no assertion applied to {unchecked} of the {in_scope} subjects in scope." in items
    hidden = len(plan.redaction.redacted)
    assert hidden and f"At the plan stage, {hidden} values were hidden from the assertions." in items


@pytest.mark.parametrize("enforced", [False, True])
def test_what_remains_uncertain_says_when_the_evaluator_s_memory_limit_was_not_enforced(
    record: Record, enforced: bool
) -> None:
    limits = {
        "timeout_seconds": 30.0,
        "memory_limit": {"bytes": None, "enforced": enforced, "kind": "none"},
        "max_output_bytes": 1024,
        "evaluations_per_process": 1,
        "input_bytes_per_process": 16 * 1024 * 1024,
        "capabilities_digest": "sha256:" + "a" * 64,
        "platform": "darwin_arm64",
    }
    opa = OpaEvaluator.model_validate(
        {"engine": "opa", "version": "1.0.0", "digest": "sha256:" + "b" * 64, "limits": limits}
    )
    first, *rest = record.car.events
    ran = first.model_copy(update={"provenance": first.provenance.model_copy(update={"evaluator": opa})})
    items = _items(_report(record, events=[ran, *rest]), QUESTIONS[4])
    assert (MEMORY_NOT_ENFORCED in items) is not enforced


def test_the_evidence_section_answers_first_and_in_words(record: Record) -> None:
    report = _report(record)
    assert _paragraphs(report, QUESTIONS[3])[0] == MATCHES
    facts = _facts(report, QUESTIONS[3])
    assert list(facts) == [
        "Signature",
        "Signing keys file",
        "Run statement",
        "Trust level",
        "Signing keys file each stage says it used",
        "Checks run again",
        "Rules",
        "Verified at",
        "Applied plan is the checked plan",
    ]
    assert not any(re.search(r"[a-z]_[a-z]|\(s\)", value) for value in facts.values())


def test_the_evidence_section_of_a_record_that_does_not_verify_says_no_and_lists_the_problems(recorded: Path) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    report = _report(load_record(recorded / "units" / "root"))
    (first, problems, facts) = _section(report, QUESTIONS[3]).blocks
    assert isinstance(first, Paragraph) and first.text.startswith("No. Verification found ")
    assert isinstance(problems, Items) and problems.items
    assert isinstance(facts, Facts)
    shown = dict(facts.rows)
    assert shown["Rules"] == shown["Trust level"] == shown["Applied plan is the checked plan"] == NOT_ESTABLISHED


def test_what_happened_does_not_repeat_the_verdict(record: Record) -> None:
    assert not [text for text in _paragraphs(_report(record), QUESTIONS[2]) if text.startswith("The record's verdict")]


def _out_of_scope(stage: str, basis: str) -> dict[str, Any]:
    declared = {"path": ".iltero/config.yml", "digest": "sha256:" + "0" * 64} if basis == "project_config" else None
    return {"out_of_scope": [OutOfScope.model_validate({"stage": stage, "reason": basis, "declared_in": declared})]}


def _plan_coverage(car: Any, *, truncated: bool = False, sampled: bool = False) -> dict[str, Any]:
    plan = car.stages[Stage.PLAN]
    flags = {"truncated": plan.coverage.truncated.model_copy(update={"value": truncated}), "sampled": sampled}
    return {"stages": {Stage.PLAN: plan.model_copy(update={"coverage": plan.coverage.model_copy(update=flags)})}}


def _has_gaps(*reasons: GapReason) -> EvidenceStatus:
    return EvidenceStatus(value="has_gaps", reasons=list(reasons))


def _plan_not_complete(car: Any) -> dict[str, Any]:
    """The plan stage's evidence and the record's with gaps as the contract writes them: the record's names the
    stage."""
    detail = "the plan does not say it is complete"
    plan = car.stages[Stage.PLAN]
    own = _has_gaps(GapReason(reason=PLAN_REASON, stage=None, detail=detail))
    return {
        "stages": {Stage.PLAN: plan.model_copy(update={"evidence_status": own})},
        "evidence_status": _has_gaps(GapReason(reason=PLAN_REASON, stage=Stage.PLAN, detail=detail)),
    }


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda car: _out_of_scope("post_verify", "not_supported"), NO_POST_VERIFY),
        (
            lambda car: _out_of_scope("pre_deploy", "project_config"),
            "The pre-deploy stage is not in scope: the project's configuration leaves it out.",
        ),
        (
            lambda car: {"evidence_status": _has_gaps(GapReason(reason=PLAN_REASON, stage=None, detail="x"))},
            "The record's evidence has gaps. X.",
        ),
        (
            lambda car: _plan_not_complete(car),
            "The record's evidence has gaps. At the plan stage, the plan does not say it is complete.",
        ),
        (lambda car: _plan_coverage(car, truncated=True), "At the plan stage, the evaluation input was cut short."),
        (
            lambda car: _plan_coverage(car, sampled=True),
            "At the plan stage, only a sample of the subjects was checked.",
        ),
    ],
)
def test_each_limit_of_the_record_is_named(record: Record, change: Callable[[Any], dict[str, Any]], says: str) -> None:
    assert says in _items(_report(record, **change(record.car)), QUESTIONS[4])


@pytest.mark.parametrize("render", [render_markdown, render_html])
def test_both_formats_carry_every_question_and_the_notice(record: Record, render: Callable[[Report], str]) -> None:
    document = render(_report(record))
    escape = markdown_escape if render is render_markdown else html_escape
    for text in (*QUESTIONS, INTEGRITY_IS_NOT_AUTHORIZATION, UNSIGNED):
        assert escape(text) in document


def test_a_report_is_never_written_inside_a_record_package(record: Record, tmp_path: Path) -> None:
    """A bundle lists every file it holds; a report written into one would be a file it does not list."""
    bundle = dataclasses.replace(record, manifest={})
    with pytest.raises(UsageError, match="inside the record package"):
        check_out_dir(bundle.root / "reports", bundle)
    check_out_dir(tmp_path / "elsewhere", bundle)
    check_out_dir(record.root / "reports", record)


def test_the_assertions_table_says_how_many_subjects_each_assertion_applied_to(record: Record) -> None:
    (assertions, *_) = [b for b in _section(_report(record), QUESTIONS[1]).blocks if isinstance(b, Table)]
    per_assertion = record.car.stages[Stage.PLAN].coverage.subjects_per_assertion
    assert assertions.header[-1] == "Subjects"
    assert {f"{row[1]}@{row[2]}": int(row[4]) for row in assertions.rows} == per_assertion


@pytest.mark.parametrize(
    "unknown",
    [True, False],
    ids=["unknown details of the apply job", "no details of the apply job"],
)
def test_a_pre_deploy_stage_that_kept_the_apply_job_s_facts_as_unknown_says_what_the_record_does_not_show(
    record: Record, unknown: bool
) -> None:
    kept = record.car.stages[Stage.PLAN].model_copy(update={"apply_job_details": NOT_SUPPLIED if unknown else None})
    car = with_pre_deploy_stage(record.car, kept)
    items = _items(
        build_report(
            dataclasses.replace(record, car=car),
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ),
        QUESTIONS[4],
    )
    assert (APPLY_JOB_UNKNOWN in items) is unknown


def test_a_pre_deploy_stage_without_approvals_says_no_approval_is_recorded(record: Record) -> None:
    car = with_pre_deploy_stage(record.car, record.car.stages[Stage.PLAN].model_copy(update={"approvals": []}))
    items = _items(
        build_report(
            dataclasses.replace(record, car=car),
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ),
        QUESTIONS[4],
    )
    assert NO_APPROVAL in items and APPROVALS_UNKNOWN not in items


def test_a_pre_deploy_stage_that_kept_the_marker_says_whether_the_change_was_approved_is_unknown(
    record: Record,
) -> None:
    car = with_pre_deploy_stage(
        record.car, record.car.stages[Stage.PLAN].model_copy(update={"approvals": NOT_SUPPLIED})
    )
    items = _items(
        build_report(
            dataclasses.replace(record, car=car),
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ),
        QUESTIONS[4],
    )
    assert APPROVALS_UNKNOWN in items and NO_APPROVAL not in items


def test_the_coverage_gap_line_is_not_repeated_as_subjects_no_assertion_reached(record: Record) -> None:
    assert not every_required_check_made(record.car.stages[Stage.PLAN].coverage)
    assert not [item for item in _items(_report(record), QUESTIONS[4]) if "no assertion applied to" in item]


def test_the_evidence_section_says_how_many_rules_were_written_by_hand(record: Record) -> None:
    def by_hand(event: Any) -> Any:
        return event.model_copy(
            update={"provenance": event.provenance.model_copy(update={"assertion_source": CUSTOM_REGO})}
        )

    car = record.car.model_copy(update={"events": [by_hand(event) for event in record.car.events]})
    rules = dict(
        next(
            b
            for b in evidence_section(
                car,
                verify_record(
                    record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
                ),
            ).blocks
            if isinstance(b, Facts)
        ).rows
    )
    written = len({event.assertion.id for event in car.events})
    assert rules["Rules"] == BY_HAND.format(programs=f"{written} programs were written")


def _binding_shown(record: Record, car: CAR, monkeypatch: pytest.MonkeyPatch, status: str) -> str:
    monkeypatch.setattr(iac_report, "binding_status", lambda car: status)
    shown = dict(
        next(
            b
            for b in evidence_section(
                car,
                verify_record(
                    record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
                ),
            ).blocks
            if isinstance(b, Facts)
        ).rows
    )
    return str(shown["Applied plan is the checked plan"])


@pytest.mark.parametrize("status", ["not_checked", "same", "other", "undecided"])
def test_the_evidence_section_states_each_plan_binding_answer(
    record: Record, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    """In a run with a saved plan file, the binding compared every value."""
    change = iac_change(record.car)
    plan = change.plan.model_copy(update={"artifact_digest_source": "saved_plan"})
    car = record.car.model_copy(update={"change": change.model_copy(update={"plan": plan})})
    assert _binding_shown(record, car, monkeypatch, status) == PLAN_BINDING[status]  # type: ignore[index]


def test_the_same_plan_of_a_run_of_the_cli_s_own_without_a_saved_plan_file_names_what_was_compared(
    record: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert iac_change(record.car).plan.artifact_digest_source == "not_provided"
    assert record.car.run.opened_by == "local"
    assert _binding_shown(record, record.car, monkeypatch, "same") == PLAN_BINDING_KEPT_VALUES


@pytest.mark.parametrize("kind", ["plan_incomplete", "plan_not_applyable"])
def test_a_plan_flag_the_tool_did_not_report_is_not_said_to_be_false(kind: str) -> None:
    assert gap_sentence(PlanFlagGap(kind=kind, value=NOT_REPORTED)) == PLAN_FLAGS_NOT_REPORTED[kind]
    assert gap_sentence(PlanFlagGap(kind=kind, value=False)) == PLAN_GAPS[kind]


def test_a_tool_version_the_plan_does_not_give_is_said_to_be_not_reported(record: Record) -> None:
    plan = record.car.change.plan.model_copy(update={"tool_version": NOT_REPORTED})
    assert (
        _facts(_report(record, change=record.car.change.model_copy(update={"plan": plan})))["Infrastructure tool"]
        == f"terraform {TOOL_VERSION_NOT_REPORTED}"
    )
    assert _facts(_report(record))["Infrastructure tool"] == f"terraform {record.car.change.plan.tool_version}"


def test_a_value_the_report_shows_keeps_its_characters_on_one_line() -> None:
    """A title naming the IPv6 range ``::/0`` keeps it in a report, which a CI system does not read as commands."""
    assert plain("no SSH from 0.0.0.0/0 or ::/0\n##[x]") == "no SSH from 0.0.0.0/0 or ::/0 ##[x]"


def test_the_clock_column_says_in_words_where_the_time_came_from(record: Record) -> None:
    (table, *_) = [block for block in _section(_report(record), QUESTIONS[2]).blocks if isinstance(block, Table)]
    assert table.rows[0][2] == CLOCKS["runner_clock"]


def test_the_evidence_section_says_no_stage_named_a_signing_keys_file_for_a_local_run(record: Record) -> None:
    facts = _facts(_report(record), QUESTIONS[3])
    assert facts["Signing keys file each stage says it used"] == "None. No stage ran a bundle served by a server."
    level = DISPLAY_WORDS.trust_levels["self_attested"]
    assert facts["Trust level"] == f"{level.label} — {_lower(level.reasons['run_opened_locally'].text)}"


def test_a_verdict_with_a_reason_says_it_in_the_contract_s_words() -> None:
    """A verdict not met because every failure was excepted still says so, as the contract words it."""
    reason = DISPLAY_WORDS.verdicts["not_met"].reasons["every_failure_excepted"].text
    expected = reason[:1].lower() + reason[1:].rstrip(".")
    verdict = Verdict.model_construct(value="not_met", reason="every_failure_excepted", stage=None)
    assert verdict_words(verdict) == f"checks not met ({expected})"
