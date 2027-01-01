"""The sentences a runtime check says about a run, and the age of a report by this machine's clock."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.models.iac.identity_resolution import UnresolvedReasonAtRuntime

from iltero.assurance.iac.runtime.check import reading, run_words
from iltero.assurance.iac.runtime.check.reading import check_report_file
from iltero.assurance.iac.runtime.check.run_result import RunResult, UnitResult, fold_unit_results
from iltero.assurance.run.result import typed
from iltero.cloud.iac import runtime_upload
from iltero.cloud.iac.runtime_answers import UnitStatus, UnitUpload
from iltero.core.console import sanitize_console_text
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.tracked_samples import ACCOUNT, report_at, sample_findings

GIVEN = "The file given with --scanner-report"


def _unit(
    name: str,
    code: ExitCode = ExitCode.OK,
    *,
    something: bool = True,
    failed: bool = False,
    applied: bool = True,
) -> UnitResult:
    return UnitResult(name, code, something, failed, applied)


def _result(*units: UnitResult, **changes: Any) -> RunResult:
    given: dict[str, Any] = {
        "reading_is_empty": False,
        "reading_names_no_account": False,
        "applied_documents_only": False,
        "unresolved_by_reason": {},
        "unresolved_failed": 0,
        **changes,
    }
    return fold_unit_results(units, **given)


@pytest.mark.parametrize(
    ("unit", "said"),
    [
        (_unit("a"), "Every required check that applies to this unit passed."),
        (_unit("a", ExitCode.ASSERTION_FAILED, failed=True), "At least one check failed."),
        (
            _unit("a", ExitCode.COVERAGE_GAP, failed=True),
            "At least one check failed. The check of this unit is also incomplete.",
        ),
        (
            _unit("a", ExitCode.INDETERMINATE, failed=True),
            "At least one check failed. At least one other check could not be decided.",
        ),
        (_unit("a", ExitCode.INDETERMINATE), "At least one check could not be decided."),
        (_unit("a", ExitCode.COVERAGE_GAP, applied=False, something=False), run_words.NO_DOCUMENT),
        (
            _unit("a", ExitCode.COVERAGE_GAP),
            "The check of this unit is incomplete.",
        ),
    ],
)
def test_the_check_sentence_of_a_unit(unit: UnitResult, said: str) -> None:
    assert run_words.unit_sentence(unit) == said


@pytest.mark.parametrize(
    ("with_a_resource", "said"), [(1, "It selected at least one resource"), (0, "It selected no resource")]
)
def test_the_words_for_one_assertion(with_a_resource: int, said: str) -> None:
    assert said in run_words.assertions_sentence(1, with_a_resource)


def test_a_run_that_requires_no_assertion_says_that_nothing_was_checked() -> None:
    assert run_words.assertions_sentence(0, 0) == "The run requires no assertion, so nothing was checked."


@pytest.mark.parametrize(
    ("command", "unit", "said"),
    [
        (
            ExitCode.RECORD_NOT_SAVED,
            _unit("a"),
            "Every check that applies passed, but the command had another problem.",
        ),
        (
            ExitCode.ASSERTION_FAILED,
            _unit("a", ExitCode.ASSERTION_FAILED, failed=True),
            "The runtime check did not pass.",
        ),
    ],
)
def test_the_closing_sentence_blames_the_checks_only_when_one_did_not_pass(
    command: ExitCode, unit: UnitResult, said: str
) -> None:
    assert run_words.closing_sentence(command, _result(unit)) == f"{said} What needs attention:"


def test_each_reason_of_the_contract_for_an_unmatched_resource_has_a_sentence() -> None:
    assert set(run_words.UNMATCHED_SENTENCES) == set(get_args(UnresolvedReasonAtRuntime))


def test_the_unmatched_words_follow_the_count() -> None:
    assert run_words.unmatched_heading(1, 0).startswith("1 resource in the scan results")
    assert "It failed no scanner check." in run_words.unmatched_heading(1, 0)
    assert "2 resources" in run_words.unmatched_heading(2, 1)
    assert "1 of them failed a scanner check." in run_words.unmatched_heading(2, 1)
    assert "this belongs" in run_words.unmatched_sentence("withheld_by_the_server", 1)
    assert "these belong" in run_words.unmatched_sentence("withheld_by_the_server", 2)


def test_a_long_list_of_units_never_cuts_the_instruction_or_a_unit() -> None:
    names = [f"unit-with-a-rather-long-name-{number:02d}a" for number in range(64)]
    uploads = tuple(
        UnitUpload(name, UnitStatus.NO_ANSWER, None, "", ExitCode.RECORD_NOT_SAVED, may_still_be_accepted=True)
        for name in names
    )
    advice = runtime_upload._advice(uploads)
    assert advice is not None
    result = _result(*[_unit(name) for name in names])
    lines = run_words.next_steps(
        result, dict.fromkeys(names), advice=advice, every_record_checked=False, environment="production"
    )
    assert lines[0].startswith("Do not close the run yet")
    fact_lines = run_words.Fact("These units:", tuple(names)).lines
    for line in [*lines, *fact_lines]:
        assert sanitize_console_text(line) == " ".join(line.split()) and len(line) <= 500
    assert all(name in " ".join(lines) and name in " ".join(fact_lines) for name in names)


def test_the_next_steps_name_the_report_the_deployment_and_the_close_command(tmp_path: Path) -> None:
    result = _result(
        _unit("a", ExitCode.ASSERTION_FAILED, failed=True),
        _unit("b", ExitCode.COVERAGE_GAP, applied=False),
        _unit("c"),
    )
    spaced = tmp_path / "with a space" / "a.json"
    records = {"a": spaced, "b": tmp_path / "b.json", "c": tmp_path / "c.json"}
    assert run_words.next_steps(result, records, advice=None, every_record_checked=True, environment="production") == [
        f"To see which checks and why, run: iltero record report {typed(spaced)}",
        "Deploy unit b in a tracked run, then check again.",
        "Close the run from a later job: iltero run close --runtime-check --environment production",
    ]
    assert typed(spaced) != str(spaced)


def test_the_closing_line_of_a_passing_run_counts_the_units_with_nothing_to_check() -> None:
    said = run_words.closing_sentence(ExitCode.OK, _result(_unit("a"), _unit("b", something=False)))
    assert said.startswith("The runtime check passed. Every check that applies passed")
    assert said.endswith("1 unit had nothing to check.")


def _clock(monkeypatch: pytest.MonkeyPatch, after_the_reading: timedelta) -> None:
    read = _read_time()
    monkeypatch.setattr(
        reading,
        "now_rfc3339_milliseconds",
        lambda: (read + after_the_reading).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    )


def _read_time() -> datetime:
    return datetime.fromisoformat(
        reading._reading_of("prowler")(sample_findings(), []).read_at  # type: ignore[arg-type]
    )


_HOURS = timedelta(hours=6, minutes=5)
_AHEAD = timedelta(minutes=5)


@pytest.mark.parametrize(
    ("after_the_reading", "refused"),
    [
        (_HOURS, None),
        (_HOURS + timedelta(seconds=1), "was made more than 6 hours and 5 minutes ago"),
        (-_AHEAD, None),
        (-_AHEAD - timedelta(seconds=1), "is dated more than 5 minutes in the future"),
    ],
    ids=["just young enough", "too old", "just near enough", "too far ahead"],
)
@pytest.mark.parametrize("mapped_checks", ["as scanned", "none mapped"])
def test_the_age_of_a_report_by_this_machines_clock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    after_the_reading: timedelta,
    refused: str | None,
    mapped_checks: str,
) -> None:
    findings = sample_findings()
    if mapped_checks == "none mapped":
        for each in findings:
            each["metadata"]["event_code"] = "a_check_no_mapping_names"
    _clock(monkeypatch, after_the_reading)
    report = report_at(tmp_path, findings).rename(tmp_path / f"{ACCOUNT}.ocsf.json")
    if refused is None:
        check_report_file("prowler", report)
        return
    with pytest.raises(InvalidInputError, match=refused) as found:
        check_report_file("prowler", report)
    assert str(found.value).startswith(f"{GIVEN}: By this machine's clock")
    assert ACCOUNT not in str(found.value)


def test_a_scanner_the_contract_has_no_reader_for_is_an_evaluator_error() -> None:
    with pytest.raises(EvaluatorError, match="defines no way to read what a checkov report covered"):
        reading._reading_of("checkov")
