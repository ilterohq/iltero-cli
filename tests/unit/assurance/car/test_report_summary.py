"""The short summary of a record: its content, its counts, its escaping and its size cap."""

from __future__ import annotations

import dataclasses
import re
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import STATUSES

from iltero import cli
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report import summary as summary_module
from iltero.assurance.car.report.collect import INTEGRITY_IS_NOT_AUTHORIZATION, build_report
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.model import FindingList, Report, Section, Table
from iltero.assurance.car.report.postponed import undecided_count
from iltero.assurance.car.report.summary import (
    FULL_REPORT,
    NOT_EVIDENCE,
    SUMMARY_CHARACTER_CAP,
    assemble_summary,
    render_summary,
)
from iltero.assurance.car.verified import verify_record
from iltero.assurance.run.explain import reason_sentence
from iltero.assurance.run.findings import Finding
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.conftest import sample_record_folder

Run = Callable[..., tuple[int, str]]
HOSTILE = "[click](javascript:alert(1)) @someone #12 <img src=x> | `code` *bold* www.e.com"
# Line breaks that would start a heading or a list item, a comment, an entity, a run of backticks and an emoji code.
NASTY = "a\n# x\n- y\rz <!-- x --> &amp; ``` `` :x: | b"
REASON = "evaluator_unavailable"


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def record(recorded: Path) -> Record:
    return load_record(recorded / "units" / "root")


def _report(record: Record) -> Report:
    return build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )


def _with_findings(report: Report, findings: list[Finding]) -> Report:
    block = FindingList("Plan", tuple(findings), {})
    return dataclasses.replace(report, sections=(Section("Q?", (block,)),))


def _finding(status: str, subject: str, title: str = "A title", engine: str = "opa") -> Finding:
    why = (reason_sentence(REASON),)
    reason = None if status == "fail" else REASON
    return Finding(status, subject, "A.ONE", title, why, reason, None, None, engine, subject)


def _render(report: Report, car: CAR) -> str:
    """The summary listing every finding of ``report``, as the findings a test made."""
    listed = list(report.findings())
    failed = [entry for entry in listed if entry[1].status == "fail"]
    return assemble_summary(report, car, failed, [entry for entry in listed if entry[1].status != "fail"])


def _counts_line(text: str) -> str:
    (line,) = [line for line in text.splitlines() if line.startswith("**Not met:")]
    return line


def _outside_code(text: str) -> str:
    return re.sub(r"(`+).*?\1", "", text)


def test_summary_of_a_passing_record_names_its_state_verdict_counts_and_the_fixed_lines(record: Record) -> None:
    text = _render(_with_findings(_report(record), []), record.car)
    assert text.startswith("## ✓ The record passed verification.\n")
    assert "Verdict:" in text and "did not pass" not in text
    assert text.index(INTEGRITY_IS_NOT_AUTHORIZATION) < text.index(NOT_EVIDENCE) < text.index(FULL_REPORT)
    assert text.endswith(FULL_REPORT + "\n")


def test_summary_keeps_the_integrity_notice(record: Record) -> None:
    assert INTEGRITY_IS_NOT_AUTHORIZATION in _render(_report(record), record.car)


def test_summary_counts_equal_the_full_reports_coverage_table(record: Record) -> None:
    report = _report(record)
    (table,) = [
        block
        for section in report.sections
        for block in section.blocks
        if isinstance(block, Table) and block.header[0] == "Stage" and status_word(STATUSES[0]) in block.header
    ]

    def column(status: str) -> int:
        return sum(int(row[table.header.index(status_word(status))]) for row in table.rows)

    line = _counts_line(_render(report, record.car))
    undecided = column("unknown") + column("not_evaluated") + column("error")
    postponed = sum(len(entry.postponed_checks or []) for entry in record.car.stages.values())
    expected = f"**Not met: {column('fail')}. Could not be decided: {undecided - postponed}. Met: {column('pass')}.**"
    assert line == expected and column("not_evaluated") > 0


def test_summary_counts_are_copied_from_the_records_status_counts(record: Record) -> None:
    car = record.car.model_copy(deep=True)
    counts = car.stages[Stage.PLAN].coverage.status_counts
    for status in counts:
        counts[status] = 0
    counts["fail"] = 1
    both = [_finding("fail", "aws_s3.a"), _finding("fail", "aws_s3.a")]
    text = _render(_with_findings(_report(record), both), car)
    assert "**Not met: 1. Could not be decided: 0. Met: 0.**" in text


def test_summary_of_a_failing_record_lists_not_met_checks_before_undecided_ones(record: Record) -> None:
    report = _with_findings(
        _report(record), [_finding("unknown", "aws_s3.b"), _finding("fail", "aws_s3.a", "Encrypted")]
    )
    text = _render(report, record.car)
    assert "- ✗ Not met at the plan stage: Encrypted (`A.ONE`) on `aws_s3.a`\n" in text
    assert (
        f"- ? Could not be decided at the plan stage: A title (`A.ONE`) on `aws_s3.b`. {reason_sentence(REASON)}\n"
        in text
    )
    assert text.index("### ✗ 1 evaluation did not pass") < text.index("`aws_s3.a`")
    assert text.index("`aws_s3.a`") < text.index("### ? 1 evaluation could not be decided") < text.index("`aws_s3.b`")
    assert text.index("`aws_s3.b`") < text.index(INTEGRITY_IS_NOT_AUTHORIZATION)


def test_summary_of_a_record_that_failed_verification_says_so_first(recorded: Path) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    changed = load_record(recorded / "units" / "root")
    text = _render(_report(changed), changed.car)
    assert text.startswith("## ✗ This record failed verification")
    assert "Nothing in this report is established." in text.splitlines()[0]


def test_summary_command_of_a_record_that_does_not_verify_exits_9_and_says_so(recorded: Path, run: Run) -> None:
    events = recorded / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes().replace(b"evaluator_unavailable", b"evaluator_crash"))
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary")
    assert code == ExitCode.INTEGRITY_FAILED
    assert output.startswith("## ✗ This record failed verification")


def test_summary_shows_hostile_record_text_only_escaped_or_as_code(record: Record) -> None:
    findings = [
        dataclasses.replace(_finding(status, "a```b``c " + NASTY, NASTY), why=(NASTY,))
        for status in ("fail", "unknown")
    ]
    report = dataclasses.replace(_with_findings(_report(record), findings), title=NASTY, status=NASTY)
    text = _render(report, record.car)
    for finding in (HOSTILE,):
        text += _render(_with_findings(report, [_finding("unknown", finding, finding)]), record.car)
    outside = _outside_code(text)
    assert re.search(r"(?<!\\)(<!--|<img|\]\(|\*bold|@someone|#12|www\.|:x:|&)", outside) is None
    assert re.search(r"(?<!\\)\|", outside) is None
    # A line break in record text never starts a heading or a list item of its own.
    assert not any(line.startswith(("# x", "- y", "z ")) for line in text.splitlines())


def test_summary_of_a_huge_record_stays_under_the_cap_and_keeps_the_lines_it_never_cuts(record: Record) -> None:
    many = [_finding("fail", f"aws_s3.bucket_{number}", "x" * 200) for number in range(1000)]
    many += [_finding("unknown", f"aws_s3.other_{number}") for number in range(1000)]
    text = _render(_with_findings(_report(record), many), record.car)
    assert len(text) <= SUMMARY_CHARACTER_CAP < 65_536
    assert text.startswith("## ✓") and "Verdict:" in text and "**Not met:" in text
    assert INTEGRITY_IS_NOT_AUTHORIZATION in text and text.endswith(FULL_REPORT + "\n")
    shown = text.count("\n- ")
    assert 0 < shown < 2000 and f"{2000 - shown} more evaluations are in the full report." in text
    # A list is cut only between items, so every code span closes on its own line.
    assert all(line.count("`") % 2 == 0 for line in text.splitlines())


def _capped(monkeypatch: pytest.MonkeyPatch, record: Record, findings: list[Finding], extra: int) -> tuple[str, int]:
    """The summary when the cap leaves ``extra`` characters beyond the lines that are never cut."""
    report = _with_findings(_report(record), findings)
    monkeypatch.setattr(
        summary_module, "SUMMARY_CHARACTER_CAP", len(_render(_with_findings(report, []), record.car)) + extra
    )
    return _render(report, record.car), summary_module.SUMMARY_CHARACTER_CAP


def test_summary_cuts_the_undecided_list_when_every_failure_fits(
    monkeypatch: pytest.MonkeyPatch, record: Record
) -> None:
    findings = [_finding("fail", f"a.f{number}") for number in range(3)]
    findings += [_finding("unknown", f"a.u{number}") for number in range(40)]
    text, cap = _capped(monkeypatch, record, findings, 700)
    shown = text.count("\n- ")
    assert len(text) <= cap and "`a.f2`" in text and 3 < shown < 43
    assert "### ? 40 evaluations could not be decided" in text
    assert f"{43 - shown} more evaluations are in the full report." in text


def test_summary_writes_no_empty_heading_when_the_first_item_does_not_fit(
    monkeypatch: pytest.MonkeyPatch, record: Record
) -> None:
    findings = [_finding("fail", "a.f", "x" * 500), _finding("fail", "a.g", "y" * 500)]
    text, cap = _capped(monkeypatch, record, findings, 300)
    assert len(text) <= cap and "### ✗" not in text and "\n- " not in text
    assert "2 more evaluations are in the full report." in text and "**Not met:" in text


def test_summary_leaves_out_a_single_item_longer_than_the_room_left(
    monkeypatch: pytest.MonkeyPatch, record: Record
) -> None:
    findings = [_finding("fail", "a.small"), _finding("fail", "a.huge", "z" * 3000), _finding("fail", "a.after")]
    text, cap = _capped(monkeypatch, record, findings, 1500)
    assert len(text) <= cap and "`a.small`" in text and "`a.huge`" not in text and "`a.after`" not in text
    assert "2 more evaluations are in the full report." in text


def test_summary_exactly_at_the_cap_is_whole_and_one_character_less_is_cut(
    monkeypatch: pytest.MonkeyPatch, record: Record
) -> None:
    findings = [_finding("fail", f"a.f{number}") for number in range(5)]
    whole, cap = _capped(monkeypatch, record, findings, 100_000)
    exact, cap = _capped(monkeypatch, record, findings, len(whole) - len(_capped(monkeypatch, record, [], 0)[0]))
    assert exact == whole and len(exact) == cap and "more evaluation" not in exact
    monkeypatch.setattr(summary_module, "SUMMARY_CHARACTER_CAP", cap - 1)
    cut = _render(_with_findings(_report(record), findings), record.car)
    assert len(cut) <= cap - 1 and "more evaluation" in cut and "**Not met:" in cut


@pytest.mark.parametrize("output_format", ["sarif", "html"])
def test_summary_with_another_format_is_a_usage_error(recorded: Path, run: Run, output_format: str) -> None:
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary", "--format", output_format)
    assert code == ExitCode.USAGE_ERROR
    assert f"--summary writes Markdown only, so it cannot be used with --format {output_format}." in output


def test_summary_with_an_explicit_markdown_format_is_written(recorded: Path, run: Run) -> None:
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary", "--format", "markdown")
    assert code == ExitCode.OK, output
    assert output.startswith("## ✓") and FULL_REPORT in output


def test_summary_with_exit_with_record_exits_with_the_records_code(recorded: Path, run: Run) -> None:
    # The recorded run had no evaluator, so its plan stage exited with the coverage gap code.
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary", "--exit-with-record")
    assert code == ExitCode.COVERAGE_GAP and output.startswith("## ✓")


def test_summary_is_written_under_out_as_its_own_file_and_says_so(recorded: Path, run: Run, tmp_path: Path) -> None:
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary", "--out", str(tmp_path / "r"))
    assert code == ExitCode.OK, output
    written = (tmp_path / "r" / "record-summary.md").read_text(encoding="utf-8")
    assert written.startswith("## ✓") and not (tmp_path / "r" / "record-report.md").exists()
    assert "Wrote the summary to" in output and "Wrote the report" not in output


def test_summary_is_printed_when_no_out_is_given(recorded: Path, run: Run) -> None:
    code, output = run("record", "report", str(recorded / "units" / "root"), "--summary")
    assert code == ExitCode.OK, output
    assert "# Change Assurance Record" not in output.splitlines()[0] and FULL_REPORT in output


def test_summary_lists_one_item_for_each_assertion_and_subject_so_its_headings_equal_its_counts(
    tmp_path: Path,
) -> None:
    """A policy and a scanner both judge one assertion about one subject. The record counts that result once."""
    record = load_record(sample_record_folder("iac/local_run_scanned.json", tmp_path))
    text = render_summary(_report(record), record)
    assert _counts_line(text) == "**Not met: 2. Could not be decided: 1. Met: 2.**"
    assert "### ✗ 2 evaluations did not pass" in text
    assert "### ? 1 evaluation could not be decided" in text
    assert text.count("- ✗ ") == 2 and text.count("- ? ") == 1
    assert text.count("`aws_s3_bucket.logs`") == 1


@pytest.mark.parametrize("name", ["iac/local_run_postponed.json", "iac/local_run_deployed.json"])
def test_summary_undecided_count_equals_its_items_and_has_no_heading_when_it_is_zero(name: str, tmp_path: Path) -> None:
    record = load_record(sample_record_folder(name, tmp_path))
    text = render_summary(_report(record), record)
    count = sum(undecided_count(entry) for entry in record.car.stages.values())
    assert f"Could not be decided: {count}." in _counts_line(text)
    assert text.count("\n- ? ") == count
    assert ("### ?" in text) == (count > 0)


def test_summary_item_of_an_assertion_two_evaluators_fail_shows_the_first_evaluator_by_name(tmp_path: Path) -> None:
    record = load_record(sample_record_folder("iac/local_run_scanned.json", tmp_path))
    failing = {
        event.engine
        for event in record.car.events
        if event.assertion.id.endswith("S3.PUBLIC_ACCESS_BLOCKED") and event.evaluation.status == "fail"
    }
    assert len(failing) > 1
    failed, _ = summary_module._combined(_report(record), record)
    (listed,) = [finding for _, finding in failed if finding.subject == "aws_s3_bucket.logs"]
    assert listed.engine == min(failing)
