"""The terminal lists each check that did not pass, failures by resource then the others by reason, then the result."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS

from iltero.assurance.run.stage import AssureOutcome, StageProblem
from iltero.commands import _findings
from iltero.commands._findings import MAX_SHOWN, show_findings, show_result
from iltero.core.exit_codes import ExitCode

SUMMARY = Path("out/units/root/plan/summary.json")


def _finding(status: str, subject: str, assertion: str, *why: str) -> dict[str, Any]:
    reason = None if status == "fail" else "known_after_deploy"
    return {
        "status": status,
        "subject": subject,
        "assertion": assertion,
        "title": f"{assertion} title",
        "why": list(why),
        "policy_reason": reason,
        "detail": None,
        "remediation": None,
    }


def _summary(findings: list[dict[str, Any]], verdict: str = "not_met") -> dict[str, Any]:
    """A stage's summary with ``verdict`` and whole evidence."""
    return {
        "findings": findings,
        "verdict": {"value": verdict},
        "evidence_status": {"value": "whole", "reasons": []},
        "problem": None,
    }


def _shown(capsys: pytest.CaptureFixture[str], findings: list[dict[str, Any]], verdict: str = "not_met") -> list[str]:
    show_findings(_summary(findings, verdict), SUMMARY)
    return [line.rstrip() for line in capsys.readouterr().out.splitlines()]


def test_no_finding_prints_nothing_and_leaves_the_result_to_the_block(capsys: pytest.CaptureFixture[str]) -> None:
    assert _shown(capsys, [], "met") == []


def test_failures_are_grouped_under_their_resource_with_title_why_and_assertion(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_findings, "symbols_supported", lambda: True)
    lines = _shown(
        capsys,
        [
            _finding("fail", "b.bucket", "A.ONE", "x is 1. It must be 2."),
            _finding("fail", "a.db", "A.TWO", "y is 3. It must be at least 7."),
            _finding("fail", "b.bucket", "A.THREE", "z is empty."),
        ],
    )
    assert lines[0] == "3 failures"
    assert lines[1:] == [
        "",
        "✗ a.db",
        "  Not met: A.TWO title",
        "  y is 3. It must be at least 7.",
        "  A.TWO",
        "",
        "✗ b.bucket",
        "  Not met: A.ONE title",
        "  x is 1. It must be 2.",
        "  A.ONE",
        "  Not met: A.THREE title",
        "  z is empty.",
        "  A.THREE",
        "",
    ]


def test_undecided_checks_are_grouped_by_reason(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_findings, "symbols_supported", lambda: True)
    lines = _shown(
        capsys,
        [
            _finding("fail", "a.db", "A.ONE", "x is 1. It must be 2."),
            _finding("unknown", "a.db", "A.TWO", "Needs the deployment."),
            _finding("unknown", "b.bucket", "A.TWO", "Needs the deployment."),
        ],
    )
    assert lines[0] == "1 failure · 2 checks reached no decision"
    assert lines[-6:] == [
        "",
        "? 2 checks reached no decision",
        "  Needs the deployment.",
        "  A.TWO on a.db",
        "  A.TWO on b.bucket",
        "",
    ]


def test_a_terminal_without_symbols_gets_words(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_findings, "symbols_supported", lambda: False)
    lines = _shown(capsys, [_finding("fail", "a.db", "A.ONE"), _finding("unknown", "a.db", "A.TWO", "Why.")])
    assert lines[0] == "1 failure - 1 check reached no decision"
    assert "FAIL a.db" in lines and "? 1 check reached no decision" in lines


def test_a_long_list_is_cut_short_and_points_at_the_summary(capsys: pytest.CaptureFixture[str]) -> None:
    lines = _shown(capsys, [_finding("fail", f"r.{n:02}", "A.ONE", "Why.") for n in range(MAX_SHOWN + 5)])
    assert lines[0] == f"{MAX_SHOWN + 5} failures"
    assert sum(line.startswith(("✗ ", "FAIL ")) for line in lines) == MAX_SHOWN
    assert f"5 more checks are listed in {SUMMARY}." in lines


def test_undecided_checks_past_the_cut_are_counted_in_the_header(capsys: pytest.CaptureFixture[str]) -> None:
    failures = [_finding("fail", f"r.{n:02}", "A.ONE", "Why.") for n in range(MAX_SHOWN)]
    lines = _shown(capsys, [*failures, _finding("unknown", "a.db", "A.TWO", "Why.")])
    assert lines[0].endswith("1 check reached no decision")
    assert f"1 more check is listed in {SUMMARY}." in lines


def test_a_detail_is_shown_under_its_check(capsys: pytest.CaptureFixture[str]) -> None:
    undecided = {**_finding("error", "a.db", "A.ONE", "It did not finish in time."), "detail": "after 30 s"}
    assert "    after 30 s" in _shown(capsys, [undecided])


def test_a_suggested_action_follows_why_and_precedes_the_assertion(capsys: pytest.CaptureFixture[str]) -> None:
    suggested = {**_finding("fail", "a.db", "A.ONE", "x is 1. It must be 2."), "remediation": "Set x to 2."}
    lines = _shown(capsys, [suggested])
    at = lines.index("  Suggested action: Set x to 2.")
    assert lines[at - 1] == "  x is 1. It must be 2." and lines[at + 1] == "  A.ONE"


def test_a_finding_whose_text_would_start_a_ci_command_is_disarmed_when_printed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    finding = _finding("fail", "a.b", "ACME.X", "::error::forged")
    finding["title"] = "::warning::forged ##[error]x"
    lines = _shown(capsys, [finding])
    assert not any(line.lstrip().startswith("::") for line in lines)
    assert not any("##[" in line or "::error::" in line or "::warning::" in line for line in lines)


def test_a_detail_every_check_of_a_group_shares_is_said_once(capsys: pytest.CaptureFixture[str]) -> None:
    """A fix that applies to the whole group, such as installing the evaluator, is not repeated under each check."""
    same = [{**_finding("not_evaluated", f"r.{n}", "A.ONE", "No evaluator."), "detail": "install it"} for n in range(3)]
    lines = _shown(capsys, same)
    assert lines.count("  install it") == 1 and not any(line == "    install it" for line in lines)


def _outcome(summary: dict[str, Any], problem: StageProblem | None = None) -> AssureOutcome:
    return AssureOutcome(ExitCode.OK if problem is None else problem.exit_code, summary, SUMMARY, problem, None)


def _full_summary(problem: str | None = None) -> dict[str, Any]:
    return {
        **_summary([], "met"),
        "verdict": {"value": "met", "reason": None},
        "outcome": "checks_met" if problem is None else "problem_after_recording",
        "stage": "plan",
        "unit": "root",
        "evaluations": 1,
        "status_counts": {"pass": 1, "fail": 0, "unknown": 0, "not_applicable": 0, "not_evaluated": 0, "error": 0},
        "checks_postponed": 0,
        "checks_only_a_server_decides": [],
        "settings_matched_by_inference": 0,
        "served_exceptions_applied": False,
        "run": {"id": "r", "opened_by": "local"},
        "environment": "production",
        "production": None,
        "record": "units/root/car.json",
        "problem": problem,
        "waived": None,
        "enforcement_mode": "enforcing",
    }


def test_the_result_block_follows_the_findings_on_stdout(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_findings, "symbols_supported", lambda: True)
    show_result(_outcome(_full_summary()), tmp_path / "out")
    captured = capsys.readouterr()
    assert captured.err == ""
    lines = captured.out.splitlines()
    assert lines[:2] == [
        "Plan stage of unit root",
        f"✓ {DISPLAY_WORDS.verdicts['met'].word}. {DISPLAY_WORDS.verdicts['met'].sentence.text} The step passes.",
    ]
    # The record is named as the reader would type it: relative to the working directory.
    # The path uses the operating system's separator: a slash on Linux and macOS, a backslash on Windows.
    assert f"  Record: {Path('out/units/root/car.json')}" in lines


def test_a_problem_found_once_the_stage_was_recorded_is_an_error_on_stderr(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    problem = StageProblem(ExitCode.INTEGRITY_FAILED, "the run broke")
    show_result(_outcome(_full_summary("the run broke"), problem), tmp_path)
    captured = capsys.readouterr()
    assert "the run broke" in captured.err and "the run broke" not in captured.out
    assert "The step fails because of a problem the CLI found after it recorded the stage." in captured.out
