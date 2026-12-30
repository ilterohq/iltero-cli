"""Show the checks of a stage that did not pass, then the stage's result.

Failures come first, one heading per subject. The checks that could not be
decided come after, grouped by the reason they could not be. The list stops
after ``MAX_SHOWN`` checks. The rest are in the stage's summary file.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iltero.assurance.run.explain import plural
from iltero.assurance.run.findings import failures_by_subject, undecided_by_reason
from iltero.assurance.run.result import result_lines
from iltero.assurance.run.stage import AssureOutcome
from iltero.core.console import print_error, print_info, print_styled, symbols_supported

# The most checks the terminal lists, so a pull-request comment that shows this output stays short.
MAX_SHOWN = 20
INDENT = 2
UNDECIDED = ("check reached no decision", "checks reached no decision")


def _failures(groups: list[tuple[str, list[dict[str, Any]]]], mark: str) -> None:
    for subject, findings in groups:
        print_info("")
        print_styled(f"{mark} {subject}", "bold red")
        for finding in findings:
            print_styled(f"Not met: {finding['title']}", indent=INDENT)
            for line in finding["why"]:
                print_styled(line, "dim", indent=INDENT)
            if finding["remediation"]:
                print_styled(f"Suggested action: {finding['remediation']}", "italic", indent=INDENT)
            print_styled(finding["assertion"], "dim", indent=INDENT)


def _undecided(groups: list[tuple[str, list[dict[str, Any]]]], total: int) -> None:
    print_info("")
    print_styled(f"? {plural(total, *UNDECIDED)}", "bold")
    for why, findings in groups:
        print_styled(why, indent=INDENT)
        # A detail every check of a larger group shares, such as how to install the evaluator, is said once.
        details = {finding["detail"] for finding in findings}
        shared = details.pop() if len(findings) > 1 and len(details) == 1 else None
        if shared:
            print_styled(shared, indent=INDENT)
        for finding in findings:
            print_styled(f"{finding['assertion']} on {finding['subject']}", "dim", indent=INDENT)
            if finding["detail"] and shared is None:
                print_styled(finding["detail"], "dim", indent=INDENT * 2)


def show_findings(summary: dict[str, Any], summary_file: Path) -> None:
    """Print each check of the stage's ``summary`` that did not pass, or say why none is listed."""
    findings: list[dict[str, Any]] = summary["findings"]
    if not findings:
        return
    failures = sum(len(group) for _, group in failures_by_subject(findings))
    total_undecided = len(findings) - failures
    symbols = symbols_supported()
    # With no failure, the heading of the undecided checks below already gives their count.
    if failures:
        parts = [plural(failures, "failure", "failures")]
        parts += [plural(total_undecided, *UNDECIDED)] if total_undecided else []
        print_styled((" · " if symbols else " - ").join(parts), "bold red")
    shown = findings[:MAX_SHOWN]
    failed_shown, undecided_shown = failures_by_subject(shown), undecided_by_reason(shown)
    if failed_shown:
        _failures(failed_shown, "✗" if symbols else "FAIL")
    if undecided_shown:
        _undecided(undecided_shown, total_undecided)
    left_out = len(findings) - len(shown)
    if left_out:
        print_info("")
        print_styled(f"{plural(left_out, 'more check is', 'more checks are')} listed in {summary_file}.", "dim")
    print_info("")


def show_result(outcome: AssureOutcome, out_dir: Path) -> None:
    """Print the stage's findings, then its result block, then any problem found once the stage was recorded."""
    show_findings(outcome.summary, outcome.summary_file)
    record = _as_typed(out_dir / outcome.summary["record"])
    for line in result_lines(outcome.summary, record, symbols=symbols_supported()):
        print_styled(line.text, line.style, line.indent)
    if outcome.problem is not None:
        print_error(outcome.problem.message)


def _as_typed(path: Path) -> Path:
    """``path`` relative to the working directory when it is under it, as a reader would type it."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        return path
