"""A stage's result as a person reads it: the block every check command prints last.

The block says the stage's verdict in words and whether the step passes. Then it gives the number of checks and how
they ended, every reason the evidence has gaps, the run, the record, and what to do next. A check is one assertion
about one subject. The verdict's words come from the record's verdict, never from the exit code. Whether the step
passes can differ from the verdict: ``--advisory``, a waiver, or a problem found once the stage was recorded changes
what the process does with it.
"""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage import EVERY_FAILURE_EXCEPTED
from iltero_schemas.models.common.evidence_status import (
    REQUIRED_CHECKS_REASON,
    STATE_REASON,
    VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
)
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER

from iltero.assurance.assertions.built_in import STAGE_OF
from iltero.assurance.car.checks_only_a_server_decides import assertions_named
from iltero.assurance.car.report.display import verdict_sentence, verdict_word
from iltero.assurance.car.report.words import CHECK_ENDED, STAGE_NAMES
from iltero.assurance.run.enforcement import ADVISORY, blocking_checks
from iltero.assurance.run.explain import inferred_sentence, plural, sentence
from iltero.core.exit_codes import ExitCode

# The worded outcome of a step, as the summary keeps it. It joins the stage's verdict to what the process did with it.
CHECKS_MET: Final = "checks_met"
CHECKS_MET_WITH_GAPS: Final = "checks_met_with_gaps"
NOTHING_REQUIRED: Final = "nothing_required"
# A unit that passed without running a check, because it has no resource that a check selects.
NOTHING_TO_CHECK: Final = "nothing_to_check"
PROBLEM_AFTER_RECORDING: Final = "problem_after_recording"
CHECKS_NOT_MET: Final = "checks_not_met"
CHECKS_NOT_MET_NOT_ENFORCED: Final = "checks_not_met_not_enforced"
CHECKS_NOT_MET_WAIVED: Final = "checks_not_met_waived"
# Every failed check is covered by an exception the server served the run. That is not a waiver the project chose.
CHECKS_NOT_MET_EXCEPTED: Final = "checks_not_met_excepted"
UNDECIDED: Final = "undecided"
UNDECIDED_NOT_ENFORCED: Final = "undecided_not_enforced"
INCOMPLETE: Final = "incomplete"
OUTCOMES: Final = frozenset(
    {
        CHECKS_MET,
        CHECKS_MET_WITH_GAPS,
        NOTHING_REQUIRED,
        NOTHING_TO_CHECK,
        PROBLEM_AFTER_RECORDING,
        CHECKS_NOT_MET,
        CHECKS_NOT_MET_NOT_ENFORCED,
        CHECKS_NOT_MET_WAIVED,
        CHECKS_NOT_MET_EXCEPTED,
        UNDECIDED,
        UNDECIDED_NOT_ENFORCED,
        INCOMPLETE,
    }
)
HAS_GAPS: Final = "has_gaps"

# What each outcome means for the step, said after the verdict.
CONSEQUENCES: Final = {
    CHECKS_MET: "The step passes.",
    CHECKS_MET_WITH_GAPS: "The step passes, but the evidence has gaps.",
    NOTHING_REQUIRED: "No assertion was required at this stage, so the step fails.",
    NOTHING_TO_CHECK: "The unit has no resource that a check selects.",
    PROBLEM_AFTER_RECORDING: (
        "The step fails because of a problem the CLI found after it recorded the stage. "
        "The error message says what it is."
    ),
    CHECKS_NOT_MET: "The step fails.",
    CHECKS_NOT_MET_NOT_ENFORCED: "The step passes because the run is advisory. The record keeps every failure.",
    CHECKS_NOT_MET_WAIVED: "The step passes because the failure is waived. The record keeps the failure.",
    CHECKS_NOT_MET_EXCEPTED: (
        "The step passes because an exception the server sent covers every failure. The record keeps every failure."
    ),
    UNDECIDED: "The step fails.",
    UNDECIDED_NOT_ENFORCED: "The step passes because the run is advisory. The record keeps every undecided check.",
    INCOMPLETE: "The step fails.",
}
# Said when the plan stage of a run the server opened fails a check: the stage applies only the exceptions that were
# approved when it started.
NEW_RUN_FOR_EXCEPTIONS: Final = (
    "This stage applied only the exceptions approved when it started. An exception approved after that does not cover "
    "this stage's failures."
)
# What a met stage that was required to evaluate no assertion found.
NOTHING_CHECKED: Final = "Nothing was checked"
# How the counts line names each way a check can end, read after its number.
ENDED: Final = {**CHECK_ENDED, "postponed": "postponed until after the deployment"}
# The status a postponed check holds until the check after the deployment decides it.
POSTPONED_STATUS: Final = "unknown"
# Said only in a run the server opened. A local run is not announced here. Its record says it is local.
RUN_LINE: Final = "The server opened run {id}."
# Said in a local run that names an environment. No server confirmed the name, so the line says where it came from.
ENVIRONMENT_LINE: Final = "Environment: {environment} (named by this project, not verified)"
PRODUCTION_LINES: Final = {
    True: "The server classified the environment as production.",
    False: "The server classified the environment as a non-production environment.",
}
# What to do next, by the verdict. An incomplete verdict is chosen by its reason, and a met stage that checked nothing
# by its outcome.
NEXT: Final = {
    "not_met": "Fix the failed checks, then check the change again.",
    "undecided": "Read the reason given with each undecided check. Give the stage the missing input, then check again.",
    "not_evaluated": (
        "The list of evidence gaps names the required checks that were not run. Give the stage their inputs, then "
        "check again."
    ),
    "evaluator_failed": "Run `iltero doctor` to see whether the policy evaluator works on this machine.",
    EVERY_FAILURE_EXCEPTED: "Fix the failed checks before the exceptions that cover them expire.",
    NOTHING_REQUIRED: "Check that the project's assertions include one for this stage.",
}
# The same advice in a run the server opened, whose settings name its assertions.
SETTINGS_NAME_NO_ASSERTION: Final = "Check that the run's settings on the server name an assertion for this stage."
# The advice for a local stage where no check passed and every undecided one requires a value only a server supplies.
ADD_AN_ASSERTION_DECIDED_WITHOUT_A_SERVER: Final = (
    "No check passed. Each undecided check requires a value that only a server supplies. Add an assertion that this "
    "stage can decide without a server."
)
# The advice when a local run lacks a server's value for another undecided check, such as a project's own.
VALUE_A_LOCAL_RUN_LACKS: Final = (
    "Read the reason given with each undecided check. A local run cannot give a value that only a server supplies. "
    "Change the assertion or the change it checks, or give the stage any other missing input, then check again."
)
# The advice when only checks built into the CLI lack a server's value, which no project can change.
ONLY_A_RUN_A_SERVER_OPENED_DECIDES: Final = (
    "Each undecided check is built in and requires a value that only a server supplies. A local run cannot decide it "
    "at this stage."
)
NOT_SUPPLIED_BY_THE_SERVER: Final = "not_supplied_by_the_server"
# Said of a unit whose run does not exit 0, in place of what its own outcome means for the step. The run's reasons
# follow it.
RUN_FAILS: Final = "The step fails, because the checks of the whole run did not pass."
# The mark before the outcome, by the verdict, and the one a terminal without symbols shows.
MARKS: Final = {"met": ("✓", "OK"), "not_met": ("✗", "FAIL"), "undecided": ("?", "?"), "incomplete": ("!", "!")}
# The evidence reasons that mean a required check was not run.
CHECKS_NOT_RUN_REASONS: Final = frozenset({REQUIRED_CHECKS_REASON, STATE_REASON})
MISSED_ALSO_FAILS: Final = "The checks that were not run also fail the step, even in an advisory run."
# Said in an advisory run when a check advisory mode never waives kept the step from passing. ``{checks}`` names them.
ADVISORY_BLOCKED: Final = (
    "Advisory mode does not waive the checks the stage lists in checks_enforced_in_advisory_mode, so they fail the "
    "step: {checks}."
)
RECORD_REPORT_COMMAND: Final = "iltero record report {record}"
REPORT_COMMAND: Final = f"For the full results, run: {RECORD_REPORT_COMMAND}"
INDENT: Final = 2


@dataclass(frozen=True)
class ResultLine:
    """One line of the block: its text, its style, and how far it is indented."""

    text: str
    style: str = ""
    indent: int = 0


def step_outcome(
    verdict: str, reason: str | None, evidence: str, *, step_passes: bool, waived: bool, problem: bool
) -> str:
    """The step's worded outcome, from the stage's verdict, its reason and evidence status, and what the process did
    with them.

    ``step_passes`` is whether the step passes before any problem found once the stage was recorded. ``waived`` is
    whether the project waived a failed check. ``problem`` is whether a problem was found once the stage was recorded:
    it fails the step whatever the verdict, and the summary keeps the verdict beside it.
    """
    if problem:
        return PROBLEM_AFTER_RECORDING
    if verdict == "met":
        # A met stage fails only when it was required to evaluate no assertion.
        if not step_passes:
            return NOTHING_REQUIRED
        return CHECKS_MET_WITH_GAPS if evidence == HAS_GAPS else CHECKS_MET
    if verdict == "not_met":
        if reason == EVERY_FAILURE_EXCEPTED and step_passes:
            return CHECKS_NOT_MET_EXCEPTED
        if waived:
            return CHECKS_NOT_MET_WAIVED
        return CHECKS_NOT_MET_NOT_ENFORCED if step_passes else CHECKS_NOT_MET
    if verdict == "undecided":
        return UNDECIDED_NOT_ENFORCED if step_passes else UNDECIDED
    return INCOMPLETE


def result_lines(summary: dict[str, Any], record: Path, *, symbols: bool) -> list[ResultLine]:
    """The block for a stage's ``summary``. ``record`` is the path of the record, as the reader should type it.

    ``symbols`` is whether the terminal shows symbols beyond ASCII.
    """
    verdict = summary["verdict"]
    outcome = summary["outcome"]
    lines = [ResultLine(f"{STAGE_NAMES[Stage(summary['stage'])]} stage of unit {summary['unit']}", "bold")]
    # Only a stage that is one part of a run's single step gives the run's exit code. Elsewhere the unit's own decides.
    run_code = summary.get("run_exit_code", ExitCode.OK)
    run_fails = None
    if run_code != ExitCode.OK:
        run_fails = " ".join([RUN_FAILS, *summary.get("run_reasons", [])])
    lines.append(_outcome_line(verdict, outcome, symbols, run_fails))
    if summary["waived"] is not None:
        lines.append(ResultLine(summary["waived"], indent=INDENT))
    lines.append(ResultLine(_counts(summary), indent=INDENT))
    reasons: list[dict[str, Any]] = summary["evidence_status"]["reasons"]
    if reasons:
        lines.append(ResultLine("The evidence has gaps:", "bold", INDENT))
        lines += [ResultLine(_gap_line(gap, summary), indent=INDENT * 2) for gap in reasons]
    run = summary["run"]
    if run["opened_by"] == OPENED_BY_THE_SERVER:
        lines.append(ResultLine(RUN_LINE.format(id=run["id"]), indent=INDENT))
    elif summary["environment"] is not None:
        lines.append(ResultLine(ENVIRONMENT_LINE.format(environment=summary["environment"]), indent=INDENT))
    if inferred := summary["settings_matched_by_inference"]:
        lines.append(ResultLine(inferred_sentence(inferred), indent=INDENT))
    if summary["production"] is not None:
        lines.append(ResultLine(PRODUCTION_LINES[summary["production"]], indent=INDENT))
    lines.append(ResultLine(f"Record: {record}", indent=INDENT))
    missed = any(gap["reason"] in CHECKS_NOT_RUN_REASONS for gap in reasons)
    exceptions_apply = summary["served_exceptions_applied"]
    findings: list[dict[str, Any]] = summary["findings"]
    blocked = (
        blocking_checks(
            ((finding["assertion"], finding["status"]) for finding in findings),
            summary["checks_enforced_in_advisory_mode"] or (),
        )
        if summary["enforcement_mode"] == ADVISORY and verdict["value"] != "met"
        else []
    )
    lines += _next(
        verdict,
        outcome,
        record,
        opened_by_server=run["opened_by"] == OPENED_BY_THE_SERVER,
        undecided_advice=_undecided_advice(summary) if verdict["value"] == "undecided" else None,
        missed=missed,
        exceptions_apply=exceptions_apply,
        blocked=blocked,
    )
    return lines


def _outcome_line(verdict: dict[str, Any], outcome: str, symbols: bool, run_fails: str | None) -> ResultLine:
    """The verdict and what it means for the step. ``run_fails`` says why the run fails, when it does."""
    consequence = run_fails or CONSEQUENCES[outcome]
    # A met stage that checked nothing, or whose step fails all the same, is not marked as a pass.
    flagged = outcome in {NOTHING_REQUIRED, NOTHING_TO_CHECK, PROBLEM_AFTER_RECORDING} or (
        run_fails is not None and verdict["value"] == "met"
    )
    mark = MARKS["incomplete" if flagged else verdict["value"]][0 if symbols else 1]
    meaning = (
        sentence(NOTHING_CHECKED)
        if outcome in {NOTHING_REQUIRED, NOTHING_TO_CHECK}
        else verdict_sentence(verdict["value"], verdict["reason"])
    )
    text = f"{mark} {sentence(verdict_word(verdict['value']))} {meaning} {consequence}"
    if run_fails is not None:
        return ResultLine(text, "bold red")
    # Green only for a step that passes with every check met on whole evidence. A unit with nothing to check passes.
    if outcome == CHECKS_MET:
        return ResultLine(text, "bold green")
    return ResultLine(text, "bold" if outcome in {CHECKS_MET_WITH_GAPS, NOTHING_TO_CHECK} else "bold red")


def _gap_line(gap: dict[str, Any], summary: dict[str, Any]) -> str:
    """One reason the evidence has gaps. The checks only a server decides are named, so a step that passes says which
    checks it left open."""
    if gap["reason"] != VALUE_ONLY_A_SERVER_SUPPLIES_REASON:
        return sentence(gap["detail"])
    named = assertions_named(check["assertion"] for check in summary["checks_only_a_server_decides"])
    return f"{sentence(gap['detail'])} {named}"


def _counts(summary: dict[str, Any]) -> str:
    """How many checks the stage made, and how they ended. A postponed check is counted apart from the undecided."""
    total: int = summary["evaluations"]
    if not total:
        return "The stage ran no checks."
    counts = dict(summary["status_counts"])
    postponed: int = summary["checks_postponed"]
    counts[POSTPONED_STATUS] -= postponed
    counts["postponed"] = postponed
    ended = [f"{count} {ENDED[status]}" for status, count in counts.items() if count]
    return f"{plural(total, 'check', 'checks')}: {', '.join(ended)}."


def _undecided_advice(summary: dict[str, Any]) -> str:
    """What to do about the undecided checks. A local run never asks for a value only a server supplies."""
    open_checks = len(summary["checks_only_a_server_decides"])
    counts = summary["status_counts"]
    if open_checks and not counts["pass"] and counts["unknown"] == summary["checks_postponed"] + open_checks:
        return ADD_AN_ASSERTION_DECIDED_WITHOUT_A_SERVER
    lacking = [each["assertion"] for each in summary["findings"] if each["reason"] == NOT_SUPPLIED_BY_THE_SERVER]
    if summary["run"]["opened_by"] == OPENED_BY_THE_SERVER or len(lacking) <= open_checks:
        return NEXT["undecided"]
    if len(lacking) == counts["unknown"] and all(assertion in STAGE_OF for assertion in lacking):
        return ONLY_A_RUN_A_SERVER_OPENED_DECIDES
    return VALUE_A_LOCAL_RUN_LACKS


def _next(
    verdict: dict[str, Any],
    outcome: str,
    record: Path,
    *,
    opened_by_server: bool,
    undecided_advice: str | None,
    missed: bool,
    exceptions_apply: bool,
    blocked: list[str],
) -> list[ResultLine]:
    """What to do next. A step that passes with every check met on whole evidence needs nothing,
    and neither does a unit with nothing to check.

    ``missed`` is whether a required check was not run. A failed check does not hide it. It fails the step on its own,
    even in an advisory run, so its advice follows the failure's. ``blocked`` names the checks that kept an advisory
    run from waiving the stage.
    """
    if outcome in {CHECKS_MET, NOTHING_TO_CHECK}:
        return []
    lines = [ResultLine(""), ResultLine("Next:", "bold")]
    if outcome == NOTHING_REQUIRED and opened_by_server:
        advice: list[str | None] = [SETTINGS_NAME_NO_ASSERTION]
    elif undecided_advice is not None:
        advice = [undecided_advice]
    else:
        advice = [NEXT.get(outcome) or NEXT.get(verdict["reason"] or verdict["value"])]
    if missed and verdict["value"] == "not_met":
        advice += [MISSED_ALSO_FAILS, NEXT["not_evaluated"]]
    if blocked:
        advice.append(ADVISORY_BLOCKED.format(checks=", ".join(blocked)))
    if exceptions_apply and outcome == CHECKS_NOT_MET:
        advice.append(NEW_RUN_FOR_EXCEPTIONS)
    lines += [ResultLine(line, indent=INDENT) for line in advice if line is not None]
    lines.append(ResultLine(REPORT_COMMAND.format(record=typed(record)), indent=INDENT))
    return lines


def typed(path: Path) -> str:
    """``path`` as a reader types it in a command: as it is, or quoted when it holds a space or a quote."""
    text = str(path)
    if not any(char.isspace() or char in "'\"" for char in text):
        return text
    if os.name == "nt":
        return '"' + text.replace('"', '""') + '"'
    return shlex.quote(text)
