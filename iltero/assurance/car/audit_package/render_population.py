"""Showing whether an audit package's runs are the runs the server listed for its period."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.run_list import month_label
from iltero_schemas.run_list import RunListProblem, run_list_content_digest

from iltero.assurance.car.audit_package.population import PopulationResult
from iltero.assurance.car.audit_package.signing_keys_report import refusal_verb
from iltero.assurance.car.report.display import (
    population_checked,
    population_not_checked,
    run_list_does_not_show,
    run_without_a_statement,
    runs_open_after_the_period,
)
from iltero.assurance.car.run_list.render import describe_run_list, run_list_signer
from iltero.core.console import print_document, print_info, print_styled


def _months(starts: list[str]) -> str:
    return ", ".join(month_label(start) for start in starts)


def _problem_text(kind: str, problem: RunListProblem) -> str:
    return f"{kind} ({problem.reason}): {problem.problem}"


def render_population_text(result: PopulationResult, issued_at: str) -> None:
    """The run lists read, which months were compared and which were not, and what the comparison found."""
    population = result.population
    lists = (*result.packaged, *result.given)
    print_info("Run lists")
    for read in lists:
        described = describe_run_list(read)
        if read.verified is not None and read.signer is not None:
            print_styled(f"{read.shown_as}: {described}", indent=2)
            print_styled(run_list_signer(read.signer), indent=4)
        elif read.refusal is not None and result.failed(read):
            # A refusal is shown before what the refused list says.
            print_styled(
                f"{read.shown_as} {refusal_verb(read.refusal.reason)} ({read.refusal.reason}): {read.refusal.message}",
                indent=2,
            )
            if described is not None:
                print_styled(f"What it says, never relied on: {described}", indent=4)
        elif read.refusal is not None:
            print_styled(
                f"{read.shown_as} is signed with a revoked key. It is read only to compare with the run list that "
                f"replaces it, and nothing in it is relied on ({described}).",
                indent=2,
            )
    if population.months_checked:
        print_styled(population_checked(_months(population.months_checked)), indent=2)
    for month in population.months_not_checked:
        print_styled(population_not_checked(month.reason, month_label(month.month), issued_at), indent=2)
    for run in population.runs_without_a_statement:
        print_styled(run_without_a_statement(run.run_id, run.ended_at, run.reason), indent=2)
    if population.runs_open_after_the_period is not None:
        after = population.runs_open_after_the_period
        print_styled(runs_open_after_the_period(after.count, after.month), indent=2)
    for problem in population.problems:
        print_styled(_problem_text("Problem", problem), indent=2)
    for note in population.notes:
        print_styled(_problem_text("Note", note), indent=2)
    if population.months_checked:
        for sentence in run_list_does_not_show():
            print_document(f"{sentence}\n")


def population_json(result: PopulationResult, issued_at: str) -> dict[str, Any]:
    """The result of the comparison as a JSON document."""
    population = result.population
    lists = (*result.packaged, *result.given)
    after = population.runs_open_after_the_period
    return {
        "run_lists": [
            {
                "path": read.shown_as,
                "verified": read.verified is not None,
                "refusal": None
                if read.refusal is None
                else {"reason": read.refusal.reason, "message": read.refusal.message},
                "failed": result.failed(read),
                "read_only_to_compare": read.compared is not None,
                "month": None if read.held is None else month_label(read.held.statement.predicate.period_start),
                "content_digest": None if read.held is None else run_list_content_digest(read.held.statement),
                "payload_digest": None if read.held is None else read.held.digest,
                "signed_by": None if read.signer is None or read.verified is None else run_list_signer(read.signer),
            }
            for read in lists
        ],
        "months_checked": [month_label(month) for month in population.months_checked],
        "months_not_checked": [
            {
                "month": month_label(each.month),
                "reason": each.reason,
                "sentence": population_not_checked(each.reason, month_label(each.month), issued_at),
            }
            for each in population.months_not_checked
        ],
        "runs_without_a_statement": [
            {
                "run_id": run.run_id,
                "ended_at": run.ended_at,
                "reason": run.reason,
                "sentence": run_without_a_statement(run.run_id, run.ended_at, run.reason),
            }
            for run in population.runs_without_a_statement
        ],
        "runs_open_after_the_period": None
        if after is None
        else {
            "month": after.month,
            "count": after.count,
            "sentence": runs_open_after_the_period(after.count, after.month),
        },
        "problems": [{"reason": p.reason, "problem": p.problem} for p in population.problems],
        "notes": [{"reason": n.reason, "problem": n.problem} for n in population.notes],
        "does_not_show": run_list_does_not_show() if population.months_checked else [],
    }
