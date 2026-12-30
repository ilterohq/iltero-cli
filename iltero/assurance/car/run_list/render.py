"""Showing what was found of run lists, as text for a person or JSON for a script.

The sentences about what verifying checks and what a run list does not show come from the contract. Times are the
UTC times the run lists state.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from iltero_schemas.models.common.run_list import RunListPredicate, month_label
from iltero_schemas.run_list import RunListProblem, run_list_content_digest

from iltero.assurance.car.audit_package.package_files import time_text
from iltero.assurance.car.audit_package.render_signer import checked_by_json
from iltero.assurance.car.audit_package.signing_keys_report import (
    refusal_verb,
    signing_keys_file_json,
)
from iltero.assurance.car.report.display import (
    first_run_list,
    no_statement_reason,
    replaced_run_list,
    run_list_checks,
    run_list_does_not_show,
    run_list_signed_by,
    too_many_runs_to_list,
)
from iltero.assurance.car.run_list.check import InputRefusal, RunListsResult, is_failed
from iltero.assurance.car.run_list.read import ReadRunList
from iltero.assurance.car.signer import Signer, reported, signing_keys_file_line, signing_keys_file_notes
from iltero.core.console import print_document, print_info, print_json, print_styled
from iltero.core.exceptions import EvaluatorError

SERVER_NOTE = "as the server states it, and not compared with anything outside the run lists"
ORGANIZATION_NOTE = "as the server states it, and compared with the organization given with --organization"


def run_list_signer(source: Signer) -> str:
    """Who signed a run list, in the contract's words."""
    return run_list_signed_by(source.key_id, source.file)


def _ended_without_statement(predicate: RunListPredicate) -> Counter[str]:
    return Counter(
        run.end.no_statement_reason
        for run in predicate.runs
        if run.end is not None and run.end.no_statement_reason is not None
    )


def _ended_with_a_statement(predicate: RunListPredicate) -> int:
    return sum(1 for run in predicate.runs if run.end is not None and run.end.no_statement_reason is None)


def _still_open(predicate: RunListPredicate) -> int:
    return sum(1 for run in predicate.runs if run.end is None)


def _replaced(predicate: RunListPredicate) -> str | None:
    replaces = predicate.replaces
    return None if replaces is None else replaced_run_list(replaces.reason, replaces.digest, replaces.key_id)


def _problem_text(kind: str, problem: RunListProblem) -> str:
    return f"{kind} ({problem.reason}): {problem.problem}"


def describe_run_list(read: ReadRunList) -> str | None:
    """The month, content digest and payload digest of a run list that was read, or ``None`` for one that was not."""
    held = read.held
    if held is None:
        return None
    month = month_label(held.statement.predicate.period_start)
    return f"month {month}, content digest {run_list_content_digest(held.statement)}, payload digest {held.digest}"


def render_listed_run_list(read: ReadRunList) -> None:
    """One run list: what it states, who signed it, and how its runs ended. A list read only to compare, because its
    key is revoked, is labelled so in its heading and names no signer."""
    held = read.held
    if held is None:
        raise EvaluatorError("a run list that was read has no statement")
    predicate = held.statement.predicate
    label = " (signed with a revoked key, read only to compare, never relied on)" if read.compared is not None else ""
    print_info(f"Run list {read.shown_as}{label}")
    print_styled(f"Server: {predicate.server} ({SERVER_NOTE})", indent=2)
    print_styled(f"Organization: {predicate.organization_id} ({ORGANIZATION_NOTE})", indent=2)
    print_styled(
        f"Month: {month_label(predicate.period_start)}, from {predicate.period_start} up to, but not including, "
        f"{predicate.period_end}",
        indent=2,
    )
    print_styled(f"Statements read at: {predicate.statements_read_at}", indent=2)
    print_styled(f"Issued at: {predicate.issued_at}", indent=2)
    print_styled(f"Content digest: {run_list_content_digest(held.statement)}", indent=2)
    print_styled(f"Payload digest: {held.digest}", indent=2)
    if read.signer is not None and read.verified is not None:
        print_styled(run_list_signer(read.signer), indent=2)
    if predicate.previous is None:
        print_styled(first_run_list(), indent=2)
    else:
        previous = predicate.previous
        print_styled(
            f"Previous run list: {month_label(previous.period_start)}, content digest {previous.content_digest}",
            indent=2,
        )
    replaced = _replaced(predicate)
    if replaced is not None:
        print_styled(replaced, indent=2)
    if predicate.listing == "too_many_runs_to_list":
        print_styled(too_many_runs_to_list(predicate.run_count), indent=2)
        return
    without = _ended_without_statement(predicate)
    print_styled(f"Runs listed: {predicate.run_count}", indent=2)
    print_styled(f"Ended with a run statement: {_ended_with_a_statement(predicate)}", indent=4)
    print_styled(f"Still open at the month's end: {_still_open(predicate)}", indent=4)
    for reason, count in sorted(without.items()):
        print_styled(f"Ended with no run statement ({count}): {no_statement_reason(reason)}", indent=4)


def _refusal_text(read: ReadRunList, lists: tuple[ReadRunList, ...]) -> None:
    refusal = read.refusal
    if refusal is None:
        return
    if read.compared is not None and not is_failed(read, lists):
        print_styled(
            f"{read.shown_as} is signed with a revoked key. It is read only to compare with the run list that "
            "replaces it, and nothing in it is relied on.",
            indent=2,
        )
        return
    print_styled(f"{read.shown_as} {refusal_verb(refusal.reason)} ({refusal.reason}): {refusal.message}", indent=2)


def _refused_input_text(refused: InputRefusal) -> None:
    reason = "" if refused.reason is None else f" ({refused.reason})"
    said = "was not checked" if refused.not_checked else refusal_verb(refused.reason)
    print_styled(f"{refused.shown_as} {said}{reason}: {refused.message}", indent=2)


def _coverage_text(result: RunListsResult) -> None:
    for each in result.coverage:
        if each.compared_months:
            months = ", ".join(each.compared_months)
            print_styled(f"{each.shown_as} ({each.kind}): compared with the run list for {months}", indent=2)
        for missed in each.not_compared:
            where = "" if missed.month is None else f" for {missed.month}"
            print_styled(
                f"{each.shown_as} ({each.kind}): not compared with a run list{where}. {missed.sentence}", indent=2
            )


def _file_notes(result: RunListsResult) -> list[str]:
    verified = [read.verified for read in result.lists if read.verified is not None]
    signed_at = [each.statement.predicate.issued_at for each in verified]
    return signing_keys_file_notes(
        reported(result.signing_keys_file),
        checked_at=time_text(result.checked_at),
        signed_at=[*signed_at, *result.statements_signed_at],
        signature_verified=bool(verified) or bool(result.statements_signed_at),
    )


def render_run_lists_text(result: RunListsResult) -> None:
    """Each run list, what did not hold, then what verifying checks and what a run list does not show."""
    print_info(f"Run lists checked for organization {result.organization_id}")
    if result.server is not None:
        print_styled(f"Server: {result.server} (taken from the run lists, not given)", indent=2)
    # A verified run list names the file where it says who signed it.
    if all(read.verified is None for read in result.lists):
        print_styled(signing_keys_file_line(reported(result.signing_keys_file)), indent=2)
    for file_note in _file_notes(result):
        print_styled(file_note, indent=2)
    for read in result.lists:
        # A warning about a list comes before what the list says, so its content is not read as trusted.
        _refusal_text(read, result.lists)
        if read.held is not None:
            render_listed_run_list(read)
    for refused in result.refused_inputs:
        _refused_input_text(refused)
    _coverage_text(result)
    for problem in result.problems:
        print_styled(_problem_text("Problem", problem), indent=2)
    for note in result.statement_notes:
        print_styled(_problem_text("Note", note), indent=2)
    # The contract's sentences are shown whole, however long they are.
    print_document(f"{run_list_checks()}\n")
    for sentence in run_list_does_not_show():
        print_document(f"{sentence}\n")


def _run_list_json(read: ReadRunList, lists: tuple[ReadRunList, ...]) -> dict[str, Any]:
    held = read.verified if read.verified is not None else read.compared
    refusal = read.refusal
    document: dict[str, Any] = {
        "path": read.shown_as,
        "verified": read.verified is not None,
        "refusal": None if refusal is None else {"reason": refusal.reason, "message": refusal.message},
        "read_only_to_compare": read.compared is not None,
        "failed": is_failed(read, lists),
        "signed_by": None
        if read.signer is None or read.verified is None
        else {
            "key_id": read.signer.key_id,
            "sentence": run_list_signer(read.signer),
        },
    }
    if held is not None:
        predicate = held.statement.predicate
        document |= {
            "server": predicate.server,
            "organization_id": predicate.organization_id,
            "period_start": predicate.period_start,
            "period_end": predicate.period_end,
            "statements_read_at": predicate.statements_read_at,
            "issued_at": predicate.issued_at,
            "content_digest": run_list_content_digest(held.statement),
            "payload_digest": held.digest,
            "listing": predicate.listing,
            "run_count": predicate.run_count,
            "previous": None
            if predicate.previous is None
            else {
                "period_start": predicate.previous.period_start,
                "content_digest": predicate.previous.content_digest,
            },
            "replaces": _replaced(predicate),
            "ended_with_a_statement": _ended_with_a_statement(predicate),
            "still_open": _still_open(predicate),
            "ended_with_no_statement": {
                reason: {"count": count, "sentence": no_statement_reason(reason)}
                for reason, count in sorted(_ended_without_statement(predicate).items())
            },
        }
    return document


def _problems_json(problems: tuple[RunListProblem, ...]) -> list[dict[str, str]]:
    return [{"reason": problem.reason, "problem": problem.problem} for problem in problems]


def render_run_lists_json(result: RunListsResult) -> None:
    """The result as one JSON document."""
    print_json(
        {
            "organization_id": result.organization_id,
            "signing_keys_file": signing_keys_file_json(result.signing_keys_file),
            "signing_keys_file_notes": _file_notes(result),
            "checked_by": checked_by_json(result.checked_at),
            "server": result.server,
            "server_taken_from_the_run_lists": result.server is not None,
            "run_lists": [_run_list_json(read, result.lists) for read in result.lists],
            "refused_inputs": [
                {"path": each.shown_as, "reason": each.reason, "message": each.message}
                for each in result.refused_inputs
            ],
            "inputs": [
                {
                    "path": each.shown_as,
                    "kind": each.kind,
                    "compared_with_the_run_list_for": list(each.compared_months),
                    "not_compared": [
                        {"month": missed.month, "reason": missed.reason, "sentence": missed.sentence}
                        for missed in each.not_compared
                    ],
                }
                for each in result.coverage
            ],
            "problems": _problems_json(result.problems),
            "notes": _problems_json(result.statement_notes),
            "checks": run_list_checks(),
            "does_not_show": run_list_does_not_show(),
        }
    )
