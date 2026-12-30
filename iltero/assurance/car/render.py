"""Show a verification report: the same claims as text for a person, or as JSON for a runner."""

from __future__ import annotations

from collections.abc import Sequence

from iltero_schemas.models.common.report_trust import OTHER_RECORDS_NOT_GIVEN

from iltero.assurance.car.change import applies
from iltero.assurance.car.loaded_record import Problem
from iltero.assurance.car.replay import ReplayReport
from iltero.assurance.car.signer import signing_keys_file_words
from iltero.assurance.car.verified import VerifyReport
from iltero.assurance.car.vulnerability_notes import NOTES_HEADING, VulnerabilityNotes
from iltero.assurance.run.explain import plural
from iltero.core.console import (
    console,
    create_table,
    format_cell_value,
    print_error,
    print_info,
    print_json,
    print_warning,
)
from iltero.core.exit_codes import ExitCode

# The first line of ``record verify``'s text report, when the record holds and when it does not.
VERIFY_HELD = (
    "The files the record and its manifest list agree with each other. This does not show who wrote them, because "
    "the record is not signed."
)
# The same two, for a record that was not read from a record package and so has no manifest.
VERIFY_HELD_NO_MANIFEST = (
    "The files the record cites agree with it. This does not show who wrote them, because the record is not signed."
)
VERIFY_SIGNED_NO_MANIFEST = (
    "The files the record cites agree with it. A run statement lists this record. The run statement is signed with a "
    "key of {server}, according to the signing keys file you gave."
)
VERIFY_FAILED = "Verification failed: {problems}. Nothing the record says is established."
# The first line when the record holds together and a run statement that holds covers it.
VERIFY_SIGNED = (
    "The files the record and its manifest list agree with each other. A run statement lists this record. The run "
    "statement is signed with a key of {server}, according to the signing keys file you gave."
)
# The first line when the contract could not decide the record because something was not given.
VERIFY_NOT_DECIDED = "Verification could not be decided: {cause}. {rest} Nothing the record says is established."
# The first line when the run statement accepts the record, but not every record it accepts for the unit was compared.
VERIFY_OTHER_RECORDS_NOT_GIVEN = (
    "The run statement accepts this record, but not every record it accepts for this unit was compared with it, so "
    "the record is self-attested."
)
# The first line when the record holds together and the run statement given fails it.
VERIFY_STATEMENT_FAILED = "Verification failed: the run statement given does not verify, or does not match this record."


def _diagnostics(report: VerifyReport) -> None:
    """Every note and every problem, on stderr."""
    for note in (*report.notes, *report.signing_keys_notes):
        print_warning(note)
    _print_problems(report.problems)


def _print_problems(problems: Sequence[Problem]) -> None:
    """Each problem on stderr. One that is only something not given is a warning, because nothing was found wrong."""
    for problem in problems:
        (print_warning if problem.not_given else print_error)(str(problem))


def _answer(report: VerifyReport) -> str:
    """The first line of the text report: whether the record verified. A run statement that does not accept the record
    is said first, because it fails the record whatever the files hold."""
    if report.not_decided:
        decided = VERIFY_NOT_DECIDED.format(cause=report.not_given_cause(), rest=report.not_given_words.rest)
        return decided if report.statement_refusal is None else f"{report.statement_refusal} {decided}"
    if report.problems:
        return VERIFY_FAILED.format(problems=plural(len(report.problems), "problem", "problems"))
    if report.exit_code is not ExitCode.OK:
        return report.unit_records_failure or report.statement_held_but_not_accepting or VERIFY_STATEMENT_FAILED
    if report.verification.trust_level.reason == OTHER_RECORDS_NOT_GIVEN:
        return VERIFY_OTHER_RECORDS_NOT_GIVEN
    file = report.verification.signing_keys_file
    if report.verification.trust_level.level == "policy_enforced" and file is not None:
        signed = VERIFY_SIGNED if report.has_manifest else VERIFY_SIGNED_NO_MANIFEST
        return signed.format(server=file.server)
    return VERIFY_HELD if report.has_manifest else VERIFY_HELD_NO_MANIFEST


def render_claims(report: VerifyReport, notes: VulnerabilityNotes) -> None:
    """The report as a person reads it, on stdout: whether it verified, what is being verified, one line per claim, and
    the notes beside the record's vulnerability checks."""
    print_info(_answer(report))
    # The contract says why a record was not decided, or that a revoked key signed a bundle it failed for.
    if (report.not_decided or report.problems) and report.integrity_detail:
        print_info(report.integrity_detail)
    print_info(str(report.source))
    table = create_table("Claim", "")
    for claim in report.claims:
        if isinstance(claim.value, str) and not applies(claim.value):
            continue
        table.add_row(claim.label, format_cell_value(claim.value))
    console.print(table)
    if notes.stage_notes:
        print_info(NOTES_HEADING)
        for note in notes.stage_notes:
            print_info(f"- {note}")


def render_text(report: VerifyReport, notes: VulnerabilityNotes) -> None:
    """The report as a person reads it (``render_claims``), then what did not hold, on stderr."""
    render_claims(report, notes)
    if report.verification.trust_root is None:
        print_info(f"Signing keys file: {signing_keys_file_words(report.verification.signing_keys_file)}")
    print_info(f"Verified at {report.verification.metadata.verified_at}.")
    _diagnostics(report)


def render_json(report: VerifyReport) -> None:
    """Print the contract's verification report on stdout. Notes and problems go to stderr, as with text."""
    print_json(report.verification.model_dump(mode="json", by_alias=True))
    if report.statement_not_checked is not None:
        print_warning(report.statement_not_checked)
    _diagnostics(report)


def _not_replayable(report: ReplayReport) -> str:
    """How many checks could not be run again here, and how many of those a scanner answered."""
    if not report.not_replayable:
        return "0"
    if not report.accepted:
        return f"{report.not_replayable} (nothing evaluated them, or they had no resource to check)"
    accepted = f"{report.not_replayable}, of which {report.accepted} rest on a scanner's report"
    if report.accepted == report.not_replayable:
        return accepted
    return f"{accepted} (nothing evaluated the others, or they had no resource to check)"


def render_replay_text(report: ReplayReport) -> None:
    """What replay found: what it ran under, how much came out the same, and everything that did not."""
    print_info(str(report.source))
    table = create_table("Replay", "")
    rows = {
        "Outcome": report.outcome.upper(),
        "Evaluator": report.evaluator,
        "Checks replayed": str(report.replayed),
        "Not replayable": _not_replayable(report),
    }
    for label, value in rows.items():
        table.add_row(label, format_cell_value(value))
    console.print(table)
    for note in report.notes:
        print_warning(note)
    _print_problems(report.problems)
    for difference in report.differences:
        print_error(str(difference))


def render_replay_json(report: ReplayReport) -> None:
    """The replay report as one JSON object."""
    print_json(report.as_dict())
