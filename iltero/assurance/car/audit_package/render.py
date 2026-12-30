"""Showing what was found of an audit package, as text for a person or JSON for a script.

The sentences about what verifying checks and what it does not show come from the contract. No overall
"verified" is printed: each run and each record has its own result. The counts are the period report's.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.audit_package import RUN_CHECK_DID_NOT_FINISH_PROBLEM
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED

from iltero.assurance.car.audit_package.package_files import time_text
from iltero.assurance.car.audit_package.render_given import (
    given_files_json,
    placement_note,
    render_given_text,
    shows_its_command,
    sources_sentence,
)
from iltero.assurance.car.audit_package.render_other_records import other_records_json, other_records_lines
from iltero.assurance.car.audit_package.render_period_report import (
    files_written_json,
    render_files_written_text,
    render_period_report_text,
)
from iltero.assurance.car.audit_package.render_population import population_json, render_population_text
from iltero.assurance.car.audit_package.render_signer import (
    checked_by_json,
    checked_by_sentence,
    package_signer,
    signer_json,
    statement_signer,
)
from iltero.assurance.car.audit_package.render_unsigned import (
    causes_sentence,
    closing_paths,
    render_unsigned_head,
    unsigned_package_json,
    warn_not_signed,
)
from iltero.assurance.car.audit_package.runs import RUN_NOT_CHECKED, RunResult
from iltero.assurance.car.audit_package.signing_keys_report import (
    refusal_verb,
    signing_keys_file_json,
)
from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.car.audit_package.verify import PackageResult
from iltero.assurance.car.render import render_claims
from iltero.assurance.car.report.display import (
    audit_package_checks,
    audit_package_does_not_show,
    compliance_sentence,
    kept_file_storage_not_attested_note,
    no_run_in_audit_package,
    replaced_audit_package,
    server_file_sentence,
    trust_level_label,
    trust_reason,
)
from iltero.assurance.car.report.display_period import disclaimer_sentences, period_report_does_not_show
from iltero.assurance.car.signer import (
    Signer,
    reported,
    signing_keys_file_line,
    signing_keys_file_notes,
    statement_signed_at,
)
from iltero.core.console import (
    print_document,
    print_info,
    print_json,
    print_styled,
)
from iltero.core.exceptions import EvaluatorError
from iltero.core.exit_codes import ExitCode

# The sentence for a record that does not match the run statement the server signed, and the one for cited files
# whose bytes differ from what the record names.
DIFFERS_FROM_STATEMENT = "This record differs from its run statement. It is given no trust level."
CITED_FILES_DIFFER = "A file this record cites is not the file the record names. It is given no trust level."
DOES_NOT_VERIFY = "This record does not verify."
CHECK_DID_NOT_FINISH = "The check of this record did not finish. It is given no trust level."
# The line for a record that could not be decided. What was not given is said in the record's own lines.
COULD_NOT_DECIDE = "This record could not be decided, because something needed to check it was not given."
# The line for a record of a run that does not hold: the record is not checked and is not counted.
RUN_DOES_NOT_HOLD = "This record is not checked or counted, because its run failed its checks."
# The line for a record whose own check finished and passed, in a run where the check of another record did not finish.
NOT_COUNTED = "This record is not counted, because the check of another record of its run did not finish."
_UNIT_LINES = {
    "does_not_verify": DOES_NOT_VERIFY,
    "could_not_decide": COULD_NOT_DECIDE,
    "check_did_not_finish": CHECK_DID_NOT_FINISH,
    "differs_from_statement": DIFFERS_FROM_STATEMENT,
    "cited_files_differ": CITED_FILES_DIFFER,
    "run_does_not_hold": RUN_DOES_NOT_HOLD,
    "not_counted": NOT_COUNTED,
}
# The states of a record that fails, and is shown with the trust level its own check gave when it has a report.
_FAILED_WITH_LEVEL = ("differs_from_statement", "cited_files_differ")
# The line under a run whose folder does not hold, above the records that were read in it.
FOLDER_DOES_NOT_HOLD = (
    "This run failed its checks. No record of this run is checked or counted. The CLI shows each record it "
    "could read, with what it found without checking the record."
)
# The line under a run whose only problem is that a check did not finish, above the records that were read in it.
RUN_CHECK_DID_NOT_FINISH_LINE = (
    "No record of this run is counted, because a check did not finish. The CLI shows each record it could read, with "
    "what it found."
)
# What follows the reason a run was not checked: its unit folders, and that their records are not checked.
REFUSED_RUN_FOLDERS = "Unit folders, not checked: {folders}"
REFUSED_RUN_NOT_CHECKED = "The records in this folder are not checked."
# The line for a record that disagrees with its run statement or cites a file that is not the file it names, and has
# no verification report, and the line when it has one.
_OWN_LEVEL = "Its own check gave trust level {level} ({reason})."
# The note after a value the package states about itself, and what the command did with it.
ORGANIZATION_NOTE = "as the server states it, and not compared with the organization of whoever checks the package"
SERVER_AND_PERIOD_NOTE = "as the server states it, and not compared with anything outside the package"
ISSUED_AT_NOTE = "as the server states it, and checked only to fall within the period in which its key is valid"


def _replaces(result: PackageResult) -> Any:
    """What the server states about the package this one replaces, or ``None`` when it replaces none. An unsigned
    package states none."""
    return result.package.verified.statement.predicate.replaces if result.package.signed else None


def _replaced(result: PackageResult) -> str | None:
    """The contract's sentence for the package this one replaces, or ``None``."""
    replaces = _replaces(result)
    return None if replaces is None else replaced_audit_package(replaces.reason, replaces.digest, replaces.key_id)


def _signer_of(result: PackageResult) -> Signer:
    """The key that signed a signed package, which a signed package always has."""
    if result.signer is None:
        raise EvaluatorError("a signed audit package was read without the key that signed it")
    return result.signer


def _checked_by(result: PackageResult) -> str:
    """The version of the CLI and of the contract that made this check, and when."""
    return checked_by_sentence(result.checked_at)


def _closing(result: PackageResult) -> None:
    """What verifying checks, then each sentence of what it does not show. The sentence of what it checks is long, so
    it is shown whole. An unsigned package shows its own checks and its first sentences at its start, so only the rest
    follow."""
    disclaimers = result.outputs.period_report.disclaimers
    if result.package.signed:
        print_document(f"{audit_package_checks()}\n")
    else:
        disclaimers = tuple(closing_paths(disclaimers))
    for sentence in disclaimer_sentences(disclaimers):
        print_document(f"{sentence}\n")


def _line_for(unit: UnitResult) -> str | None:
    """The line under a unit's state. A record that fails and has a report says its trust level, and one that has none
    says it has none."""
    line = _UNIT_LINES.get(unit.state)
    if unit.state in _FAILED_WITH_LEVEL and unit.report is not None:
        level = unit.report.verification.trust_level
        shown = _OWN_LEVEL.format(
            level=trust_level_label(level.level),
            reason=trust_reason(level.level, level.reason, after_dash=True, one_line=True),
        )
        return f"{line.removesuffix(' It is given no trust level.') if line else ''} {shown}".strip()
    return line


def _unit_text(unit: UnitResult) -> None:
    print_styled(f"Unit {unit.folder}:", indent=2)
    if unit.report is not None and unit.state not in _FAILED_WITH_LEVEL:
        render_claims(unit.report, unit.notes)
        for line in (*map(str, unit.report.problems), *unit.report.notes):
            print_styled(line, indent=4)
        for line in other_records_lines(unit):
            print_styled(line, indent=4)
    # The sentence of a record that differs comes after its differences, as its words say; any other comes first.
    differs = unit.state == "differs_from_statement"
    if unit.sentence is not None and not differs:
        _print_sentence(unit.sentence)
    state_line = _line_for(unit)
    if state_line is not None:
        print_styled(state_line, indent=4)
    for line in unit.problems:
        print_styled(f"- {line}", indent=6)
    if unit.differences and not differs:
        print_styled("It differs from its run statement:", indent=4)
        for line in unit.differences:
            print_styled(f"- {line}", indent=6)
    if unit.not_held and unit.sentence is None:
        print_styled("It cites these files, which are neither in the package nor given beside it:", indent=4)
        for line in unit.not_held:
            print_styled(f"- {line}", indent=6)
    if unit.sentence is not None and differs:
        _print_sentence(unit.sentence)
    for note in (sources_sentence(unit), placement_note(unit) if shows_its_command(unit) else None):
        if note is not None:
            print_styled(note, indent=4)


def _print_sentence(sentence: str) -> None:
    # The contract's sentence names every file the record cites that neither the package nor the given folder holds,
    # so it is shown whole.
    print_document(f"    {sentence}\n")


def _folder_does_not_hold(run: RunResult) -> bool:
    """Whether the folder of a run that was checked does not hold: it has a problem, or no run statement verified."""
    return run.refusal is None and (bool(run.problems) or run.statement is None)


def _hold_line(run: RunResult) -> str:
    """The line above the records of a run whose folder does not hold. A run whose only problem is that a check did not
    finish has no other problem in its folder, so it says that no record is counted because of it instead."""
    only_unfinished = run.statement is not None and run.problems == (RUN_CHECK_DID_NOT_FINISH_PROBLEM,)
    return RUN_CHECK_DID_NOT_FINISH_LINE if only_unfinished else FOLDER_DOES_NOT_HOLD


def _signer_and_problems(run: RunResult) -> None:
    """Who signed the run statement that verified, and the problems found in the run's folder, also when the check of
    the run stopped after them."""
    if run.signer is not None:
        print_styled(statement_signer(run.signer), indent=2)
    for problem in run.problems:
        print_styled(f"Problem ({problem.reason}): {problem.problem}", indent=2)


def _kept_file_storage_note(run: RunResult) -> str | None:
    """The contract's sentence for a run whose kept file storage the run statement says was not attested or was not
    connected. It is given only when the verified statement is this folder's own, which names the folder's run. Any
    other run gets ``None``."""
    if run.statement is None:
        return None
    predicate = run.statement.statement.predicate
    if predicate.run.id != run.folder:
        return None
    return kept_file_storage_not_attested_note(predicate.kept_file_storage.state, predicate.kept_file_storage.problem)


def render_run_text(run: RunResult) -> None:
    print_info(f"Run folder {run.folder}")
    if run.refusal is not None:
        reason, message = run.refusal
        if reason == RUN_NOT_CHECKED:
            print_styled(f"This run could not be checked: {message}", indent=2)
        else:
            print_styled(f"The run statement {refusal_verb(reason)} ({reason}): {message}", indent=2)
        _signer_and_problems(run)
        storage_note = _kept_file_storage_note(run)
        if storage_note is not None:
            print_styled(storage_note, indent=2)
        if run.unit_folders:
            print_styled(REFUSED_RUN_FOLDERS.format(folders=", ".join(run.unit_folders)), indent=2)
        print_styled(REFUSED_RUN_NOT_CHECKED, indent=2)
        return
    _signer_and_problems(run)
    storage_note = _kept_file_storage_note(run)
    if storage_note is not None:
        print_styled(storage_note, indent=2)
    if _folder_does_not_hold(run) and run.units:
        print_styled(_hold_line(run), indent=2)
    for unit in run.units:
        _unit_text(unit)
    unread = [folder for folder in run.unit_folders if folder not in {unit.folder for unit in run.units}]
    if unread:
        print_styled(f"Unit folders whose record could not be read: {', '.join(unread)}", indent=2)


def _signed_head(result: PackageResult, shown_as: str) -> None:
    predicate = result.package.predicate
    print_info(f"Audit package {shown_as}")
    print_styled(f"Package id: {predicate.package_id}", indent=2)
    print_styled(f"Server: {predicate.server} ({SERVER_AND_PERIOD_NOTE})", indent=2)
    print_styled(f"Organization: {predicate.organization_id} ({ORGANIZATION_NOTE})", indent=2)
    print_styled(
        f"Period: from {predicate.period_start} up to, but not including, {predicate.period_end} "
        f"({SERVER_AND_PERIOD_NOTE})",
        indent=2,
    )
    print_styled(f"Issued at: {predicate.issued_at} ({ISSUED_AT_NOTE})", indent=2)
    print_styled(_checked_by(result), indent=2)
    print_styled(f"Statement digest: {result.package.digest}", indent=2)
    print_styled(package_signer(_signer_of(result)), indent=2)
    replaced = _replaced(result)
    if replaced is not None:
        print_styled(replaced, indent=2)


def _signature_verified(result: PackageResult) -> bool:
    """Whether a key of the signing keys file verified any signature, so the output names the file with its signer."""
    lists = (*result.population.packaged, *result.population.given)
    return (
        result.signer is not None
        or any(run.signer is not None for run in result.runs)
        or any(read.verified is not None for read in lists)
    )


def _file_notes(result: PackageResult) -> list[str]:
    """The notes on the signing keys file, by when the package, its run statements and its run lists were signed."""
    signed_at = [result.package.predicate.issued_at] if result.package.signed else []
    signed_at += [statement_signed_at(run.statement.statement.predicate) for run in result.runs if run.statement]
    lists = (*result.population.packaged, *result.population.given)
    signed_at += [read.verified.statement.predicate.issued_at for read in lists if read.verified is not None]
    return signing_keys_file_notes(
        reported(result.signing_keys_file),
        checked_at=time_text(result.checked_at),
        signed_at=signed_at,
        signature_verified=_signature_verified(result),
    )


def render_package_text(result: PackageResult, shown_as: str) -> None:
    """The package's own statement, its files, each run, then what verifying checks and does not show. An unsigned
    package starts with the sentence that says it is not signed."""
    if result.package.signed:
        _signed_head(result, shown_as)
    else:
        render_unsigned_head(result, shown_as, _checked_by(result))
    if not _signature_verified(result):
        print_styled(signing_keys_file_line(reported(result.signing_keys_file)), indent=2)
    for note in _file_notes(result):
        print_styled(note, indent=2)
    for file in result.server_files:
        print_info(f"{file.name} {file.prefixed_digest} {file.size}: {server_file_sentence()}")
    if not result.runs:
        print_info(no_run_in_audit_package())
    for run in result.runs:
        render_run_text(run)
    render_given_text(result)
    render_population_text(result.population, result.package.predicate.issued_at)
    render_period_report_text(result.outputs)
    render_files_written_text(result.written)
    if not result.package.signed:
        print_info(causes_sentence(result.coverage_gap_causes, failed=result.exit_code != ExitCode.COVERAGE_GAP))
    _closing(result)


def _unit_json(unit: UnitResult) -> dict[str, Any]:
    report = unit.report
    return {
        "folder": unit.folder,
        "state": unit.state,
        "sentence": unit.sentence,
        "problems": list(unit.problems),
        "differences_from_statement": list(unit.differences),
        "files_not_held": list(unit.not_held),
        "cited_file_problems": [
            {"reason": p.reason, "path": p.path, "digest": p.digest, "size": p.size} for p in unit.cited_file_problems
        ],
        "cited_file_sources": dict(unit.sources),
        "given_files_placement_note": placement_note(unit),
        "record_verify_command": unit.command,
        "verification": unit.verification,
        "record_problems": [] if report is None else [str(problem) for problem in report.problems],
        "notes": list(unit.notes.stage_notes),
        "other_records": other_records_json(unit),
    }


def _run_json(run: RunResult) -> dict[str, Any]:
    return {
        "folder": run.folder,
        "refusal": None if run.refusal is None else {"reason": run.refusal[0], "message": run.refusal[1]},
        "signed_by": None if run.signer is None else signer_json(run.signer, statement_signer(run.signer)),
        "statement_digest": run.statement_digest,
        "problems": [{"reason": p.reason, "problem": p.problem} for p in run.problems],
        "kept_file_storage_note": _kept_file_storage_note(run),
        # ``None`` when the only thing known is that the run statement's signature was not checked.
        "folder_holds": None
        if run.refusal is not None and run.refusal[0] == KEY_NOT_TRUSTED and not run.problems
        else run.refusal is None and not _folder_does_not_hold(run),
        "folder_sentence": _hold_line(run) if _folder_does_not_hold(run) and run.units else None,
        "unit_folders": list(run.unit_folders),
        "units": [_unit_json(unit) for unit in run.units],
    }


def _replaces_json(result: PackageResult) -> dict[str, Any] | None:
    replaces = _replaces(result)
    if replaces is None:
        return None
    return {
        "digest": replaces.digest,
        "key_id": replaces.key_id,
        "reason": replaces.reason,
        "sentence": _replaced(result),
    }


def _signed_fields(result: PackageResult) -> dict[str, Any]:
    """The fields of the JSON that differ between a signed package and an unsigned one."""
    fields: dict[str, Any] = {
        "signed_by": None,
        "replaces": None,
        "checks": audit_package_checks(),
        "does_not_show": audit_package_does_not_show(),
        "coverage_gap_causes": None,
    }
    if result.package.signed:
        signer = _signer_of(result)
        fields.update(signed_by=signer_json(signer, package_signer(signer)), replaces=_replaces_json(result))
    else:
        fields.update(unsigned_package_json(result))
    return fields


def _server_files_json(result: PackageResult) -> list[dict[str, Any]] | None:
    if not result.package.signed:
        return None
    return [
        {"path": file.name, "digest": file.prefixed_digest, "size": file.size, "sentence": server_file_sentence()}
        for file in result.server_files
    ]


def render_package_json(result: PackageResult, shown_as: str) -> None:
    """The result as one JSON document, refusals included."""
    predicate = result.package.predicate
    fields = _signed_fields(result)
    if not result.package.signed:
        warn_not_signed(result)
    document: dict[str, Any] = {
        "package": {
            "path": shown_as,
            "signed": result.package.signed,
            "package_id": predicate.package_id,
            "server": predicate.server,
            "organization_id": predicate.organization_id,
            "period_start": predicate.period_start,
            "period_end": predicate.period_end,
            "issued_at": predicate.issued_at,
            "statement_digest": result.package.digest,
            "signed_by": fields["signed_by"],
            "replaces": fields["replaces"],
        },
        "refusal": None,
        "signing_keys_file": signing_keys_file_json(result.signing_keys_file),
        "signing_keys_file_notes": _file_notes(result),
        "checked_by": checked_by_json(result.checked_at),
        "server_files": _server_files_json(result),
        "no_run": None if result.runs else no_run_in_audit_package(),
        "runs": [_run_json(run) for run in result.runs],
        "given_files": given_files_json(result),
        "population": population_json(result.population, predicate.issued_at),
        "period_report": result.outputs.period_report_document(),
        "records_counted": result.outputs.records_counted,
        "files_written": files_written_json(result.written),
        "files_not_written": None if result.written is None else result.written.refusal,
        "checks": fields["checks"],
        "does_not_show": fields["does_not_show"],
        "period_report_does_not_show": [compliance_sentence(), *period_report_does_not_show()],
        "coverage_gap_causes": fields["coverage_gap_causes"],
    }
    print_json(document)
