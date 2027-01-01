"""How ``iltero iac runtime check`` prints what it did: text for a person, or one JSON object for a script.

Both say the same facts. For each unit, what the check found and what became of its record stay apart, because a
record the server accepted may hold a failed check. Neither form names a resource or a cloud account. Resources are
only counted. The sentences are the runtime check's own (``run_words``).
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.iac.runtime.check import run_words as words
from iltero.assurance.iac.runtime.check.tracked import PreparedRuntimeCheck
from iltero.assurance.run.layout import OutLayout
from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.commands._params import Format
from iltero.commands._shown import shown
from iltero.core.console import (
    print_error,
    print_info,
    print_json,
    print_note,
    print_styled,
    print_warning,
    silence_stdout,
)
from iltero.core.exit_codes import ExitCode, highest

PROGRESS: Final = {
    UnitStatus.ACCEPTED: "the server accepted the record.",
    UnitStatus.REFUSED: "the server refused the record.",
    UnitStatus.NOT_CHECKED: "the server did not check the record.",
    UnitStatus.NO_ANSWER: "the server gave no answer about the record that the CLI can rely on.",
    UnitStatus.NOT_SENT: "the record was not sent.",
}
# The statuses of a record the server has checked.
_CHECKED: Final = (UnitStatus.ACCEPTED, UnitStatus.REFUSED)
WAITING: Final = "Waiting for the server's answers. The CLI stops when {minutes} minutes pass without a new one."


@dataclass
class Ending:
    """How far the command got, for what it says when it ends early."""

    prepared: PreparedRuntimeCheck | None = None
    sending: bool = False


@dataclass
class RuntimeOutput:
    """What the command prints, in the format it was asked for."""

    output_format: Format
    signing_keys_source: SigningKeysSource
    out_dir: Path
    environment: str
    _run: dict[str, Any] = field(default_factory=dict, init=False)
    # The warnings already written to standard error.
    _warned: set[str] = field(default_factory=set, init=False)
    # The code for output that could not be written while the check was running.
    _output_code: ExitCode = field(default=ExitCode.OK, init=False)

    @property
    def as_json(self) -> bool:
        return self.output_format is Format.JSON

    def run_found(self, run_id: str, opened: bool) -> None:
        """Name the run. In JSON form it goes to standard error, so the line is there even when the command ends
        before it prints its result."""
        self._run = {"id": run_id, "opened_by_this_check": opened}
        line = f"This check {'opened' if opened else 'joined'} run {run_id} on the server."
        if self.as_json:
            with contextlib.suppress(OSError):
                print_note(line)
        else:
            self._say(lambda: print_info(line))

    def warn(self, warning: str | None) -> None:
        if warning is not None and warning not in self._warned:
            self._warned.add(warning)
            with contextlib.suppress(OSError):
                print_warning(warning)

    def progress(self, unit: str, status: UnitStatus) -> None:
        """Say what became of a unit's record as soon as it is known. It never stops the upload."""
        if not self.as_json:
            self._say(lambda: print_info(f"Unit {unit}: {PROGRESS[status]}"))

    def waiting(self, minutes: int) -> None:
        """Say that the CLI now waits for the server."""
        if not self.as_json:
            line = WAITING.format(minutes=minutes)
            self._say(lambda: print_info(line))

    @contextmanager
    def said_if_it_ends_early(self, run_id: str) -> Iterator[Ending]:
        """Say on standard error what an interrupt, a refusal or a defect leaves behind. The error goes on to the
        command line's own handling."""
        ending = Ending()
        try:
            yield ending
        except BaseException:
            with contextlib.suppress(Exception):
                self._say_ended_early(run_id, ending)
            raise

    def _say_ended_early(self, run_id: str, ending: Ending) -> None:
        said = words.ENDED_EARLY if ending.sending else words.ENDED_BEFORE_SENDING
        print_error(said.format(run_id=run_id))
        if ending.prepared is not None and ending.prepared.units:
            for line in words.Fact(words.NO_RECORD, ending.prepared.units).lines:
                print_error(line)

    def finish(
        self,
        code: ExitCode,
        prepared: PreparedRuntimeCheck,
        sent: RuntimeUpload,
        *,
        left_out: words.LeftOut,
        scanner_wrote_no_report: bool,
    ) -> ExitCode:
        """Print the result of the run. Return the code the command exits with."""
        for warning in sent.warnings:
            self.warn(warning)
        code = highest([code, self._output_code])
        facts = words.attention(
            code,
            prepared.result,
            upload_problems=[each.unit for each in sent.units if each.exit_code is not ExitCode.OK],
            units_without_record=prepared.units,
            output_failed=self._output_code is not ExitCode.OK,
        )
        document = self._document(
            code, prepared, sent, facts, left_out=left_out, scanner_wrote_no_report=scanner_wrote_no_report
        )
        if self.as_json:
            return self._shown(code, lambda: print_json(document))
        coverage = _coverage(document, left_out)
        return self._shown(code, lambda: _print_text(document, coverage, facts, prepared))

    def _say(self, show: Callable[[], None]) -> None:
        """A line for a person while the check runs."""
        self._output_code = self._shown(self._output_code, show)

    def _shown(self, code: ExitCode, show: Callable[[], None]) -> ExitCode:
        """``shown``, for any failure to write standard output, such as a full disk."""
        try:
            return shown(code, show)
        except OSError as exc:
            with contextlib.suppress(OSError):
                silence_stdout()
                print_error(f"The CLI could not write its output ({exc.strerror or type(exc).__name__}).")
            return highest([code, ExitCode.RECORD_NOT_SAVED])

    def _document(
        self,
        code: ExitCode,
        prepared: PreparedRuntimeCheck,
        sent: RuntimeUpload,
        facts: Sequence[words.Fact],
        *,
        left_out: words.LeftOut,
        scanner_wrote_no_report: bool,
    ) -> dict[str, Any]:
        result = prepared.result
        uploads = {each.unit: each for each in sent.units}
        units = []
        records: dict[str, Path | None] = {}
        for unit in result.units:
            layout = OutLayout(self.out_dir, unit.unit)
            written = unit.unit not in prepared.units
            records[unit.unit] = layout.car_file if written else None
            upload = uploads[unit.unit]
            units.append(
                {
                    "unit": unit.unit,
                    "check": {
                        "outcome": unit.outcome,
                        "sentence": words.unit_sentence(unit),
                        "exit_code": int(unit.exit_code),
                    },
                    "upload": {
                        "status": upload.status.value,
                        "sentence": upload.sentence,
                        "submission_id": upload.submission_id,
                        "exit_code": int(upload.exit_code),
                        "may_still_be_accepted": upload.may_still_be_accepted,
                    },
                    "record": str(layout.car_file) if written else None,
                    "summary": str(summary) if (summary := layout.summary_file(Stage.RUNTIME)).is_file() else None,
                }
            )
        accepted = any(each.status is UnitStatus.ACCEPTED for each in sent.units)
        unmatched = result.unresolved_by_reason
        return {
            "run": self._run,
            "environment": self.environment,
            "exit_code": int(code),
            "reasons": [fact.whole for fact in facts],
            "units": units,
            "accepted_means": words.ACCEPTED_MEANS if accepted else None,
            "units_without_record": list(prepared.units),
            "assertions_required": prepared.checks_required,
            "assertions_with_a_resource": prepared.checks_applied,
            "unmatched_resources": {
                "count": sum(unmatched.values()),
                "failed": result.unresolved_failed,
                "by_reason": [
                    {"reason": reason, "count": count, "sentence": words.unmatched_sentence(reason, count)}
                    for reason, count in unmatched.items()
                ],
            },
            "units_without_applied_identities": list(result.units_without_applied_identities),
            "units_declared_not_covered": list(left_out.declared_not_covered),
            "units_no_longer_current": list(left_out.no_longer_current),
            "units_may_be_missing": result.applied_documents_only,
            "scanner_wrote_no_report": scanner_wrote_no_report,
            "report_names_no_account": result.reading_names_no_account,
            "read_at": prepared.read_at,
            "record_folder": str(self.out_dir),
            "warnings": list(sent.warnings),
            "advice": sent.advice,
            "next": words.next_steps(
                result,
                records,
                advice=sent.advice,
                every_record_checked=all(each.status in _CHECKED for each in sent.units),
                environment=self.environment,
            ),
            "signing_keys_file": self.signing_keys_source.came_from(),
        }


def _coverage(document: dict[str, Any], left_out: words.LeftOut) -> list[words.Fact]:
    """What the result does not cover, and the limits of the report."""
    found = []
    for sentence, names in (
        (words.DECLARED_NOT_COVERED, left_out.declared_not_covered),
        (words.NO_LONGER_CURRENT, left_out.no_longer_current),
    ):
        if names:
            found.append(words.Fact(sentence, names))
    if document["scanner_wrote_no_report"]:
        found.append(words.Fact(words.NO_REPORT_GIVEN))
    else:
        if document["read_at"] is not None:
            found.append(words.Fact(words.READ_AT.format(read_at=document["read_at"])))
        found.append(words.Fact(words.PIPELINE_SUPPLIED))
    if document["units_may_be_missing"]:
        found.append(words.Fact(words.UNITS_MAY_BE_MISSING))
    return found


def _print_text(
    document: dict[str, Any],
    coverage: Sequence[words.Fact],
    facts: Sequence[words.Fact],
    prepared: PreparedRuntimeCheck,
) -> None:
    """The text form of ``document``."""
    print_info("")
    print_styled(f"Runtime check of environment {document['environment']}", "bold")
    for unit in document["units"]:
        print_styled(f"Unit {unit['unit']}", "bold")
        print_styled(f"Check: {unit['check']['sentence']}", indent=2)
        print_styled(f"Record: {unit['upload']['sentence']}", indent=2)
    if document["accepted_means"] is not None:
        print_info(document["accepted_means"])
    print_info(words.assertions_sentence(document["assertions_required"], document["assertions_with_a_resource"]))
    outside = document["unmatched_resources"]
    if outside["count"]:
        print_info(words.unmatched_heading(outside["count"], outside["failed"]))
        for each in outside["by_reason"]:
            print_styled(f"{each['count']}: {each['sentence']}", indent=2)
    for fact in coverage:
        _print_fact(fact)
    print_info(f"Records: {document['record_folder']}")
    code = ExitCode(document["exit_code"])
    print_styled(words.closing_sentence(code, prepared.result), "bold green" if code is ExitCode.OK else "bold red")
    for fact in facts:
        _print_fact(fact, indent=2)
    print_styled("Next:", "bold")
    for line in document["next"]:
        print_styled(line, indent=2)


def _print_fact(fact: words.Fact, indent: int = 0) -> None:
    """A fact on its lines, keeping the indent of its list, which cleaning a console line would drop."""
    for line in fact.lines:
        print_styled(line, indent=indent + len(line) - len(line.lstrip()))
