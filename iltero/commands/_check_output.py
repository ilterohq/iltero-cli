"""How a check command prints what it did: text for a person, or one JSON object for a script or CI system.

As text, the command prints as it goes: which run the stage is in, the stage's findings and result, then what the
store and the upload did. With ``--format json``, standard output carries only one JSON object, printed last. It
holds the stage's result, the code the command exits with, and what the store and the upload did. Warnings and
errors go to standard error in both formats. A command stopped before its stage ran prints no JSON object, only its
error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.run.stage import AssureOutcome
from iltero.commands._findings import show_result
from iltero.commands._params import Format
from iltero.commands._shown import shown
from iltero.core.console import print_error, print_info, print_json, print_styled, print_warning
from iltero.core.exit_codes import ExitCode

# The last line of the text when the store or the upload failed the command after the stage's result was shown.
AFTER_THE_STAGE_FAILED = "The command fails because a step after the stage failed. The error message says what it is."
# The stage's summary fields the JSON object repeats.
STAGE_FIELDS = (
    "stage",
    "unit",
    "run",
    "verdict",
    "evidence_status",
    "checks_only_a_server_decides",
    "outcome",
    "problem",
    "waived",
)


class OutOfScopeReport(Protocol):
    """A stage the unit's record and the server agree the run leaves out of scope."""

    @property
    def warning(self) -> str | None: ...
    def sentence(self) -> str: ...
    def fields(self) -> dict[str, Any]: ...


# Why the store and the upload do nothing for a stage out of scope.
NOTHING_TO_DO = {
    "store": ("--store did nothing. The stage is out of scope and adds nothing to the record."),
    "upload": ("--upload did nothing. The stage is out of scope and adds nothing to the record."),
}


class StepReport(Protocol):
    """What a step after the stage did, such as the store or the upload."""

    @property
    def exit_code(self) -> ExitCode: ...
    @property
    def lines(self) -> tuple[str, ...]: ...
    @property
    def warnings(self) -> tuple[str, ...]: ...
    @property
    def error(self) -> str | None: ...


@dataclass
class CheckOutput:
    """What a check command prints, in the format it was asked for."""

    output_format: Format
    # Where the signing keys file a stage used came from is part of the JSON object.
    signing_keys_source: SigningKeysSource
    _stage: dict[str, Any] = field(default_factory=dict, init=False)
    _stage_code: ExitCode = field(default=ExitCode.OK, init=False)
    _steps: dict[str, dict[str, Any] | None] = field(
        default_factory=lambda: {"store": None, "upload": None}, init=False
    )

    @property
    def as_json(self) -> bool:
        return self.output_format is Format.JSON

    def info(self, line: str) -> None:
        """A line for a person. The JSON object holds what a runner needs instead."""
        if not self.as_json:
            print_info(line)

    def stage_result(self, outcome: AssureOutcome, out_dir: Path) -> ExitCode:
        """Show the stage's result, or keep it for the JSON object. Return the code the command exits with so far."""
        self._stage_code = outcome.exit_code
        summary = outcome.summary
        self._stage = {
            **{name: summary[name] for name in STAGE_FIELDS},
            "summary": str(outcome.summary_file),
            "record": str(out_dir / summary["record"]),
        }
        if not self.as_json:
            self._stage_code = shown(outcome.exit_code, lambda: show_result(outcome, out_dir))
            return self._stage_code
        if outcome.problem is not None:
            print_error(outcome.problem.message)
        return outcome.exit_code

    def step(self, name: str, report: StepReport) -> ExitCode:
        """Show what the store or the upload did, or keep it for the JSON object. Return its code."""
        self._steps[name] = {
            "ran": True,
            "exit_code": int(report.exit_code),
            "lines": list(report.lines),
            "warnings": list(report.warnings),
            "error": report.error,
        }

        def show() -> None:
            if not self.as_json:
                for line in report.lines:
                    print_info(line)
            for warning in report.warnings:
                print_warning(warning)
            if report.error is not None:
                print_error(report.error)

        return shown(report.exit_code, show)

    def skipped(self, name: str, why: str) -> None:
        """Say that a step did not run, and why."""
        self._steps[name] = {"ran": False, "exit_code": None, "lines": [], "warnings": [], "error": why}
        print_error(why)

    def out_of_scope(self, report: OutOfScopeReport, *, store: bool, upload: bool) -> ExitCode:
        """Say that the stage is out of scope and nothing ran, and return the code the command exits with (0).

        ``store`` and ``upload`` say whether ``--store`` and ``--upload`` were given. Each one given is reported as
        not run. The JSON object carries no verdict, because no check ran.
        """
        if report.warning is not None:
            print_warning(report.warning)
        given = [name for name, asked in (("store", store), ("upload", upload)) if asked]
        if not self.as_json:
            print_info(report.sentence())
            for name in given:
                print_info(NOTHING_TO_DO[name])
            return ExitCode.OK
        steps: dict[str, dict[str, Any] | None] = {"store": None, "upload": None}
        for name in given:
            steps[name] = {
                "ran": False,
                "exit_code": None,
                "lines": [NOTHING_TO_DO[name]],
                "warnings": [],
                "error": None,
            }
        document = {
            **report.fields(),
            "exit_code": int(ExitCode.OK),
            **steps,
            "signing_keys_file": self.signing_keys_source.came_from(),
        }
        return shown(ExitCode.OK, lambda: print_json(document))

    def finish(self, code: ExitCode) -> ExitCode:
        """Print the JSON object, when one was asked for. Return the code the command exits with.

        As text, the stage's result said whether its step passes. When the store or the upload then fails the command,
        one last line says so, so the output never ends on a step that passes.
        """
        if not self.as_json:
            if code is not self._stage_code:
                return shown(code, lambda: print_styled(AFTER_THE_STAGE_FAILED, "bold red"))
            return code
        document = {
            **self._stage,
            "exit_code": int(code),
            **self._steps,
            "signing_keys_file": self.signing_keys_source.came_from(),
        }
        return shown(code, lambda: print_json(document))
