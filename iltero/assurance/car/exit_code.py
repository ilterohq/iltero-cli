"""The exit code the CLI gives a stage, and a record, from the counts the record holds.

A record states each stage's verdict in words: met, not_met, undecided or
incomplete. The record holds no exit code. The exit code is the CLI's own
choice, and it keeps its own order, which differs from the verdict's. The
verdict puts a failed check first, so a failure always shows. The exit code
puts a missing check first, so a pipeline never lets a stage pass, even under
``--advisory``, when the stage did not make every check it was required to
make. Both read the same counts, so a reader of the record gets the same exit
code the stage gave.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from iltero_schemas.models.common.coverage import Coverage, every_required_check_made, undecided_count

from iltero.core.exit_codes import ExitCode, highest


def stage_exit_code(coverage: Coverage) -> ExitCode:
    """The exit code a stage's counts call for, before any waiver.

    Every condition that holds adds its code, and the code that ranks highest wins. A stage that did not make every
    required check gives exit 6, an evaluator error exit 4, a check it could not decide exit 3, and a failed check
    exit 1. The contract says which unknown checks keep the stage undecided (``undecided_count``). One postponed until
    after the deployment does not. One that needs a value only a server supplies does not when another check passed.
    A failed check that an exception the server served covers in full does not fail the step. The record still counts
    it as failed.

    A stage required to evaluate no assertion also gives exit 6. Its verdict is met, because it failed nothing, but
    it checked nothing either, so a gate such as the pre-deploy approval never passes empty.
    """
    counts = coverage.status_counts
    codes = [ExitCode.OK]
    if not every_required_check_made(coverage) or coverage.assertions_required.value == 0:
        codes.append(ExitCode.COVERAGE_GAP)
    if counts["error"]:
        codes.append(ExitCode.EVALUATOR_ERROR)
    if undecided_count(coverage):
        codes.append(ExitCode.INDETERMINATE)
    if counts["fail"] > coverage.failed_checks_excepted:
        codes.append(ExitCode.ASSERTION_FAILED)
    return highest(codes)


def outcome_exit_code(outcome: Mapping[str, Any]) -> ExitCode:
    """The exit code of a stage outcome as a stage writes it, from the coverage it holds."""
    return stage_exit_code(Coverage.model_validate(outcome["coverage"]))
