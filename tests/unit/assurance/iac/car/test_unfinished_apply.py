"""What a record says about an apply that failed, or whose log was cut short."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.markers import ApplyLogIncomplete
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.record_package import read_record
from iltero.assurance.car.report.model import Paragraph
from iltero.assurance.iac.car.binding import LOG_CUT_SHORT, deployment_line, not_shown_to_finish
from iltero.assurance.iac.car.report import IacReport

# The contract's own sample record of a deployment that finished: every change was applied.
FINISHED = Path(str(VECTORS)) / "records" / "iac" / "local_run_deployed.json"


@pytest.fixture
def finished() -> CAR:
    return read_record(FINISHED)[0]


def _with_apply_end(car: CAR, *, errors: int, summary: ApplyLogIncomplete | None) -> CAR:
    """``car`` with another end to its apply log, and every change's outcome as it was."""
    change = iac_change(car)
    assert change.deployment is not None
    apply = change.deployment.apply
    tool_data = apply.tool_data.model_copy(update={"errors_reported": errors, "summary": summary})
    deployment = change.deployment.model_copy(update={"apply": apply.model_copy(update={"tool_data": tool_data})})
    return car.model_copy(update={"change": change.model_copy(update={"deployment": deployment})})


@pytest.mark.parametrize(("errors", "said"), [(1, "1 error"), (3, "3 errors")])
def test_an_error_that_belongs_to_no_change_still_shows_that_the_apply_failed(
    finished: CAR, errors: int, said: str
) -> None:
    line = deployment_line(finished)
    failed = _with_apply_end(finished, errors=errors, summary=None)
    assert " applied" in line and "failed" not in line
    assert deployment_line(failed) == f"{line}; the apply failed: the apply log reports {said}"
    assert IacReport().deployment_blocks(failed)[0] == Paragraph(f"The apply failed: the apply log reports {said}.")


def test_a_log_that_was_cut_short_is_not_read_as_a_finished_apply(finished: CAR) -> None:
    marker = ApplyLogIncomplete.model_validate({"__unknown": True, "reason": "deployment_log_incomplete"})
    cut = _with_apply_end(finished, errors=0, summary=marker)
    assert deployment_line(cut) == f"{deployment_line(finished)}; {LOG_CUT_SHORT}"
    assert IacReport().deployment_blocks(cut)[0] == Paragraph(f"{LOG_CUT_SHORT[0].upper()}{LOG_CUT_SHORT[1:]}.")


def test_nothing_is_added_about_an_apply_that_finished(finished: CAR) -> None:
    deployment = iac_change(finished).deployment
    assert deployment is not None and not_shown_to_finish(deployment.apply) is None
