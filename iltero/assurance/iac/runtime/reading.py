"""Whether a runtime check's reading is empty, and what the report says when it is.

The pipeline may say that the scanner wrote no report. The record then keeps an empty list in place of the report, and
the stage read no deployed resource.
"""

from __future__ import annotations

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST

from iltero.assurance.car.change import not_shown
from iltero.assurance.iac.runtime.drift import drift_line

# What the report and the claims table say when the reading is empty.
EMPTY_READING_SENTENCE = (
    "At the runtime stage, the pipeline said the scanner wrote no report, so the stage read no deployed resource."
)
# What the CLI cannot tell about a report the pipeline supplied.
CANNOT_TELL_FILTERED_SENTENCE = "The CLI cannot tell whether the scan was filtered or incomplete."


def reading_is_empty(car: CAR) -> bool:
    """Whether the stage's input is the empty reading, as the contract decides it."""
    stage = car.stages.get(Stage.RUNTIME)
    return stage is not None and stage.redaction.input.digest == EMPTY_READING_DIGEST


def runtime_reading_line(car: CAR, verification: VerificationReport) -> str:
    """The claims line about the deployed resources read back. It gives the contract's result for the drift check and
    what the pipeline claimed. When the reading is empty, it also says the stage read no deployed resource. The text
    output of ``record verify`` leaves out the line for a record of another activity."""
    change = car.change
    if not isinstance(change, IacRuntimeCheck):
        return not_shown("a runtime check", change.activity)
    line = drift_line(change, verification)
    return f"{line} {EMPTY_READING_SENTENCE}" if reading_is_empty(car) else line
