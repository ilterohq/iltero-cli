"""What a report says about the drift check a runtime check's record carries.

The pipeline may read the unit's deployed resources back twice with the IaC (infrastructure-as-code) tool and say what
differs from the unit's current state. The record keeps only that claim. The contract compares it with the applied
identities document the run was served for the unit, and gives the result of the ``check_after_deployment`` property.
These lines say what the pipeline claimed, and that result.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.common.verification_states import Result, VerificationState
from iltero_schemas.models.iac.drift_check import RuntimeDriftCheck

from iltero.assurance.car.report.display import property_result_sentence
from iltero.assurance.iac.car.drift import UNSEEN, changed_and_deleted, differing_addresses
from iltero.assurance.run.explain import plural

# The property whose result the contract gives a runtime check's drift check.
DRIFT_PROPERTY: Final = "check_after_deployment"
# What the readings can never show, said after what they found.
NOT_TIED_TO_A_CHANGE: Final = (
    "The readings compare the resources with the unit's current state. Nothing shows that this state is the one a "
    "tracked change applied."
)
# What the readings can never show, in the one line ``record verify`` prints.
NOT_THE_APPLIED_STATE: Final = "Nothing shows the unit's current state is the one a tracked change applied."
# What the readings cannot see, as a whole sentence.
NOT_SEEN: Final = f"{UNSEEN}."
# What the report row says when the record carries no drift check.
NOT_SUPPLIED_ROW: Final = "The pipeline supplied no drift check. That does not mean nothing drifted."
# The label that opens the ``record verify`` line, for each result the contract gives a runtime check's drift check.
# The contract's own sentence for the result follows the label.
DRIFT_RESULT_LABELS: Final[Mapping[Result, str]] = MappingProxyType(
    {
        ("claimed_by_record", "drift_check_supplied_by_the_pipeline"): "REPORTED BY THE PIPELINE",
        ("not_assessed", "no_drift_check_supplied"): "NOT SUPPLIED",
        ("failed", "drift_check_does_not_match_the_applied_identities"): "DOES NOT MATCH",
        ("failed", "drift_reading_made_too_long_before_the_token"): "OUTSIDE THE RUN'S TIME",
        ("failed", "drift_reading_made_after_the_run_ended"): "OUTSIDE THE RUN'S TIME",
        ("failed", "another_applied_identities"): "NOT COMPARED",
    }
)
# The label for any other result, by its state alone. Every state has one.
STATE_LABELS: Final[Mapping[VerificationState, str]] = MappingProxyType(
    {
        "verified": "VERIFIED",
        "failed": "FAILED",
        "could_not_decide": "NOT ESTABLISHED",
        "not_assessed": "NOT ASSESSED",
        "not_performed": "NOT PERFORMED",
        "claimed_by_record": "REPORTED BY THE PIPELINE",
    }
)


def drift_against_the_document(check: RuntimeDriftCheck) -> str | None:
    """Where the readings and the unit's applied identities document do not name the same resources, or None when
    they name the same ones."""
    sentences: list[str] = []
    not_listed = len(check.addresses_not_in_the_applied_identities)
    if not_listed:
        sentences.append(
            f"The readings found {plural(not_listed, 'resource', 'resources')} that the unit's applied identities "
            "document does not list."
        )
    not_read = len(check.addresses_not_in_the_state)
    if not_read:
        sentences.append(
            f"The document lists {plural(not_read, 'resource', 'resources')} that the state no longer held when "
            "the readings were made."
        )
    return " ".join(sentences) or None


def drifted_addresses(check: RuntimeDriftCheck) -> tuple[tuple[str, list[str]], ...]:
    """Each list of addresses the drift check names, under a label, leaving out the empty ones."""
    compared = (
        ("Drift check: not in the applied identities document", check.addresses_not_in_the_applied_identities),
        ("Drift check: not in the state", check.addresses_not_in_the_state),
    )
    return (*differing_addresses(check), *((label, addresses) for label, addresses in compared if addresses))


def drift_summary(check: RuntimeDriftCheck) -> str:
    """What the pipeline says the readings found, in one short sentence. It says that there is more when it leaves out
    a difference that does not count as drift. ``record report`` says all of it."""
    read = plural(check.resources_read, "resource", "resources")
    others = bool(check.first_reading_only_differences or check.empty_tags_only_differences)
    if check.differences_count:
        found = changed_and_deleted(check.differences)
        if others:
            return f"The pipeline says the latest reading found {found}. The report lists more."
        return f"The pipeline says two readings found {found} of {read}."
    if others:
        return "The pipeline says the latest reading found no drift. The report lists other differences."
    return f"The pipeline says two readings found no difference in {read}."


def drift_line(change: IacRuntimeCheck, verification: VerificationReport) -> str:
    """The ``record verify`` line: the contract's result for the drift check, then what the pipeline claimed. The line
    stays short enough to be printed whole. ``record report`` gives the details."""
    result = verification.properties.check_after_deployment
    label = DRIFT_RESULT_LABELS.get((result.state, result.reason), STATE_LABELS[result.state])
    sentence = property_result_sentence(DRIFT_PROPERTY, result.state, result.reason)
    check = change.drift_check
    if check is None:
        return f"{label} — {sentence}"
    return f"{label} — {sentence} {drift_summary(check)} {NOT_THE_APPLIED_STATE}"
