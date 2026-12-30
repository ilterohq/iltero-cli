"""What a reader is told when a record names a policy evaluator other than the one this CLI carries."""

from __future__ import annotations

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import OpaEvaluator
from iltero_schemas.opa import OPA_RELEASE_PIN

# What a reader is told when the record names an evaluator other than the one this CLI carries. One sentence is for
# another release, one is for another program file of the same release, and the last says how to run the checks again.
OTHER_RELEASE_NAMED = (
    "The record says Open Policy Agent {recorded} evaluated some or all of its checks. This CLI carries release "
    "{carried}, which can give another result."
)
OTHER_PROGRAM_FILE_NAMED = (
    "The record names Open Policy Agent {carried}, the release this CLI carries, but not the program file this CLI "
    "expects for that release and platform."
)
REPLAY_WITH_THE_CARRIED_EVALUATOR = (
    "To run the checks again with the evaluator this CLI carries, use "
    "`iltero record replay --allow-different-evaluator`."
)


def other_evaluator_named(car: CAR) -> str:
    """The note for a record that names an evaluator other than the pinned one: what differs, and how to replay it."""
    evaluators = (event.provenance.evaluator for event in car.events_if_listed)
    recorded = {evaluator.version for evaluator in evaluators if isinstance(evaluator, OpaEvaluator)}
    carried = OPA_RELEASE_PIN.version
    others = sorted(recorded - {carried})
    differs = (
        OTHER_RELEASE_NAMED.format(recorded=", ".join(others), carried=carried)
        if others
        else OTHER_PROGRAM_FILE_NAMED.format(carried=carried)
    )
    return f"{differs} {REPLAY_WITH_THE_CARRIED_EVALUATOR}"
