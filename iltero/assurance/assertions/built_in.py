"""The built-in checks, as the installed contract ships them.

Each activity evaluates some checks whatever the project's assertions are, each at its own stage. An infrastructure
change evaluates six checks of the job that applies it at every pre-deploy stage. They check the plan's age, the order
of that job's approvals, the saved plan file the job received, the plan the job reports it rendered from that file,
that the checked plan is the one the run is held to, and that the job's re-plan acts on the same resources in the same
way. It evaluates the binding check at every post-deploy stage: the
plan applied is the plan the plan stage checked. It evaluates the drift check at every post-verify stage: no resource
differs from what the apply left in the later of the two readings taken after it. A resource that differed only in the
first reading is reported apart, not as drifted. An image build evaluates, at its plan stage, the check that the image
was built from the run's commit. A project may keep an unchanged copy of any of them. Any change to one is refused, so a
built-in check can never be changed under its own name.
"""

from __future__ import annotations

from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Final

from iltero_schemas.assertions import BUILT_INS, SHIPPED_DOCUMENTS
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.assertions.loader import LoadedAssertion, load_bytes
from iltero.core.exceptions import EvaluatorError

# Where the contract ships each built-in check, by its id.
DOCUMENTS: Final[dict[str, Traversable]] = {assertion_id: SHIPPED_DOCUMENTS[assertion_id] for assertion_id in BUILT_INS}
# The stage of each built-in check, by its id, as the activities that evaluate it say.
STAGE_OF: Final[dict[str, Stage]] = {
    assertion_id: stage
    for activity in ACTIVITIES.values()
    for stage, assertion_ids in activity.always_evaluated.items()
    for assertion_id in assertion_ids
}


def built_in(assertion_id: str) -> LoadedAssertion:
    """The built-in check ``assertion_id`` as the installed contract ships it, named by where the package keeps it."""
    path = DOCUMENTS[assertion_id]
    loaded = load_bytes(Path("iltero_schemas") / "assertions" / path.name, path.read_bytes())
    if isinstance(loaded, list):
        raise EvaluatorError(
            f"The CLI cannot read {assertion_id} from the installed iltero-schemas package: {loaded[0]}"
        )
    return loaded


def shipped_check_digest(assertion_id: str) -> str:
    """The document digest of the built-in check ``assertion_id``, as the installed contract ships it."""
    return built_in(assertion_id).document_digest
