"""The change a record describes, read as the kind a command expects.

A record's change is the body of one activity, such as an infrastructure-as-code (IaC) change or an image build. Code
that reads a plan, a deployment or a drift check reads it from an IaC change. A record of another activity has none of
these, so the CLI refuses it as input to that code.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.change_types import EXTERNAL_IMAGE_SCAN, IAC_CHANGE, IAC_RUNTIME_CHECK, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero.assurance.run.explain import change_words
from iltero.core.exceptions import InvalidInputError


def iac_change(car: CAR) -> IacChange:
    """The record's IaC change. The CLI refuses a record of another activity."""
    if not isinstance(car.change, IacChange):
        raise InvalidInputError(
            f"This record is about {change_words(car.change.activity)}, not an infrastructure change."
        )
    return car.change


# How a ``record verify`` line starts when it is about another kind of change than the record's.
DOES_NOT_APPLY = "DOES NOT APPLY"


def not_shown(reads: str, activity: str) -> str:
    """What a ``record verify`` line says when it reads one kind of change, ``reads``, and the record is of another
    ``activity``. The text output of ``record verify`` leaves such a line out."""
    return f"{DOES_NOT_APPLY} — this line reads {reads}, and the record is about {change_words(activity)}"


def applies(claim_value: str) -> bool:
    """Whether a ``record verify`` line is about the record's own kind of change."""
    return not claim_value.startswith(DOES_NOT_APPLY)


def not_shown_for(car: CAR) -> str | None:
    """What a ``record verify`` line about a deployment says for a record of another activity; ``None`` for an IaC
    change, whose line the caller writes."""
    if isinstance(car.change, IacChange):
        return None
    return not_shown("an infrastructure change", car.change.activity)


@dataclass(frozen=True)
class UnitContent:
    """What a unit's record checked, as the run's files name it."""

    # The digest the run file lists the unit with: its plan's, or its image's.
    digest: str
    # What ``unit.json`` says about it, under the name of what it is.
    unit_entry: dict[str, Any]


def _plan_content(document: dict[str, Any]) -> UnitContent:
    plan = document["change"]["plan"]
    return UnitContent(plan["digest"], {"plan": {"digest": plan["digest"], "artifact_digest": plan["artifact_digest"]}})


def _image_content(document: dict[str, Any]) -> UnitContent:
    image = document["change"]["image"]
    return UnitContent(image["digest"], {"image": {"repository": image["repository"], "digest": image["digest"]}})


def _reading_content(document: dict[str, Any]) -> UnitContent:
    """A runtime check checked the reading its runtime stage kept, and the applied identities documents it was
    resolved against, which the record's change names."""
    reading = document["stages"][Stage.RUNTIME.value]["redaction"]["input"]["digest"]
    identities = sorted(entry["digest"] for entry in document["change"]["applied_identities"])
    return UnitContent(reading, {"reading": {"digest": reading, "identities_digests": identities}})


# How to read what a record of each activity checked, from the record.
CONTENT_OF: Final[dict[str, Callable[[dict[str, Any]], UnitContent]]] = {
    IAC_CHANGE.name: _plan_content,
    IAC_RUNTIME_CHECK.name: _reading_content,
    IMAGE_BUILD.name: _image_content,
    IMAGE_DEPLOY.name: _image_content,
    EXTERNAL_IMAGE_SCAN.name: _image_content,
}


def checked_content_of(document: dict[str, Any]) -> UnitContent:
    """What a record checked: the plan of an IaC change, the image of a build or a deployment, or the reading of a
    runtime check."""
    # Every activity the contract names has an entry; a named test holds the two lists together.
    return CONTENT_OF[document["change"]["activity"]](document)
