"""The evaluator release the installed contract pins for one platform, with every field checked.

A pipeline downloads the evaluator itself and checks it against this pin before it installs the CLI's tools. The
CLI checks the installed contract against its own file list first, and checks each field's shape before anyone
reads it, so a line built from the pin can never carry anything but the three fields.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from iltero_schemas.opa import OPA_RELEASE_PIN

from iltero.assurance.contract import contract_identity
from iltero.assurance.evaluation.opa_binary import host_platform
from iltero.core.exceptions import EvaluatorError, IntegrityError, UsageError

# The shape of each field of a pin, by the field's name: a release tag such as v1.20.2, an asset file name that starts
# with a letter or digit and never holds "..", and a SHA-256 digest as 64 lowercase hex digits.
FIELD_SHAPES: Final = {
    "release_tag": re.compile(r"v\d+\.\d+\.\d+"),
    "asset": re.compile(r"(?!.*\.\.)[a-z0-9][a-z0-9_.-]*"),
    "sha256": re.compile(r"[0-9a-f]{64}"),
}


@dataclass(frozen=True)
class EvaluatorPin:
    """The pinned evaluator release for one platform."""

    platform: str
    release_tag: str
    asset: str
    sha256: str


def evaluator_pin(platform: str | None) -> EvaluatorPin:
    """The pin for ``platform``, or for this machine when it is ``None``.

    Raises ``UsageError`` for a platform the pin does not name, ``IntegrityError`` when the installed contract
    differs from its own file list or a field of the pin has the wrong shape, and ``EvaluatorError`` when the
    contract has no installed metadata to check.
    """
    contract_identity()
    named = ", ".join(sorted(OPA_RELEASE_PIN.binaries))
    if platform is None:
        try:
            platform = host_platform()
        except EvaluatorError as exc:
            raise UsageError(f"{exc.message} Pass --platform with one of: {named}.") from None
    if platform not in OPA_RELEASE_PIN.binaries:
        raise UsageError(f"The evaluator pin does not name the platform {platform!r}. It names: {named}.")
    binary = OPA_RELEASE_PIN.binaries[platform]
    pin = EvaluatorPin(platform, OPA_RELEASE_PIN.release_tag, binary.asset, binary.sha256)
    for field, shape in FIELD_SHAPES.items():
        if not shape.fullmatch(getattr(pin, field)):
            raise IntegrityError(
                f"The {field.replace('_', ' ')} of the evaluator pin for {platform} does not have the expected form."
            )
    return pin
