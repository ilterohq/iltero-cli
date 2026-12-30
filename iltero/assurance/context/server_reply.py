"""The parts only the server holds, redacted before any evaluation input carries them.

The parts are approvals, earlier evaluations and whether the change's commits were reviewed. They pass
through the redaction policy like every other input.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.stages import REDACTED_INPUT_KIND
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names
from iltero_schemas.redaction.common.paths import dotted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.assurance.server_reply import StageReply
from iltero.core.exceptions import InvalidInputError

# What the redaction report names as the thing it checked.
GIVEN_PARTS_SUBJECT = REDACTED_INPUT_KIND[Stage.PRE_DEPLOY]


def redacted_reply(
    reply: StageReply, policy: RedactionPolicy, *, apply_job: bool
) -> tuple[dict[str, Any], RedactionReport]:
    """The parts of the reply as every input of the stage holds them, after redaction, with redaction's report on them.

    With ``apply_job``, the parts also include the details of the job that applies the change and their timing.
    Only an infrastructure change's input carries them.

    Every part is one of the contract's items, so a value redaction hides would leave an item the contract refuses.
    The CLI then stops and names where the value is, rather than check the change against a reply it had to change.
    """
    parts = reply.parts(apply_job=apply_job)
    redacted = redact_or_refuse(
        parts,
        (),
        policy,
        subject=GIVEN_PARTS_SUBJECT,
        what="the server's reply",
        anchors=(),
        known_sensitive=(),
        names=(),
        git_names=evaluation_input_git_names(parts),
    )
    hidden = [dotted(tuple(entry["path"])) for entry in redacted.report.redacted]
    if hidden:
        raise InvalidInputError(
            f"The server's reply holds a value that looks like a secret at {', '.join(hidden)}. "
            "The CLI hides such values, so it cannot check the change against this reply."
        )
    return redacted.tree, redacted.report
