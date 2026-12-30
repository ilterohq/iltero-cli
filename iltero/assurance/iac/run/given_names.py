"""Refuse a run whose own names the redaction policy would hide.

Every evaluation input carries the source, the scope and the unit's name as the pipeline gave them. A reader of the
record applies the policy to each input again. So a branch named like an access token would make the next stage refuse
the record. The plan stage refuses it first, before it writes anything.
"""

from __future__ import annotations

from iltero_schemas.redaction.common.paths import dotted
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.redaction.iac.evaluation_inputs import evaluation_input_redaction_problems
from pydantic import BaseModel

from iltero.core.exceptions import InvalidInputError


def refuse_names_the_policy_hides(policy: RedactionPolicy, *, source: BaseModel, scope: BaseModel, unit: str) -> None:
    """Raise ``InvalidInputError`` (exit 5) when the policy would hide one of them. The message names the field, never
    its value."""
    given = {
        "source": source.model_dump(mode="json", by_alias=True),
        "organization_scope": scope.model_dump(mode="json", by_alias=True),
        "unit": unit,
    }
    problems = evaluation_input_redaction_problems(policy.document(), given).problems
    if problems:
        raise InvalidInputError(
            f"{dotted(tuple(problems[0].path))}: The value looks like a credential, so the record cannot carry it. "
            "Rename it, or remove the credential from it."
        )
