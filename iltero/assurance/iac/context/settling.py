"""The input of a check the plan stage postponed, as the post-verify stage evaluates it again.

It is the plan's resource as the plan stage saw it, with its values after the
apply taken from the state after the apply. Those values are redacted here,
before any check reads them.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.models.iac.deployment import Deployment
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, Rule, contract_context
from iltero.assurance.context.subjects import resource_identity, subject_block, subject_ref
from iltero.assurance.iac.context.plan import PlanEntry, resource_block
from iltero.assurance.iac.readings import ValuesAfterApply
from iltero.assurance.redaction.refusing import redact_or_refuse

# What the stage's report of redacted values after the apply names as its input.
POST_APPLY_RESOURCES = "post_apply_resources"


def redacted_values(reading: ValuesAfterApply, policy: RedactionPolicy) -> tuple[dict[str, Any], dict[str, Any]]:
    """The values after the apply with what the policy and the tool's marks hide replaced, and the report."""
    anchors = [(address,) for address in sorted(reading.resources)]
    done = redact_or_refuse(
        reading.resources,
        reading.marks,
        policy,
        subject=POST_APPLY_RESOURCES,
        what="the values after the apply",
        anchors=anchors,
        known_sensitive=reading.state.sensitive_values,
        names=(),
        shown_settings=reading.shown_settings,
    )
    return done.tree, done.report.as_dict()


def settling_context(
    assertion: Rule,
    entry: PlanEntry,
    values: dict[str, Any],
    *,
    activity: ActivityName,
    envelope: PlanEnvelope,
    deployment: Deployment,
) -> RedactedContext:
    """The input of one settling check: the plan's resource, with its values after the apply as the state holds them."""
    identities = [resource_identity(envelope.facts.iac_tool.subject_scheme, entry.id, unit=envelope.unit)]
    ref = subject_ref(TargetKind.RESOURCE, identities)
    resource = resource_block(envelope.facts, entry)
    resource["after"] = values[entry.id]
    resource["tool_data"] = envelope.facts.iac_tool.resource_data_after_deployment(resource["tool_data"])
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": envelope.run.id,
            "activity": activity,
            "stage": Stage.POST_VERIFY.value,
            "timestamp": envelope.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **{part: envelope.common[part] for part in ("organization_scope", "reference_time", "source", "plan")},
        "subject": subject_block(ref, identities),
        "resource": resource,
        "deployment": deployment.model_dump(mode="json", by_alias=True),
    }
    return contract_context(ref, document, assertion.id, entry.id)
