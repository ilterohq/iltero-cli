"""Stand-in identifiers and changes for the identity tests.

The identifiers are built from parts, so no tracked line holds one.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.iac.deployment import AppliedChange, Apply, StateSource
from iltero_schemas.models.iac.resource_identities import PlanSource
from iltero_schemas.models.iac.tools.terraform import TerraformIdentityData

from iltero.assurance.iac.identity.candidates import IdentityCandidates, Withheld

# AWS's own Terraform provider, by its full source address.
AWS_PROVIDER = "registry.terraform.io/hashicorp/aws"
ACCOUNT = "0" * 11 + "1"
REGION = "eu-west-1"
STATE = StateSource(digest="sha256:" + "5" * 64, digest_version="redacted-1", tool="terraform", tool_version="1.14.0")
PLAN = PlanSource(digest="sha256:" + "6" * 64, digest_version="redacted-1")
# An apply that ran no operation and lost nothing: the apply a removal is read with when its own details do not matter.
QUIET_APPLY = Apply.model_validate(
    {
        "source": {"digest": "sha256:" + "7" * 64, "tool": "terraform", "tool_version": "1.14.0"},
        "state": STATE.model_dump(mode="json"),
        "outcomes_from": "apply_log",
        "changes": [],
        "timing": None,
        "tool_data": {
            "tool": "terraform",
            "summary": {"added": 0, "changed": 0, "imported": 0, "removed": 0},
            "errors_reported": 0,
            "log_lines": {"other_output_lines": 0, "damaged_messages": 0, "interrupted_operations": 0},
            "deposed": [],
        },
    }
)


def arn(service: str, region: str, account: str, resource: str) -> str:
    return ":".join(("arn", "aws", service, region, account, resource))


BUCKET = arn("s3", "", "", "logs-bucket")
OTHER_BUCKET = arn("s3", "", "", "logs-bucket-2")
DATABASE = arn("rds", REGION, ACCOUNT, "db:payments")


def bucket(value: str | None = BUCKET, *, withheld: Withheld | None = None) -> IdentityCandidates:
    return IdentityCandidates(AWS_PROVIDER, "aws", "s3_bucket", value, withheld)


def applied_change(address: str, action: str, required: list[str], outcome: str) -> AppliedChange:
    """A change whose completed operations follow from its outcome: all when applied, none otherwise."""
    completed = required if outcome == "applied" else []
    fields: dict[str, Any] = {"address": address, "action": action, "required": required, "outcome": outcome}
    return AppliedChange.model_validate(
        {**fields, "outcome_from": "apply_log", "completed": completed, "moved_from": None, "imported": False}
    )


def no_deposed(*, after_apply: bool) -> TerraformIdentityData:
    """Terraform's part of an identity record with no deposed objects. It counts destroyed ones only after an apply."""
    return TerraformIdentityData(tool="terraform", deposed_deleted=0 if after_apply else None, deposed_remaining=0)
