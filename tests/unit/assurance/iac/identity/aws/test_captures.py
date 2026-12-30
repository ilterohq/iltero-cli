"""Two real AWS applies, read by the deployment reader and the AWS identity resolver.

Real AWS output holds ARNs and an account id, which the public-surface gate
keeps out of this repository. So these captures are kept outside it, and
these tests run only where ``ILTERO_AWS_CAPTURES`` names the folder that holds
them. Elsewhere they are skipped, like the tests that need the evaluator.

Stage 1 creates one resource of each type the resolver knows but RDS (kept in
its own pair under ``identity/rds_instance``).
Stage 2, applied over it, updates a tag, replaces the security group,
deletes the role, renames the key, and imports a bucket made by hand whose
tags differ, so the import also updates it.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from iltero_schemas.models.iac.resource_identities import IdentityRecord, PlanSource
from iltero_schemas.models.providers.aws import AwsResourceType

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.identity.aws.resolver import AwsResolver
from iltero.assurance.iac.identity.record import Removal
from iltero.assurance.iac.readings import DeploymentReading
from iltero.assurance.iac.unit_identity import unit_identity
from tests.plan_digests import tool_run_deployment, tool_run_plan_digest, tool_run_state

CAPTURES = os.environ.get("ILTERO_AWS_CAPTURES")
pytestmark = pytest.mark.skipif(not CAPTURES, reason="ILTERO_AWS_CAPTURES names no folder of real AWS captures")
# Every type the resolver knows, switched on here; which types ship switched on is decided elsewhere.
EVERY_TYPE: frozenset[AwsResourceType] = frozenset(
    {"s3_bucket", "rds_instance", "security_group", "iam_role", "kms_key"}
)


def _read(stage: str) -> tuple[DeploymentReading, IdentityRecord]:
    folder = Path(str(CAPTURES))
    plan = load_plan(folder / f"{stage}.plan.json")
    reading = tool_run_deployment(
        plan, load_apply_log(folder / f"{stage}.apply.ndjson"), load_state(folder / f"{stage}.state.json")
    )
    removal = Removal(
        plan=PlanSource(digest=tool_run_plan_digest(plan).value, digest_version=tool_run_plan_digest(plan).version),
        departures=reading.departures,
        apply=reading.apply,
    )
    state = load_state(folder / f"{stage}.state.json")
    record = unit_identity(
        unit="root",
        read_from="state_file",
        state=tool_run_state(state),
        removal=removal,
        resolvers={AwsResolver.name: AwsResolver(EVERY_TYPE)},
    )
    return reading, record


def test_a_real_aws_create_applies_every_change_and_binds_every_resource() -> None:
    reading, record = _read("stage1")
    assert {(c.address, c.action, c.outcome) for c in reading.apply.changes} == {
        ("aws_iam_role.app", "create", "applied"),
        ("aws_kms_key.data", "create", "applied"),
        ("aws_s3_bucket.logs", "create", "applied"),
        ("aws_security_group.web", "create", "applied"),
    }
    assert len(record.resolved) == 4 and record.unresolved == []


def test_a_real_aws_apply_of_every_kind_of_change_is_read_as_it_happened() -> None:
    reading, record = _read("stage2")
    changes = {c.address: c for c in reading.apply.changes}
    assert (changes["aws_iam_role.app"].action, changes["aws_iam_role.app"].outcome) == ("delete", "applied")
    assert changes["aws_kms_key.primary"].moved_from == "aws_kms_key.data"
    assert changes["aws_kms_key.primary"].outcome == "no_operation"
    imported = changes["aws_s3_bucket.imported"]
    assert (imported.action, imported.imported, imported.outcome) == ("update", True, "applied")
    replaced = changes["aws_security_group.web"]
    assert (replaced.action, sorted(replaced.completed), replaced.outcome) == (
        "replace",
        ["create", "delete"],
        "applied",
    )
    left = {(entry.iac.address, entry.removal) for entry in record.removed}
    assert left == {("aws_iam_role.app", "deleted"), ("aws_security_group.web", "deleted")}
