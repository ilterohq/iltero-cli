"""The plan a record checked, read back from the file its plan stage kept.

A later stage evaluates against the plan that was approved, not the one it
is handed now. The plan stage kept that plan, redacted, under the unit's
plan directory, named by the digest the record gives it; the later stage
reads that file back and checks its content still has that digest before
anything is cut from it. The record cites the file, so one that is missing or
changed is an integrity failure. The digests come from the record itself.
The record also names the IaC tool that wrote the plan, as the collector of
the plan it kept. A record that names no tool this build reads is an
integrity failure too.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical import CanonicalizationError, digest, digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero.assurance.adapters._io import load_json
from iltero.assurance.artifacts.writer import artifact_name
from iltero.assurance.car.change import iac_change
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.iac.context.plan import DIGEST_FIELDS, redacted_plan_ref
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.iac.tools import plan_tool_of
from iltero.assurance.run.layout import OutLayout
from iltero.core.exceptions import IntegrityError


@dataclass(frozen=True)
class RetainedPlan:
    """The checked plan as the record keeps it: the redacted tree, the digests the record names, and the tool."""

    tree: dict[str, Any]
    record: dict[str, Any]
    # The IaC tool that wrote the plan.
    iac_tool: IacTool
    # The tool's own plan, redacted, as the plan stage kept it.
    redacted_plan: Any

    @property
    def resources(self) -> list[dict[str, Any]]:
        """Every resource of the plan, in plan order."""
        resources: list[dict[str, Any]] = self.tree["resources"]
        return resources

    @property
    def resource_categories_digest(self) -> str:
        """The digest of the resource categories the record names."""
        digest_of_categories: str = self.record["resource_categories_digest"]
        return digest_of_categories

    def digests(self) -> dict[str, Any]:
        """The plan's four digests, as the record names them."""
        return {key: self.record[key] for key in DIGEST_FIELDS}


def retained_plan(layout: OutLayout, car: CAR) -> RetainedPlan:
    """The plan ``car`` checked, from the file its plan stage kept; a changed file is an integrity failure."""
    context_digest = iac_change(car).plan.context_digest
    path = layout.stage_dir(Stage.PLAN) / artifact_name(context_digest)
    name = layout.relative(path)
    if not path.is_file():
        raise IntegrityError(f"{name}: The plan this record checked is not here.")
    ref = redacted_plan_ref(car, record_tool(car).plan_collector)
    if ref is None:
        raise IntegrityError(f"{name}: The record names no redacted plan that its plan stage kept.")
    redacted = layout.out_dir / ref.path
    if not redacted.is_file() or digest(redacted.read_bytes()) != ref.digest:
        raise IntegrityError(f"{ref.path}: The plan stage kept this redacted plan, but it is not here, or has changed.")
    document = load_json(redacted, max_bytes=MAX_MEMBER_BYTES, markers_allowed=True).document
    return kept_plan(load_json(path, max_bytes=MAX_MEMBER_BYTES, markers_allowed=True).document, car, name, document)


def record_tool(car: CAR) -> IacTool:
    """The IaC tool the record names, held to a plan that tool collected."""
    return plan_tool_of(iac_change(car).plan.tool, (ref.collector.tool for ref in car.evidence_refs))


def kept_plan(tree: dict[str, Any], car: CAR, name: str, redacted_plan: Any) -> RetainedPlan:
    """``tree``, read from the file ``name``, as the plan ``car`` checked; any other plan is an integrity failure.

    ``redacted_plan`` is the tool's own plan the plan stage kept, redacted."""
    change = iac_change(car)
    try:
        same = digest_of(tree) == change.plan.context_digest
    except CanonicalizationError:
        same = False
    if not same:
        raise IntegrityError(f"{name}: This file is not the plan this record checked.")
    return RetainedPlan(tree, change.plan.model_dump(mode="json"), record_tool(car), redacted_plan)
