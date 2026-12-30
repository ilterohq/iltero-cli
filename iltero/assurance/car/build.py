"""Assemble the record of one unit: the Change Assurance Record, partial until every stage has run.

A Change Assurance Record (CAR) records technical and process assurance facts
about one change. A record says what was checked and how it came out; it never
establishes compliance with a framework.

A record does not vouch for itself: it names neither its own trust level nor
who wrote it. Every file it refers to is named with its digest, and anyone who
can edit the file can recompute them. What it
holds is what the run knows: the run and the unit, the change and the plan
it evaluated, every event, the coverage the events are read against, the
verdict and the exit code it produced, and the register of evidence the
run retained. ``complete`` turns true once every expected stage has reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import record_uuid
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.car import KIND as CAR_KIND
from iltero_schemas.models.common.coverage import StageOutcome
from iltero_schemas.models.common.record_coverage import combine_in_order, record_evidence_status
from iltero_schemas.models.common.register_order import in_register_order
from iltero_schemas.redaction.common.policy import RedactionPolicy
from pydantic import ValidationError

from iltero.assurance.car.read_back import first_difference
from iltero.assurance.context.not_reported import reported
from iltero.assurance.iac.context.plan import PlanFacts
from iltero.assurance.run.explain import stage_word
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, contract_problems

# What makes two register lines one file; when and by whom it was collected does not.
_SAME_FILE = ("digest", "size_bytes", "media_type")
# The part of a stage record that the record's top level combines.
_OUTCOME_KEYS = ("coverage", "verdict", "evidence_status")


@dataclass(frozen=True)
class EvidenceEntry:
    """One line of the evidence register: a file the run retained, named by its digest."""

    ref_id: str
    media_type: str
    digest: str
    size_bytes: int
    path: str
    collected_at: str
    collector: dict[str, str]
    # Where the file came from (a tool's output: its name and digest) and how it was canonicalized, when it was.
    # The given file, by its name and its digest in the form the run names it by (``None`` when it names none).
    source: dict[str, str | None] | None = None
    canonicalization: str | None = None
    # The redaction policy the file was redacted under; ``None`` for a file no redaction touched.
    redaction_policy: dict[str, str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "media_type": self.media_type,
            "digest": self.digest,
            "size_bytes": self.size_bytes,
            "path": self.path,
            "collected_at": self.collected_at,
            "collector": self.collector,
            "source": self.source,
            "canonicalization": self.canonicalization,
            "redaction_policy": self.redaction_policy,
        }


def plan_block(facts: PlanFacts) -> dict[str, Any]:
    tree = facts.tree
    return {
        **facts.digests(),
        "artifact_file_name": facts.artifact_file_name,
        "context_digest": facts.context_digest,
        "tool": facts.iac_tool.name,
        "format_version": tree["format_version"],
        "tool_version": reported(tree["tool_version"]),
        "complete": reported(tree["complete"]),
        "applyable": reported(tree["applyable"]),
        "resource_categories_digest": facts.resource_categories_digest,
    }


def iac_change_body(facts: PlanFacts, unit: str, environment: str | None) -> dict[str, Any]:
    """The ``change`` of an IaC change's record as its plan stage starts it: the plan, nothing deployed yet."""
    return {
        "activity": IAC_CHANGE.name,
        # The change is the unit's plan in its environment, so its digest is known from the plan stage on.
        "digest": facts.digest.change_digest(unit, environment),
        "plan": plan_block(facts),
        # The plan stage has no deployment and binds no identity; the post-deploy stage fills both.
        "deployment": None,
        "identity": None,
        "drift_check": None,
        # The pre-deploy stage of a run that applies in a later job names the re-plan check.
        "replan_check": None,
    }


def start_record(
    *,
    run: dict[str, Any],
    unit: str,
    subject: dict[str, Any],
    change: dict[str, Any],
    redaction_policy: RedactionPolicy,
) -> dict[str, Any]:
    """The unit's record before any stage has reported; ``run`` is the run record it belongs to.

    ``change`` is what the record is about, as its first stage describes it.
    ``redaction_policy`` is the policy every stage of the record redacts with. The record writes it out in full, so
    a reader can rebuild the digest each stage names.

    It is not a record yet: ``add_stage`` gives it its first stage and the
    top level that stage gives it.
    """
    run_identity = run["run"]
    return {
        "apiVersion": API_VERSION,
        "kind": CAR_KIND,
        # A record's id is derived from the run and the unit, never random.
        "metadata": {
            "uuid": record_uuid(run_identity["id"], unit),
        },
        # Who opened the run: the server, or this CLI in a local run.
        "run": {"id": run_identity["id"], "opened_by": run_identity["opened_by"]},
        "unit": unit,
        "subject": subject,
        "change": change,
        # The units file the project declared when the run started, as the run recorded it; ``None`` without one.
        "units_file": run["units_file"],
        "stages": {},
        "events": [],
        "all_expected_stages_reported": False,
        "expected_stages": list(run["expected_stages"]),
        "out_of_scope": [dict(item) for item in run["out_of_scope"]],
        "evidence_refs": [],
        "redaction_policy": redaction_policy.document().model_dump(mode="json"),
    }


def _with_top_level(document: dict[str, Any]) -> dict[str, Any]:
    """The record's coverage, verdict and status: its stages combined by the contract's one rule."""
    outcomes = {
        name: StageOutcome.model_validate({key: record[key] for key in _OUTCOME_KEYS})
        for name, record in document["stages"].items()
    }
    stages = combine_in_order(document["expected_stages"], outcomes)
    # A check the plan stage postponed stays open until post-verify settles it. The contract's rule
    # (``open_postponed_checks``) is read here from the document being built.
    plan = document["stages"].get(Stage.PLAN.value)
    settled = plan is None or Stage.POST_VERIFY.value in document["stages"]
    open_checks = 0 if settled else len(plan["postponed_checks"] or ())
    # The record's evidence lists every reason of its stages, and the reasons only a record has.
    status = record_evidence_status(
        stages.evidence_status, document["expected_stages"], set(document["stages"]), open_checks
    )
    combined = stages.model_copy(update={"evidence_status": status}).model_dump(mode="json")
    # True exactly when every stage the record expects has reported; the contract checks it both ways.
    reported_all = set(document["stages"]) == set(document["expected_stages"])
    return {**document, **{key: combined[key] for key in _OUTCOME_KEYS}, "all_expected_stages_reported": reported_all}


def _merged(register: list[dict[str, Any]], evidence: list[EvidenceEntry]) -> list[dict[str, Any]]:
    """The register with the stage's files added.

    A file two stages both keep (a report named by its own digest) is
    registered once, as it was first collected. A different file at a path
    the record already cites means that file changed under the record.
    """
    by_path = {entry["path"]: entry for entry in register}
    for entry in (item.as_dict() for item in evidence):
        known = by_path.setdefault(entry["path"], entry)
        if any(known[key] != entry[key] for key in _SAME_FILE):
            raise IntegrityError(f"{entry['path']}: The record already lists this path for another file.")
    # The register lists its entries in order of their paths, then of their names.
    return in_register_order(by_path.values(), lambda entry: (entry["path"], entry["ref_id"]))


def with_change(document: dict[str, Any], **parts: Any) -> dict[str, Any]:
    """The unit's record with ``parts`` set in its change, such as the deployment a later stage observed."""
    return {**document, "change": {**document["change"], **parts}}


def add_stage(
    document: dict[str, Any],
    *,
    stage: Stage,
    stage_record: dict[str, Any],
    events: list[dict[str, Any]] | None,
    evidence: list[EvidenceEntry],
) -> dict[str, Any]:
    """The record with ``stage`` added: its record, its events, its files, and the top level recomputed.

    Each stage keeps its own coverage and verdict in ``stages``, with what ran
    it, under which limits, what it hid and the events file it wrote. The top
    level, where a reader looks first, is the stages combined, so a reader
    can recompute it. A stage is added once.
    """
    name = stage.value
    order = document["expected_stages"]
    if name in document["stages"]:
        raise InvalidInputError(f"The record already has its {stage_word(name)} stage. Give a new folder with --out.")
    if name not in order:
        raise InvalidInputError(f"The record does not expect a {stage_word(name)} stage.")
    if events is None:
        # A runtime check keeps its evaluations in files beside the record, so the stage and the record list no event.
        if stage_record["stage"] != name or stage_record["events"] is not None:
            raise InvalidInputError(f"the {stage_word(name)} stage record names events, and it carries none")
        listed: list[dict[str, Any]] | None = None
    else:
        if stage_record["stage"] != name or any(event["evaluation"]["stage"] != name for event in events):
            raise InvalidInputError(
                f"the {stage_word(name)} stage record and its events are not all of the {stage_word(name)} stage"
            )
        if stage_record["events"]["count"] != len(events):
            raise InvalidInputError(f"the {name} stage record counts another number of events than it carries")
        # Grouped by stage, in the order the record expects them, whatever order they were added in. Each stage's
        # own events are already in the contract's order, and the sort keeps it.
        listed = sorted([*document["events"], *events], key=lambda e: order.index(e["evaluation"]["stage"]))
    stages = {**document["stages"], name: stage_record}
    return _with_top_level(
        {
            **document,
            "stages": stages,
            "events": listed,
            "evidence_refs": _merged(document["evidence_refs"], evidence),
        }
    )


def checked_record(document: dict[str, Any], path: Path) -> dict[str, Any]:
    """Return the record if the contract accepts it. The CLI never writes a record it could not read back.

    ``path`` is where the record is about to be written. It is named in the error.
    """
    try:
        car = CAR.model_validate(document)
    except ValidationError as exc:
        raise EvaluatorError(
            f"{path}: The record would not meet the contract, so the CLI did not write it. "
            f"{contract_problems(exc).rstrip('.')}."
        ) from None
    if first_difference(car, document) is not None:
        raise EvaluatorError(
            f"{path}: The record to write differs from the standard form of a record, so the CLI did not write it."
        )
    return document
