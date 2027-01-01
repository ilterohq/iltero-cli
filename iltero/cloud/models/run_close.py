"""The server's answer to closing a run, and the limits that bound it.

These are the server's messages, and the CLI keeps this copy of them. The record carries none of them.
"""

from __future__ import annotations

from collections.abc import Sequence
from itertools import pairwise
from typing import Annotated, Any, Final, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import (
    RUN_STAGES,
    AssertionRef,
    Digest,
    EnvironmentKey,
    Identifier,
    ReasonCode,
    RunStage,
    Timestamp,
    Uuid,
)
from iltero_schemas.models.common.run_statement_gaps import MAX_UPLOADS_REFUSED_OR_NOT_CHECKED, RecordNotCheckedReason
from iltero_schemas.models.common.units_file import MAX_UNITS
from pydantic import ConfigDict, Discriminator, Field, RootModel, Tag, model_validator

from iltero.cloud.models.run_settings import ApplicationKey, check_names_what_a_run_is_for

# The most units a run answers for, and so the most a close answer lists. A run holds one set of units: those its run
# tokens, records, check results, identity documents and replies named, and those its units file declared. The server
# caps that set at the most a units file can declare.
MAX_UNITS_IN_A_RUN: Final = MAX_UNITS
# The server's bound on the documents one unit can owe, over every kind of run. It counts the stage records too, and a
# build's image index.
MAX_DOCUMENTS_PER_UNIT: Final = 6
# The most not-evaluated assertions a close answer lists. It gives the full count, and the server keeps them all.
MAX_LISTED_NOT_EVALUATED: Final = 1000
# The largest close answer. With every list and field at its longest, and unit names of escaped four-byte
# characters, the answer takes about 9 MiB.
CLOSE_ANSWER_CAP: Final = 12 * 1024 * 1024

# Why an assertion a run required has no answer when the run ends. A stage that accepted no record is not among them.
# The close answer lists it once, as a stage gap.
NotEvaluatedReason = Literal["stage_not_run", "results_not_evaluated", "scanner_not_run"]
# A document a stage sends beside its record. A stage whose record was never accepted is a stage gap instead.
DocumentBesideTheRecord = Literal["resource_identities", "image_index", "unresolved_resources"]


class NotEvaluatedAssertion(StrictModel):
    """An assertion a unit of the run owed at one stage, with no accepted result there when the run closed."""

    # The unit that owed it. ``None`` only in a run that never named a unit, which owes each assertion once per stage.
    unit: Identifier | None
    assertion: AssertionRef
    stage: RunStage
    # stage_not_run: the run never reached that stage. results_not_evaluated: it did, and every accepted result
    # was not evaluated. scanner_not_run: it did, and the stage's record holds no result of the check.
    reason: NotEvaluatedReason
    # The record the server kept for this check, so it can be found later.
    event_id: Uuid


class MissingDocument(StrictModel):
    """A document a unit owed for a stage the run reached, of which the server accepted no copy."""

    # The unit that owed it. ``None`` only in a run that never named a unit, which owes each document once.
    unit: Identifier | None
    stage: RunStage
    document: DocumentBesideTheRecord
    # ``refused``: the pipeline sent it, and the server refused every copy. ``not_received``: the server
    # kept no copy it could tie to the unit and the stage. That does not show that nothing was sent.
    reason: Literal["not_received", "refused"]


class RefusedAtStage(StrictModel):
    """A record or an upload the server refused, as the run's statement names it: the digest of its content and the
    reason code the server gave."""

    digest: Digest
    reason: ReasonCode


class NotCheckedAtStage(StrictModel):
    """A record the server received and could not check."""

    digest: Digest
    reason: RecordNotCheckedReason


class StageGap(StrictModel):
    """A stage of a unit that accepted no record when the run closed. When all three lists are empty, no record of the
    stage arrived, or the unit never reached the stage.

    In a run that holds units, a gap with no unit is not a stage gap. It lists once the refusals and records not checked
    of its stage that name no unit, which belong to every unit's gap of that stage. It appears only when its stage has
    a gap of a unit, at most once per stage, and the answer does not count it in ``stage_gaps_count``."""

    # ``None`` in a run that never named a unit, and in a run that holds units for the gap of the entries that name no
    # unit.
    unit: Identifier | None
    stage: RunStage
    # Each list is sorted by digest, with no digest twice.
    refused_records: Annotated[list[RefusedAtStage], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]
    refused_uploads: Annotated[list[RefusedAtStage], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]
    records_not_checked: Annotated[list[NotCheckedAtStage], Field(max_length=MAX_UPLOADS_REFUSED_OR_NOT_CHECKED)]

    @model_validator(mode="after")
    def _each_list_is_sorted_by_digest(self) -> StageGap:
        for name, entries in (
            ("refused_records", self.refused_records),
            ("refused_uploads", self.refused_uploads),
            ("records_not_checked", self.records_not_checked),
        ):
            if not _strictly_ordered([(entry.digest,) for entry in entries]):
                raise ValueError(f"{name} is sorted by digest, with no digest twice")
        return self


class UploadBudgetExceeded(StrictModel):
    """The upload that passed the run's upload budget. The server refused every later upload of the run without
    listing it."""

    stage: RunStage
    # The unit the upload's token named, or ``None`` when it named none.
    unit: Identifier | None
    received_at: Timestamp


class UnitClosure(StrictModel):
    """What one unit owed and never got when the run closed. It counts the assertions, once for each stage where one is
    missing, the documents, and the stages that accepted no record."""

    # The unit. ``None`` only in a run that never named a unit.
    unit: Identifier | None
    not_evaluated_count: Annotated[int, Field(ge=0)]
    missing_documents_count: Annotated[int, Field(ge=0)]
    stage_gaps_count: Annotated[int, Field(ge=0)]


class RunCloseResponse(StrictModel):
    """The server's answer to closing a run: what each unit owed and never got.

    It counts, for each unit and stage, the assertions owed with no accepted result. It counts, for each unit, the
    documents owed and never accepted, and the stages that accepted no record.
    It lists every missing document and every stage gap, and the first of the assertions. The server keeps the full
    list.
    """

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunClosure"]
    run_id: Uuid
    # What the closed run was for. A run of a stack names its stack and environment, a build run its application, and
    # an image deploy run its application and environment. The other fields are null.
    stack_id: Uuid | None
    environment_key: EnvironmentKey | None
    application_key: ApplicationKey | None
    status: Literal["closed"]
    closed_at: Timestamp
    # All of them, counted per unit and stage. An assertion missing at two stages counts once at each.
    not_evaluated_count: Annotated[int, Field(ge=0)]
    # The first of them, sorted by unit, assertion id and stage, in code-point order.
    not_evaluated: Annotated[list[NotEvaluatedAssertion], Field(max_length=MAX_LISTED_NOT_EVALUATED)]
    missing_documents_count: Annotated[int, Field(ge=0)]
    # Every one, sorted by unit, stage and document, in code-point order.
    missing_documents: Annotated[list[MissingDocument], Field(max_length=MAX_DOCUMENTS_PER_UNIT * MAX_UNITS_IN_A_RUN)]
    # How many stages of the run's units accepted no record.
    stage_gaps_count: Annotated[int, Field(ge=0)]
    # Every one, sorted by unit (none first), then by stage in the order of the run's lifecycle.
    stage_gaps: Annotated[list[StageGap], Field(max_length=MAX_UNITS_IN_A_RUN * len(RUN_STAGES))]
    # The upload that passed the run's upload budget, or ``None``. When it is set, the refusals listed in ``stage_gaps``
    # may not be all the server made.
    upload_budget_exceeded: UploadBudgetExceeded | None
    # Each unit once, sorted in code-point order. A run that never named a unit has one entry, for no unit.
    units: Annotated[list[UnitClosure], Field(min_length=1, max_length=MAX_UNITS_IN_A_RUN)]

    @model_validator(mode="after")
    def _names_what_it_was_for(self) -> RunCloseResponse:
        check_names_what_a_run_is_for(self.stack_id, self.environment_key, self.application_key)
        return self

    @model_validator(mode="after")
    def _the_counts_match_the_lists_and_each_list_is_in_order(self) -> RunCloseResponse:
        if len(self.not_evaluated) != min(self.not_evaluated_count, MAX_LISTED_NOT_EVALUATED):
            raise ValueError("not_evaluated lists the first not_evaluated_count assertions, up to its limit")
        if self.missing_documents_count != len(self.missing_documents):
            raise ValueError("missing_documents_count counts the missing_documents list")
        checks = [(check.unit or "", check.assertion.id, check.stage) for check in self.not_evaluated]
        if not _strictly_ordered(checks):
            raise ValueError(
                "not_evaluated is sorted by unit, assertion id and stage, with no assertion twice for a unit and stage"
            )
        documents = [(item.unit or "", item.stage, item.document) for item in self.missing_documents]
        if not _strictly_ordered(documents):
            raise ValueError("missing_documents is sorted by unit, stage and document, with no document twice")
        records = [check.event_id for check in self.not_evaluated]
        if len(set(records)) != len(records):
            raise ValueError("each assertion in not_evaluated names its own stored record")
        if not _strictly_ordered([(unit.unit or "",) for unit in self.units]):
            raise ValueError("units is sorted by unit, with no unit twice")
        if sum(unit.not_evaluated_count for unit in self.units) != self.not_evaluated_count:
            raise ValueError("the units' not_evaluated_count add up to the run's")
        if sum(unit.missing_documents_count for unit in self.units) != self.missing_documents_count:
            raise ValueError("the units' missing_documents_count add up to the run's")
        return self

    @model_validator(mode="after")
    def _the_stage_gaps_add_up_and_are_in_order(self) -> RunCloseResponse:
        # In a run that holds units, a gap with no unit lists only entries that name no unit and is not counted. In a
        # run that holds none, every gap has no unit and each is counted.
        holds_units = any(unit.unit is not None for unit in self.units)
        counted = [gap for gap in self.stage_gaps if gap.unit is not None or not holds_units]
        if self.stage_gaps_count != len(counted):
            raise ValueError("stage_gaps_count counts the stage_gaps of the run's units")
        if sum(unit.stage_gaps_count for unit in self.units) != self.stage_gaps_count:
            raise ValueError("the units' stage_gaps_count add up to the run's")
        positions = [(gap.unit or "", f"{RUN_STAGES.index(gap.stage):02}") for gap in self.stage_gaps]
        if not _strictly_ordered(positions):
            raise ValueError(
                "stage_gaps is sorted by unit, then stage in the order of the lifecycle, with no stage twice"
            )
        stages_with_a_gap = {gap.stage for gap in counted}
        for gap in self.stage_gaps:
            listed_here = gap.refused_records or gap.refused_uploads or gap.records_not_checked
            if holds_units and gap.unit is None and (not listed_here or gap.stage not in stages_with_a_gap):
                raise ValueError("a gap with no unit lists entries of a stage that has a gap of a unit")
        listed = sum(
            len(gap.refused_records) + len(gap.refused_uploads) + len(gap.records_not_checked)
            for gap in self.stage_gaps
        )
        if listed > MAX_UPLOADS_REFUSED_OR_NOT_CHECKED:
            raise ValueError(
                f"stage_gaps lists at most {MAX_UPLOADS_REFUSED_OR_NOT_CHECKED} refusals and records not checked"
            )
        return self


class RuntimeCheckRunCloseResponse(RunCloseResponse):
    """The server's answer to closing a runtime check run. ``type`` tells it from the answer for any other run."""

    type: Literal["runtime_check"]

    @model_validator(mode="after")
    def _lists_the_runtime_stage_only(self) -> RuntimeCheckRunCloseResponse:
        stages = {check.stage for check in self.not_evaluated}
        stages |= {document.stage for document in self.missing_documents}
        stages |= {gap.stage for gap in self.stage_gaps}
        if self.upload_budget_exceeded is not None:
            stages.add(self.upload_budget_exceeded.stage)
        if stages - {"runtime"}:
            raise ValueError("the answer for a runtime check run lists the runtime stage only")
        return self


def _form_of(answer: Any) -> str:
    """Which form ``answer`` is read as: only the answer for a runtime check run has a ``type``. So a malformed answer
    is reported against its own form alone."""
    typed = "type" in answer if isinstance(answer, dict) else isinstance(answer, RuntimeCheckRunCloseResponse)
    return "runtime_check_run" if typed else "other_run"


class RunCloseAnswer(RootModel[RunCloseResponse | RuntimeCheckRunCloseResponse]):
    """The server's answer to a request to close a run: of a runtime check run, or of any other run."""

    model_config = ConfigDict(frozen=True)
    root: Annotated[
        Annotated[RunCloseResponse, Tag("other_run")]
        | Annotated[RuntimeCheckRunCloseResponse, Tag("runtime_check_run")],
        Discriminator(_form_of),
    ]


class RunCloseNotStated(StrictModel):
    """The server's answer that the run is closed and it will state none of what it never received for it. Asking again
    gives the same answer."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunCloseNotStated"]
    run_id: Uuid
    reason: Literal["statement_not_made"]


def _strictly_ordered(values: Sequence[tuple[str, ...]]) -> bool:
    """Whether ``values`` is in code-point order with none twice. A strict order forbids repeats."""
    return all(earlier < later for earlier, later in pairwise(values))
