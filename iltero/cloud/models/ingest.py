"""What a job uploads to the server, and the answer it gets back for each thing it uploaded.

A job uploads a stage's check results in batches, each of one run, one
stage and one unit, with up to 2,000 results. It uploads a unit's identity
document and its record one at a time. The record comes with the files its
stage sends. The server answers every upload with one result for each thing
sent, in the order sent. One bad result does not fail the others.

Each result says what the server did with what was sent:

- ``accepted``: it was kept.
- ``duplicate``: the server already holds it, so nothing new was kept.
- ``conflict``: it was kept beside an earlier result for the same check. Which one counts is the server's rule.
- ``rejected``: it is well formed, but the server did not take it for this run. The reason says why.
- ``invalid``: it does not match its shape. Nothing was kept.

The documents inside an upload, such as a result, a resource identities document or
a record, are the shared contract's. The messages around them are the
server's, and the CLI keeps this copy of them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Annotated, Any, Final, Literal

from iltero_schemas.canonical.common.encoding import digest, digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Digest, Identifier, RunStage, Timestamp, Uuid
from iltero_schemas.profiles import reads_server_held_parts
from pydantic import Field, model_validator

from iltero.cloud.sent_files import LARGEST_REQUEST

# The most results one upload may hold.
MAX_BATCH_EVENTS: Final = 2000
# The largest body the server reads: 5 MiB.
MAX_UPLOAD_BYTES: Final = 5 * 1024 * 1024

EventOutcome = Literal["accepted", "duplicate", "conflict", "rejected", "invalid"]
# Why the server refused what was sent. ``schema_invalid`` is the only reason for ``invalid``.
RejectReason = Literal[
    "stage_mismatch",
    "stage_not_allowed",
    "bundle_not_in_run_settings",
    "run_mismatch",
    "assertion_not_in_required_set",
    "assertion_version_mismatch",
    "unit_limit_reached",
    "event_limit_reached",
    "schema_invalid",
    "run_settings_mismatch",
    "reply_not_from_server",
    "applied_plan_not_named",
    "address_not_in_reported_plan_addresses",
    "plan_differs_from_pinned_plan",
    "plan_differs_from_plan_stage",
    "plan_stage_record_missing",
    "plan_stage_not_from_this_token",
    "image_differs_from_pinned_image",
    "pre_deploy_record_missing",
    "pre_deploy_differs_from_pre_deploy_stage",
    "post_deploy_differs_from_post_deploy_stage",
    "evaluation_input_does_not_hold",
    "policy_results_differ_from_the_server",
    "assertion_not_in_the_served_bundle",
    "policy_evaluation_exceeded_the_server_budget",
    "resource_categories_differ_from_the_server",
    "expected_stages_differ_from_run",
    "required_checks_differ_from_run",
    "repository_differs_from_run",
    "environment_differs_from_run",
    "project_directory_differs_from_stack",
    "project_directory_differs_from_run",
    "commit_differs_from_run",
    "project_tree_differs_from_run",
    "enforcement_mode_differs_from_run",
    "status_differs_from_served_reply",
    "deployment_not_recorded",
    "post_verify_window_closed",
    "deployment_differs_from_post_deploy",
    "another_deployment_began",
    "state_not_read_after_apply",
    "approvals_differ_from_served",
    "build_differs_from_accepted_build",
    "scan_settings_differ_from_run",
    "served_exceptions_not_served_to_run",
    "served_exceptions_differ_from_served",
    "assertions_outside_the_activity_differ",
    "files_not_sent_with_record",
    "no_kept_files_for_scanner_results",
    "kept_file_holds_a_hidden_value",
    "kept_file_differs_from_the_record",
    "kept_file_missing_or_unreadable",
    "server_could_not_check_kept_files",
    "scanner_results_differ_from_the_server",
    "scanner_result_not_required_miscounted",
    "served_exceptions_differ_from_the_server",
    "scanner_runs_differ_from_pin",
    "scanner_pin_changed_since_run_opened",
]
# The refusal that says what was sent names another plan than the one the run fixed for its unit, or the same plan
# read by another tool or digest rule version.
PLAN_DIFFERS: Final = "plan_differs_from_pinned_plan"
# The refusal that says a record of a stage after the plan stage names another change than the unit's accepted
# plan-stage record, or carries another plan stage than the one the server kept for its pipeline attempt.
PLAN_STAGE_DIFFERS: Final = "plan_differs_from_plan_stage"
# The refusal that says a record of a stage after the plan stage reached the server before any plan-stage record of
# its unit was accepted.
PLAN_STAGE_MISSING: Final = "plan_stage_record_missing"
# The refusal that says a plan-stage record was not written for the run token that sent it. Its reference time is not
# the time the server issued that token.
PLAN_STAGE_NOT_FROM_THIS_TOKEN: Final = "plan_stage_not_from_this_token"  # noqa: S105 - a refusal reason, not a token
# The refusal that says what was sent names another image, by repository or digest, than the one the run fixed for its
# unit.
IMAGE_DIFFERS: Final = "image_differs_from_pinned_image"
# The refusal that says a record of a stage after pre-deploy reached the server with no accepted pre-deploy record for
# its unit, although the run expects the pre-deploy stage.
PRE_DEPLOY_RECORD_MISSING: Final = "pre_deploy_record_missing"
# The refusal that says an image deploy's record of a stage after pre-deploy carries another pre-deploy stage than the
# pre-deploy record the server kept for its pipeline attempt.
PRE_DEPLOY_STAGE_DIFFERS: Final = "pre_deploy_differs_from_pre_deploy_stage"
# The refusal that says the record of a stage after post-deploy, of an IaC change or an image deploy, carries another
# post-deploy stage than the post-deploy record the server kept for its pipeline attempt.
POST_DEPLOY_STAGE_DIFFERS: Final = "post_deploy_differs_from_post_deploy_stage"
# The refusal that says the server cannot rebuild the evaluation input of an image stage's record from what it
# served the run, or that the input it rebuilds has another digest than the record names.
EVALUATION_INPUT_DOES_NOT_HOLD: Final = "evaluation_input_does_not_hold"
# The refusal that says the server evaluated an assertion of an image stage's record again and got another result than
# the record states.
POLICY_RESULTS_DIFFER: Final = "policy_results_differ_from_the_server"
# The refusal that says an image stage's record names an assertion that the bundle the server served the run does not
# hold.
ASSERTION_NOT_IN_SERVED_BUNDLE: Final = "assertion_not_in_the_served_bundle"
# The refusal that says the server could not finish evaluating a record's assertions again. The record is not kept,
# and nothing is wrong with it.
POLICY_EVALUATION_OVER_BUDGET: Final = "policy_evaluation_exceeded_the_server_budget"
# The refusal that says an infrastructure record was made with another list of resource categories than the server's.
# This release and the server hold different versions of it. The record is not kept, and nothing is wrong with it.
RESOURCE_CATEGORIES_DIFFER: Final = "resource_categories_differ_from_the_server"
# The refusal that says a plan-stage record counts another number of checks that needed no scanner result than the
# server counts.
SCANNER_RESULT_NOT_REQUIRED_MISCOUNTED: Final = "scanner_result_not_required_miscounted"
# The refusal that says a post-verify record names another deployment than the unit's post-deploy record.
DEPLOYMENT_DIFFERS: Final = "deployment_differs_from_post_deploy"
# The refusal that says a stage of the record lists other approvals than any reply the server served the run
# for the record's unit and that stage.
APPROVALS_DIFFER: Final = "approvals_differ_from_served"
# The refusal that says an image deploy's record names another build than the one the server accepted for the record's
# unit. The server sends that build in the pre-deploy reply. The refusal also covers a record that names a build when
# the server accepted none.
BUILD_DIFFERS: Final = "build_differs_from_accepted_build"
# The refusal that says an image's record states other scan settings than the run's, which the server served with the
# run token: scanner groups, the vulnerability database age limit, the databases or the scanner pin.
SCAN_SETTINGS_DIFFER: Final = "scan_settings_differ_from_run"
# The refusal that says a stage of the record names another copy of the exceptions than the one the server served the
# run, such as another run's copy or an edited one.
SERVED_EXCEPTIONS_NOT_SERVED: Final = "served_exceptions_not_served_to_run"
# The refusal that says a stage of the record names failed checks as excepted that the served exceptions do not cover.
SERVED_EXCEPTIONS_DIFFER: Final = "served_exceptions_differ_from_served"
# The refusal that says a stage that loaded the server's bundle lists other assertions as outside its activity than the
# run's settings do.
ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER: Final = "assertions_outside_the_activity_differ"
# The refusal that says the record's stage lists files the server must receive with it, and the request carried none.
FILES_NOT_SENT_WITH_RECORD: Final = "files_not_sent_with_record"
# The refusal that says a stage names another scanner pin than the run's, or none, or ran a scanner that is not the
# pin's release, platform, program, configuration or network.
SCANNER_RUNS_DIFFER_FROM_PIN: Final = "scanner_runs_differ_from_pin"
# The refusal that says every stage names the run's scanner pin, but the installed release ships another one. The
# pipeline did nothing wrong, and the run must be started again.
SCANNER_PIN_CHANGED_SINCE_RUN_OPENED: Final = "scanner_pin_changed_since_run_opened"
# The refusal that says a resource identities document written after the apply does not name the plan that was applied.
APPLIED_PLAN_NOT_NAMED: Final = "applied_plan_not_named"
# The refusal that says a resource identities document written after the apply names a resource that the pre-deploy
# job did not report for its plan.
ADDRESS_NOT_IN_REPORTED_PLAN_ADDRESSES: Final = "address_not_in_reported_plan_addresses"
# The refusal that says what was sent holds a reply that does not match the one the server sent for this run.
REPLY_NOT_FROM_SERVER: Final = "reply_not_from_server"
# The refusal that says a check result states another status than the reply the server gave for its unit.
STATUS_DIFFERS: Final = "status_differs_from_served_reply"


def document_digest(document: Mapping[str, Any]) -> str:
    """The digest an answer names a sent document by: sha256 of its canonical JSON."""
    return digest_of(dict(document))


# The kind of a batch of check results the CLI uploads.
EVENTS_BATCH_KIND: Final = "AssuranceEventBatch"


class AssuranceEventBatch(StrictModel):
    """One upload of check results. Every result is of the run, the stage and the unit the batch names."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["AssuranceEventBatch"]
    run_id: Uuid
    stage: RunStage
    unit: Identifier
    # The digest of the server's reply the batch's checks read, as parsed from the server's answer. Present exactly
    # when the batch's activity reads the server's reply at its stage.
    reply_digest: Digest | None
    events: Annotated[list[AssuranceEvent], Field(min_length=1, max_length=MAX_BATCH_EVENTS)]

    @model_validator(mode="after")
    def _reply_digest_names_what_the_stage_read(self) -> AssuranceEventBatch:
        activities = {event.evaluation.activity for event in self.events}
        if len(activities) > 1:
            # The next check refuses the batch, and says why.
            return self
        (activity,) = activities
        if (self.reply_digest is not None) != reads_server_held_parts(activity, Stage(self.stage)):
            raise ValueError(
                "reply_digest is present exactly when the batch's activity reads the server's reply at its stage"
            )
        return self

    @model_validator(mode="after")
    def _every_event_is_of_this_batch(self) -> AssuranceEventBatch:
        for index, event in enumerate(self.events):
            run = event.provenance.run
            if run.id != self.run_id or run.unit != self.unit:
                raise ValueError(f"events[{index}] is not of the run and the unit the batch names")
            if event.evaluation.stage.value != self.stage:
                raise ValueError(f"events[{index}] is not of the stage the batch names")
            if event.evaluation.activity != self.events[0].evaluation.activity:
                raise ValueError(f"events[{index}] is not of the activity the batch's other events name")
        return self


class EventResult(StrictModel):
    """What the server did with one thing sent."""

    # The position of the thing in the upload. An upload of one document is answered at 0.
    index: Annotated[int, Field(ge=0)]
    outcome: EventOutcome
    reason: RejectReason | None
    # The kept document. For a duplicate, the one kept first.
    event_id: Uuid | None
    # The digest of the document as sent (see ``document_digest``). Given exactly when ``event_id`` is.
    event_digest: Digest | None
    # For a conflict, the result kept first.
    conflicts_with: Uuid | None
    # Whether this same pipeline attempt also sent a document for the same thing with other content, which the server
    # keeps. ``None`` when the server refused the document.
    different_content_kept_in_this_attempt: bool | None

    @model_validator(mode="after")
    def _fits_the_outcome(self) -> EventResult:
        if (self.reason is not None) != (self.outcome in ("rejected", "invalid")):
            raise ValueError("a reason is given exactly when the document was rejected or invalid")
        if (self.reason == "schema_invalid") != (self.outcome == "invalid"):
            raise ValueError("schema_invalid is the reason exactly when the document was invalid")
        taken = self.outcome in ("accepted", "duplicate", "conflict")
        if taken and self.event_id is None:
            raise ValueError("a kept document is named by its id")
        if self.outcome == "invalid" and self.event_id is not None:
            raise ValueError("an invalid document was not kept, so it names no kept document")
        if (self.event_digest is None) != (self.event_id is None):
            raise ValueError("a kept document is named by its id and its digest together")
        if (self.conflicts_with is not None) != (self.outcome == "conflict"):
            raise ValueError("conflicts_with is given exactly for a conflict")
        if (self.different_content_kept_in_this_attempt is not None) != taken:
            raise ValueError("different_content_kept_in_this_attempt is given exactly for a document the server took")
        return self


class SubmissionOutcome(StrictModel):
    """The server's answer to an upload: one result for each thing sent, in the order sent."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["SubmissionOutcome"]
    submission_id: Uuid
    received_at: Timestamp
    # The sha256 of the request body as the server received it.
    body_digest: Digest
    results: Annotated[list[EventResult], Field(min_length=1, max_length=MAX_BATCH_EVENTS)]

    @model_validator(mode="after")
    def _one_result_per_document_in_order(self) -> SubmissionOutcome:
        if [result.index for result in self.results] != list(range(len(self.results))):
            raise ValueError("results hold one result for each thing sent, in the order sent")
        return self


# What the server did with one file sent beside a record.
FileOutcome = Literal[
    "accepted",
    "over_limit",
    "not_carried",
    "not_the_named_file",
    "not_a_document_of_its_kind",
    "holds_redacted_value",
]
# What the server found when it compared the image index sent with a build's record.
ImageIndexOutcome = Literal[
    "accepted",
    "index_differs_from_record",
    "not_an_image_index",
    "platform_digests_differ_from_record",
    "holds_redacted_value",
]
# The most files one record's upload may name: every part of the largest request but the record.
MAX_RECORD_FILES: Final = LARGEST_REQUEST.max_parts - 1


class RecordFileResult(StrictModel):
    """What the server did with one file the record lists for its stage."""

    ref_id: Identifier
    document: DocumentName
    # The digest of the part as the server kept it. ``None`` when no part of the file was carried.
    part_digest: Digest | None
    # The bytes of the part. 0 when no part of the file was carried.
    size_bytes: Annotated[int, Field(ge=0)]
    outcome: FileOutcome

    @model_validator(mode="after")
    def _a_part_not_carried_has_no_size(self) -> RecordFileResult:
        if self.part_digest is None and self.size_bytes != 0:
            raise ValueError("a file with no part kept has no size")
        return self


class RecordSubmissionOutcome(SubmissionOutcome):
    """The server's answer to a record sent with files: the answer to the record, the digest of the record part as the
    server kept it, one entry for each file the record lists for its stage, in the order the record lists them, and what
    the server found in the image index."""

    record_part_digest: Digest
    files: Annotated[list[RecordFileResult], Field(max_length=MAX_RECORD_FILES)]
    # ``None`` when the server read no image index.
    image_index_outcome: ImageIndexOutcome | None


def check_answers(body: bytes, sent: Sequence[str], outcome: SubmissionOutcome) -> None:
    """Raise ``ValueError`` unless ``outcome`` answers exactly the upload ``body``, whose documents have the digests
    ``sent``. A document's digest is ``document_digest``'s."""
    if outcome.body_digest != digest(body):
        raise ValueError("the answer names the digest of another body than the one sent")
    if len(outcome.results) != len(sent):
        raise ValueError(f"the answer holds {len(outcome.results)} results for {len(sent)} documents sent")
    for result, named in zip(outcome.results, sent, strict=True):
        if result.event_digest is not None and result.event_digest != named:
            raise ValueError(f"result {result.index} names another document than the one sent")
