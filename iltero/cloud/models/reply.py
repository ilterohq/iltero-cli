"""The server's reply: what the server knows about a run that the pipeline cannot say for itself, for one stage.

The server serves it for the run and the stage of the run token that asks.
A change run gets approvals and earlier evaluations. Each is a list
of the contract's items, or its unknown marker when the server could not supply
it. An image deploy run is a change run with no stack. It also gets the build of
the image that the server accepted for the environment, or null when it accepted
none. At a change run's pre-deploy stage it also gets whether every commit the
change ships was reviewed. A build run gets the commit and
the CI ids the server verified when the run opened, and what the server found
when it checked the build's attestation. The parts that do not apply to the run
are null.
The document is the server's message, and the CLI keeps this copy of it.
"""

from __future__ import annotations

from typing import Final, Literal

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.fields import (
    Digest,
    EnvironmentKey,
    KeyedDigest,
    RunStage,
    Timestamp,
    UnitName,
    Uuid,
)
from iltero_schemas.models.common.server_held_parts import (
    Approvals,
    AttestationOutcome,
    Evaluations,
    VerifiedSource,
)
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails, RenderedPlan
from iltero_schemas.models.image.deploy import AcceptedBuild
from pydantic import Field, model_validator

from iltero.cloud.models.run_settings import (
    BUILD_RUN,
    IMAGE_DEPLOY_RUN,
    RUN_OF_A_STACK,
    ApplicationKey,
    check_names_what_a_run_is_for,
    named,
)

# The largest reply the CLI reads. A larger answer is refused before it is read whole.
REPLY_ANSWER_CAP: Final = 1024 * 1024
# The largest request body the server accepts for a reply, in bytes. It refuses a larger one, so the CLI refuses first.
MAX_REPLY_REQUEST_BYTES: Final = 16 * 1024 * 1024


class ReplyRequest(StrictModel):
    """What a stage asks for a reply with: its unit, and the content the unit's record checked, such as its plan.

    The server computes the unit's change digest from it. The first request for a unit fixes that content for the
    whole run, and the server refuses a later request that names other content.
    """

    unit: UnitName
    checked_content: CheckedContent
    # The digest of the saved plan file the job that applies an infrastructure change was given, or null when it was
    # given none. An image's stages always send null.
    saved_plan_file_digest: Digest | None
    # The plan the job that applies an infrastructure change reports it rendered from its saved plan file, keyed under
    # the run's rule. An image's stages always send null.
    rendered_plan: RenderedPlan | None
    # The resource addresses the rendered plan names, each as a digest keyed with the run's key and sorted after keying,
    # so no address is sent in plain text. It is present exactly when ``rendered_plan`` is. An image's stages always
    # send null.
    addresses_named_in_the_plan: list[KeyedDigest] | None = Field(max_length=MAX_RESOURCES)

    @model_validator(mode="after")
    def _addresses_come_with_the_rendered_plan(self) -> ReplyRequest:
        if (self.rendered_plan is None) != (self.addresses_named_in_the_plan is None):
            raise ValueError("the plan's resource addresses are sent exactly when the rendered plan is")
        return self


class ReplyScope(StrictModel):
    """What the reply was issued for, and the change of the unit that asked.

    A run of a stack names its stack and environment, a build run its application, and an image deploy run its
    application and environment.
    """

    # The stack of a run of a stack. It is null for any other run.
    stack_id: Uuid | None
    # The environment of a change run, which is a run of a stack or an image deploy run. It is null for a build run.
    environment_key: EnvironmentKey | None
    # The application of a build run or an image deploy run. It is null for a run of a stack.
    application_key: ApplicationKey | None
    change_digest: Digest

    @model_validator(mode="after")
    def _names_what_the_run_is_for(self) -> ReplyScope:
        check_names_what_a_run_is_for(self.stack_id, self.environment_key, self.application_key)
        return self


class AssuranceReply(StrictModel):
    """What the server knows about a run for one stage.

    A change run gets approvals and earlier evaluations, and at its pre-deploy stage whether the change's
    commits were reviewed. An image deploy run is a change run, and it also gets the build of the image that the server
    accepted for the environment, if there is one. A build run gets only its verified source and its attestation
    outcome.
    """

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["AssuranceReply"]
    run_id: Uuid
    stage: RunStage
    scope: ReplyScope
    issued_at: Timestamp
    approvals: Approvals | NotSuppliedByTheServer | None
    evaluations: Evaluations | NotSuppliedByTheServer | None
    # The commit, the CI ids and the pipeline definitions the server verified from the identity of the stage's own job.
    # A build run's reply always holds it. A change run's reply holds it, or the unknown marker, at the pre-deploy
    # stage, and null at every other stage. It is not what the image was built from.
    verified_source: VerifiedSource | NotSuppliedByTheServer | None
    # What the server found when it checked the build's attestation.
    attestation_outcome: AttestationOutcome | None
    # The build of the image the server accepted for the environment. Only an image deploy run's reply can name one.
    # It is null in every other run, and in an image deploy run when the server accepted no build.
    accepted_build: AcceptedBuild | None
    # Whether every commit the change ships was reviewed, or the unknown marker. Only a change run's reply at the
    # pre-deploy stage holds it, and it always does. It is null in every other run and at every other stage.
    commit_review: CommitReview | NotSuppliedByTheServer | None
    # What the server says about the job that applies an infrastructure change, or the unknown marker. Only a run of a
    # stack's reply at the pre-deploy stage holds it, and it always does. It is null in every other run and stage.
    apply_job_details: ApplyJobDetails | NotSuppliedByTheServer | None

    @model_validator(mode="after")
    def _parts_match_the_run(self) -> AssuranceReply:
        change_parts = (self.approvals, self.evaluations)
        build_parts = (self.verified_source, self.attestation_outcome)
        at_pre_deploy = self.stage == Stage.PRE_DEPLOY.value
        shape = named(self.scope.stack_id, self.scope.environment_key, self.scope.application_key)
        if shape == BUILD_RUN:
            change_run_parts = (*change_parts, self.accepted_build, self.commit_review, self.apply_job_details)
            # A build run's server always verified the build job, so its verified source is never the unknown marker.
            if (
                any(part is not None for part in change_run_parts)
                or any(part is None for part in build_parts)
                or isinstance(self.verified_source, NotSuppliedByTheServer)
            ):
                raise ValueError("the reply of a build run holds only its verified source and attestation outcome")
        elif shape in (RUN_OF_A_STACK, IMAGE_DEPLOY_RUN):
            if any(part is None for part in change_parts) or self.attestation_outcome is not None:
                raise ValueError("the reply of a change run holds approvals and evaluations, and nothing about a build")
            if (self.verified_source is not None) != at_pre_deploy:
                raise ValueError(
                    "a change run's reply holds the verified source at the pre-deploy stage, and only there"
                )
            if self.accepted_build is not None and shape != IMAGE_DEPLOY_RUN:
                raise ValueError("only an image deploy run's reply names an accepted build")
            if (self.commit_review is not None) != at_pre_deploy:
                raise ValueError("a change run's reply holds the commit review at the pre-deploy stage, and only there")
            at_pre_deploy_of_a_stack = shape == RUN_OF_A_STACK and at_pre_deploy
            if (self.apply_job_details is not None) != at_pre_deploy_of_a_stack:
                raise ValueError(
                    "a run of a stack's reply holds the apply job's details at the pre-deploy stage, and only there"
                )
        else:
            raise ValueError("the reply names no kind of run the CLI knows")
        return self
