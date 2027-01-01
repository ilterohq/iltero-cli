"""The messages that get a run token for a stage of a tracked run, and that close the run.

A job proves which job it is with its CI identity token, sent in the
``Authorization`` header and never in a body. A job of a run of a stack names
the stack, the environment and its stage. A job of a runtime check names the
same, with the runtime stage. A job of a build run names the
application whose image it builds, and its stage. A job of an image deploy run
names the application whose image it deploys, the environment and its stage.
The server finds the run of the job's pipeline run for them, or opens one, and
answers with a run token for the stage and the run settings: what the run is
held to. Nothing travels between jobs.

These are the server's messages, and the CLI keeps this copy of them. The
record carries none of them.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Final, Literal

from iltero_schemas.canonical.common.run_digest_key import RUN_DIGEST_KEY_PATTERN
from iltero_schemas.change_types import IAC_CHANGE, IMAGE_DEPLOY
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import (
    EnvironmentKey,
    RunStage,
    Timestamp,
    UnitName,
    Uuid,
)
from iltero_schemas.models.common.served_exceptions import MAX_SERVED_EXCEPTIONS_BYTES, ServedExceptions
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.statement.served_exception_differences import APPROVERS_THE_SETTINGS_REFUSE
from pydantic import ConfigDict, Field, PlainValidator, RootModel, WithJsonSchema, model_validator

from iltero.assurance.run.origin import CurrentUnitsKnownFrom
from iltero.cloud.cli_version import refuse_an_older_cli_in_token_answer
from iltero.cloud.credentials import RUN_TOKEN_PATTERN
from iltero.cloud.digest_rule import KeyedDigests, keyed_digests
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.models.ci_identity import CiIdentity
from iltero.cloud.models.run_settings import (
    ApplicationKey,
    RunSettings,
    policy_could_leave_out_the_rest,
)

# The largest answer to a token request. The run settings can list a full bundle's assertions, and the plan stage's
# answer holds the run's exceptions, which can be as large as the contract allows them to be. A runtime check's answer
# holds no exceptions, but the addresses the server withheld count toward this limit.
RUN_ANSWER_CAP: Final = 1024 * 1024 + MAX_SERVED_EXCEPTIONS_BYTES


# The stages of a change run of a stack. The runtime stage is a runtime check run's, asked for with its own request.
ChangeStage = Literal["plan", "pre_deploy", "post_deploy", "post_verify"]


class ChangeRunTokenRequest(StrictModel):
    """A job's request for a run token for its stage of one unit, in the run of one stack in one environment. The
    server binds the token to that unit."""

    stack_id: Uuid
    environment_key: EnvironmentKey
    unit: UnitName
    stage: ChangeStage


class RuntimeCheckRunTokenRequest(StrictModel):
    """A job's request for a run token for the runtime stage of one unit, in the runtime check run of one stack in one
    environment."""

    stack_id: Uuid
    environment_key: EnvironmentKey
    unit: UnitName
    stage: Literal["runtime"]


class BuildRunTokenRequest(StrictModel):
    """A job's request for a run token for the build run of one application. A build run has only a plan stage."""

    application_key: ApplicationKey
    stage: Literal["plan"]


# The stages of an image deploy run. It has no plan stage, because its image was checked when it was built.
DeployStage = Literal["pre_deploy", "post_deploy", "post_verify"]


class DeployRunTokenRequest(StrictModel):
    """A job's request for a run token for its stage of the image deploy run of one application in one environment."""

    application_key: ApplicationKey
    environment_key: EnvironmentKey
    stage: DeployStage


class RunTokenRequest(
    RootModel[ChangeRunTokenRequest | RuntimeCheckRunTokenRequest | BuildRunTokenRequest | DeployRunTokenRequest]
):
    """A job's request for a run token: for a change run of a stack, a runtime check run, a build run, or an image
    deploy run."""

    model_config = ConfigDict(frozen=True)

    def names(self) -> tuple[str | None, str | None, str | None]:
        """The stack, the environment and the application the request names, as its answer must name them."""
        return names_of(self.root)


class ChangeRunCloseRequest(StrictModel):
    """A job's request to close its pipeline run's run of one stack in one environment."""

    stack_id: Uuid
    environment_key: EnvironmentKey


class RuntimeCheckRunCloseRequest(StrictModel):
    """A job's request to close its pipeline run's runtime check run of one stack in one environment. ``type`` tells it
    from the request that closes the change run of the same stack and environment."""

    stack_id: Uuid
    environment_key: EnvironmentKey
    type: Literal["runtime_check"]


class BuildRunCloseRequest(StrictModel):
    """A job's request to close the build run of its pipeline run for one application."""

    application_key: ApplicationKey


class DeployRunCloseRequest(StrictModel):
    """A job's request to close the image deploy run of its pipeline run for one application in one environment."""

    application_key: ApplicationKey
    environment_key: EnvironmentKey


class RunCloseRequest(
    RootModel[ChangeRunCloseRequest | RuntimeCheckRunCloseRequest | BuildRunCloseRequest | DeployRunCloseRequest]
):
    """A job's request to close the run of its pipeline run: a change run of a stack, a runtime check run, a build run,
    or an image deploy run."""

    model_config = ConfigDict(frozen=True)

    def names(self) -> tuple[str | None, str | None, str | None]:
        """The stack, the environment and the application the request names, as its answer must name them."""
        return names_of(self.root)


def names_of(
    request: ChangeRunTokenRequest
    | RuntimeCheckRunTokenRequest
    | BuildRunTokenRequest
    | DeployRunTokenRequest
    | ChangeRunCloseRequest
    | RuntimeCheckRunCloseRequest
    | BuildRunCloseRequest
    | DeployRunCloseRequest,
) -> tuple[str | None, str | None, str | None]:
    """The stack, the environment and the application ``request`` names.

    A run of a stack names its stack and environment. A build run names its application. An image deploy run names
    its environment and application. Each value it does not name is None.
    """
    if isinstance(request, BuildRunTokenRequest | BuildRunCloseRequest):
        return (None, None, request.application_key)
    if isinstance(request, DeployRunTokenRequest | DeployRunCloseRequest):
        return (None, request.environment_key, request.application_key)
    return (request.stack_id, request.environment_key, None)


class RunTermsResponse(StrictModel):
    """The run's terms: a stage of a run, under the run settings, for the CI job the server verified.

    They open the server's answer to a token request.
    """

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunToken"]
    run_id: Uuid
    stage: RunStage
    expires_at: Timestamp
    # When the server issued the run token this answer gives or answers.
    server_time: Timestamp
    run_settings: RunSettings
    # The job whose identity token this answer answered.
    ci_identity: CiIdentity
    # Null when the run keeps no artifacts.
    artifact_store: ArtifactStore | None

    @model_validator(mode="after")
    def _expires_after_it_was_issued(self) -> RunTermsResponse:
        if datetime.fromisoformat(self.expires_at) <= datetime.fromisoformat(self.server_time):
            raise ValueError("the run token does not expire after the time it was issued (server_time)")
        return self

    @model_validator(mode="after")
    def _artifact_store_is_this_runs(self) -> RunTermsResponse:
        store = self.artifact_store
        if store is None:
            return self
        if not store.uri_prefix.endswith(f"/{self.run_id}/"):
            raise ValueError("the storage's prefix does not end with a folder named by the run's id")
        if datetime.fromisoformat(store.retention_until) <= datetime.fromisoformat(self.server_time):
            raise ValueError("the storage's lock date is not after the time of the answer")
        return self


def _check_units_of_a_runtime_check(
    without: list[str], known_from: CurrentUnitsKnownFrom, settings: RunSettings
) -> None:
    """Raise ``ValueError`` unless what a runtime check's answer says of its units agrees with its run settings."""
    by_a_units_file = settings.current_units_record_digest is not None
    if (known_from == "units_file") != by_a_units_file:
        raise ValueError(
            "current_units_known_from is units_file exactly when current_units_record_digest names the record that "
            "decided the current units"
        )
    if without and not by_a_units_file:
        raise ValueError("units_without_applied_identities is empty when no units file decided the current units")
    if not sorted_unique(without) or set(without) & {entry.unit for entry in settings.applied_identities}:
        raise ValueError("units_without_applied_identities is sorted, each once, and names no unit that has a document")
    if set(without) & set(settings.units_no_longer_current):
        raise ValueError("units_without_applied_identities names no unit that is no longer current")


class RunTokenResponse(RunTermsResponse):
    """The server's answer to a token request: the stage's terms, whether this request opened the run, and the token."""

    # True when this request opened the run; false when it joined a run another job opened.
    opened: bool
    run_token: Annotated[str, Field(pattern=RUN_TOKEN_PATTERN, repr=False)]
    # The run's key, which every plan digest of the run is keyed with. It arrives as text and is read at once into the
    # run's digest rule, so the answer never keeps the text, and never prints or writes it.
    digests: Annotated[
        KeyedDigests,
        PlainValidator(keyed_digests),
        WithJsonSchema({"type": "string", "pattern": RUN_DIGEST_KEY_PATTERN}),
        Field(alias="run_digest_key", exclude=True, repr=False),
    ]
    # The exceptions the server serves the run, fixed when the run opened. The answer for the stage the run's activity
    # applies them at holds them, even when there are none: the plan stage of a change run of a stack, and the
    # pre-deploy stage of an image deploy run. Every other answer holds null.
    served_exceptions: ServedExceptions | None
    # For a runtime check run, the current units it was served no applied identities document for, and how the server
    # knew which units are current. The server leaves them empty and null for every other run.
    units_without_applied_identities: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]
    current_units_known_from: CurrentUnitsKnownFrom | None

    @model_validator(mode="after")
    def _only_a_runtime_check_run_names_its_units(self) -> RunTokenResponse:
        without = self.units_without_applied_identities
        if self.run_settings.type != "runtime_check":
            if without or self.current_units_known_from is not None:
                raise ValueError(
                    "only a runtime check run names the units it was served no applied identities document for, and "
                    "how the server knew which units are current"
                )
        elif self.current_units_known_from is None:
            raise ValueError("a runtime check run says how the server knew which units are current")
        else:
            _check_units_of_a_runtime_check(without, self.current_units_known_from, self.run_settings)
        return self

    @model_validator(mode="after")
    def _served_exceptions_belong_to_this_answer(self) -> RunTokenResponse:
        settings = self.run_settings
        activity = settings.activity
        applying = activity.stage_that_applies_served_exceptions
        served = self.served_exceptions
        applies = applying is not None and self.stage == applying.value
        if applies and served is None:
            raise ValueError(f"the answer for the {self.stage} stage holds no exceptions document")
        if not applies and served is not None:
            raise ValueError("the answer holds exceptions, but its run's activity applies none at this stage")
        if served is None:
            return self
        if served.metadata.run_id != self.run_id or served.metadata.stage.value != self.stage:
            raise ValueError("the served exceptions are of another run or stage")
        if any(exception.scope.environment != settings.environment_key for exception in served.spec.exceptions):
            raise ValueError("a served exception is for another environment than the run's")
        if any(exception.scope.kind != activity.served_exception_scope_kind for exception in served.spec.exceptions):
            raise ValueError("a served exception is of a kind this run's activity does not apply")
        if settings.exceptions_approved_by_the_run_starter == "refused" and any(
            exception.approver_and_run_starter in APPROVERS_THE_SETTINGS_REFUSE for exception in served.spec.exceptions
        ):
            raise ValueError(
                "the run's settings refuse an exception approved by the person who started the run, but a served "
                "exception is"
            )
        return self

    @model_validator(mode="after")
    def _token_is_not_in_the_store(self) -> RunTokenResponse:
        # The store's prefix is printed and becomes part of each stored file's name.
        if self.artifact_store is not None and self.run_token in self.artifact_store.uri_prefix:
            raise ValueError("the storage's prefix holds the run token")
        return self


class StageNotExpectedResponse(StrictModel):
    """The server's answer to a token request for a stage the run does not expect, because the policy the server
    holds for the environment does not require it. It issues no token."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["StageNotExpected"]
    run_id: Uuid
    stage: Literal["pre_deploy", "post_verify"]
    stage_expected: Literal[False]
    # The stages the run expects, fixed when it opened, in the order they run.
    expected_stages: list[RunStage]
    left_out_by: Literal["environment_policy"]
    # When the server answered, by its own clock.
    server_time: Timestamp
    # The job whose identity token this answer answered.
    ci_identity: CiIdentity

    @model_validator(mode="after")
    def _expected_stages_are_a_runs(self) -> StageNotExpectedResponse:
        allowed = any(
            policy_could_leave_out_the_rest(self.expected_stages, kind) for kind in (IAC_CHANGE, IMAGE_DEPLOY)
        )
        if not allowed:
            raise ValueError(
                "expected_stages must list a run's stages once each, in the order they run, leaving out only stages "
                "the environment's policy may leave out"
            )
        if self.stage in self.expected_stages:
            raise ValueError("the answer says the run does not expect a stage that expected_stages lists")
        return self


class RunTokenAnswer(RootModel[RunTokenResponse | StageNotExpectedResponse]):
    """The server's answer to a token request: a run token, or word that the run does not expect the stage."""

    root: Annotated[RunTokenResponse | StageNotExpectedResponse, Field(discriminator="kind")]

    @model_validator(mode="before")
    @classmethod
    def _this_cli_is_recent_enough(cls, document: Any) -> Any:
        # Checked before anything else in the answer is read. The error is not a ``ValueError``, so it is raised as
        # it is, and never reads as a malformed answer.
        refuse_an_older_cli_in_token_answer(document)
        return document


# The shortest and longest time, in seconds, the server may ask the CLI to wait before it asks for a statement again.
MIN_STATEMENT_RETRY_SECONDS: Final = 1
MAX_STATEMENT_RETRY_SECONDS: Final = 3600


class RunStatementPending(StrictModel):
    """The server's word that the run's statement is not ready yet, and when to ask again."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunStatementPending"]
    run_id: Uuid
    retry_after_seconds: Annotated[int, Field(ge=MIN_STATEMENT_RETRY_SECONDS, le=MAX_STATEMENT_RETRY_SECONDS)]


class RunStatementNotMade(StrictModel):
    """The server's final word that the run has no statement, and why."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunStatementNotMade"]
    run_id: Uuid
    # ``statement_not_made``: the server made none for this run. ``deployment_does_not_sign``: the server this CLI
    # talks to does not sign statements.
    reason: Literal["statement_not_made", "deployment_does_not_sign"]
