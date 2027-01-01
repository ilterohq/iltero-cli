"""The run settings of a tracked run: what the server fixed when it opened the run.

When the server opens a run, it fixes the run settings: what the run is about,
the bundle, the checks the run owes, the policy and the oldest tool version
allowed. A change run changes one environment, under the environment's
policy. It is either a change run of a stack or an image deploy run. A change
run of a stack changes a stack in that environment. An image deploy run deploys an
application's image to it and has no stack. A build run is about an
application, the software whose image it builds, under the organization's
build policy. It has no environment. A runtime check run reads what a stack
deployed in one environment and changes nothing. The settings are the server's
message. The CLI keeps this copy of it and holds every stage to it, and the
record does not carry it.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IAC_CHANGE, IAC_RUNTIME_CHECK, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import (
    ID_MAX_LENGTH,
    ID_PATTERN,
    VERSION_MAX_LENGTH,
    VERSION_PATTERN,
    Stage,
)
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.cloud_accounts import (
    MAX_CLOUD_PROVIDERS,
    ExpectedAccounts,
    check_one_entry_per_provider,
)
from iltero_schemas.models.common.fields import (
    AssertionId,
    AssertionRef,
    Digest,
    EnforcementMode,
    EnvironmentKey,
    RunStage,
    UnitName,
    Uuid,
    Version,
)
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinitions
from iltero_schemas.models.common.run_settings_values import ChangeAuthorApprovals, ExceptionsApprovedByTheRunStarter
from iltero_schemas.models.common.scanners import (
    MAX_SCANNER_REQUIREMENTS,
    ScannerRequirement,
    check_requirement_groups,
)
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.iac.applied_identities import AppliedIdentitiesList, check_applied_identities
from iltero_schemas.models.image.served_databases import (
    MAX_SERVED_VULNERABILITY_DATABASES,
    ServedVulnerabilityDatabase,
    VulnerabilityDatabaseAgeLimit,
)
from iltero_schemas.profiles import reads_part
from iltero_schemas.trust import KEY_ID_PATTERN
from pydantic import Field, model_validator

from iltero.cloud.models.vulnerability_databases import VulnerabilityDatabaseNotServed, check_databases_of_a_run

# A signing key's id, in the form the contract gives every key id. The contract anchors its pattern, so the whole id
# must match.
KeyId = Annotated[str, Field(pattern=KEY_ID_PATTERN)]
# An application's key, the name its build jobs use: up to 50 lower-case letters, digits, hyphens and underscores,
# starting with a letter or a digit.
APPLICATION_KEY_PATTERN: Final = r"^[a-z0-9][a-z0-9_-]{0,49}$"
ApplicationKey = Annotated[str, Field(pattern=APPLICATION_KEY_PATTERN)]
# The stages a build run expects.
BUILD_STAGES: Final[tuple[RunStage, ...]] = tuple(stage.value for stage in IMAGE_BUILD.stages)


def policy_could_leave_out_the_rest(expected: list[RunStage], activity: Activity) -> bool:
    """Whether ``expected`` lists stages of ``activity`` in its order, and every stage it leaves out is one the
    environment's policy may leave out."""
    stages = [stage.value for stage in activity.stages]
    in_order = [stage for stage in stages if stage in expected]
    left_out = {Stage(stage) for stage in stages if stage not in expected}
    return expected == in_order and left_out <= activity.environment_policy_may_leave_out


def _expected_stages_rule(kind: str, activity: Activity) -> str:
    """What a run's expected stages must be, in words, for the error that refuses them."""
    stages = ", ".join(stage.value for stage in activity.stages)
    leavable = ", ".join(stage.value for stage in activity.stages if stage in activity.environment_policy_may_leave_out)
    return (
        f"{kind} expected_stages must be {stages} in that order; only the environment's policy may leave out {leavable}"
    )


# What a run names, as whether it names a stack, an environment and an application. A run of a stack names its stack
# and environment, a build run its application, and an image deploy run its application and environment.
RUN_OF_A_STACK: Final = (True, True, False)
BUILD_RUN: Final = (False, False, True)
IMAGE_DEPLOY_RUN: Final = (False, True, True)


def named(stack_id: str | None, environment_key: str | None, application_key: str | None) -> tuple[bool, bool, bool]:
    """Whether a run names a stack, an environment and an application, to compare with the shapes above."""
    return (stack_id is not None, environment_key is not None, application_key is not None)


def activity_of_a_run(stack_id: str | None, environment_key: str | None, application_key: str | None) -> Activity:
    """The activity of a run, by what it names: an IaC change for a change run of a stack, an image build for a build
    run, and an image deployment for an image deploy run. Raise ``ValueError`` for a run that names anything else."""
    activities = {RUN_OF_A_STACK: IAC_CHANGE, BUILD_RUN: IMAGE_BUILD, IMAGE_DEPLOY_RUN: IMAGE_DEPLOY}
    activity = activities.get(named(stack_id, environment_key, application_key))
    if activity is None:
        raise ValueError(
            "a run names its stack and environment (a run of a stack), its application (a build run), or "
            "its application and environment (an image deploy run)"
        )
    return activity


def check_names_what_a_run_is_for(
    stack_id: str | None, environment_key: str | None, application_key: str | None
) -> None:
    """Raise ``ValueError`` unless a run is about a stack in an environment, one application, or one application in an
    environment."""
    activity_of_a_run(stack_id, environment_key, application_key)


class BundleRef(StrictModel):
    """The bundle a run evaluates: its content address and the digest of the signed tarball, together."""

    content_digest: Digest
    tarball_digest: Digest


class PinnedScannerCheckMapping(StrictModel):
    """The signed scanner check mapping the server pinned for a run of a stack when the run opened.

    A scanner check mapping says which checks of which scanner decide an assertion. A stage reads scanner reports only
    with this mapping. The CLI identifies the mapping by its digest, never by its id and version alone.
    """

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    # The digest of the mapping's canonical JSON, which the signature covers.
    digest: Digest
    # The digest of the signed descriptor the server serves the mapping in.
    descriptor_digest: Digest
    # The key that signed the mapping. It is the key that signed the run's bundle.
    key_id: KeyId


class RunPolicy(StrictModel):
    """The policy the run was opened under, whether a failed check stops the pipeline, and whether the environment is
    production."""

    digest: Digest
    enforcement_mode: EnforcementMode
    # The server sets it from its own record of the environment when it opens the run; a client never sets it. Null
    # for a build run, which has no environment.
    is_production: bool | None


class RunSettings(StrictModel):
    """What the run was opened under."""

    # What kind of run it is. A change run records a change in one environment: to a unit of a stack, or to the image
    # an application runs. A build run records the image an application's build pushed. A runtime check run records
    # what a stack deployed in one environment.
    type: Literal["change", "build", "runtime_check"]
    # The stack of a run of a stack (a change run or a runtime check run); null for a build run and an image deploy run.
    stack_id: Uuid | None
    # The environment a change run changes or a runtime check run reads; null for a build run.
    environment_key: EnvironmentKey | None
    # The application a build run builds or an image deploy run deploys; null for a run of a stack.
    application_key: ApplicationKey | None
    bundle: BundleRef
    # The checks the run owes, sorted by id, one version of each, each named by its exact document digest.
    required_assertions: Annotated[list[AssertionRef], Field(min_length=1, max_length=MAX_BUNDLE_ASSERTIONS)]
    required_assertion_digest: Digest
    policy: RunPolicy
    # The pipeline definitions the run's environment allows a job to come from, sorted, each once. An empty list
    # allows none. A build run has no environment, so it names no pipeline definitions.
    allowed_pipeline_definitions: AllowedPipelineDefinitions
    # The stages the run expects, in the order they run. A stage not listed is out of scope for the run's records,
    # because of the environment's policy.
    expected_stages: list[RunStage]
    # Compared as numbers, part by part: 0.10.0 is newer than 0.9.0.
    minimum_cli_version: Version
    # The groups of scanners the run requires, one scanner of each, fixed when the run opened: from the environment's
    # policy, or from the organization's build policy for a build run. Sorted by their members, each group once. A
    # scanner may be in several groups.
    scanner_requirements: Annotated[list[ScannerRequirement], Field(max_length=MAX_SCANNER_REQUIREMENTS)]
    # How many days old a vulnerability database may be, and what set the limit. A build run measures the databases of
    # its own scans against it, and an image deploy run's pre-deploy stage those of the accepted build. Null for a run
    # of a stack, and for a build run the server gives no database.
    vulnerability_database_age_limit: VulnerabilityDatabaseAgeLimit | None
    # The vulnerability databases a build run scans its image with, sorted by scanner and database. Empty for every
    # other run.
    vulnerability_databases: Annotated[
        list[ServedVulnerabilityDatabase], Field(max_length=MAX_SERVED_VULNERABILITY_DATABASES)
    ]
    # Each database the server could not give a build run, and why, sorted the same way. Empty for every other run.
    vulnerability_databases_not_served: Annotated[
        list[VulnerabilityDatabaseNotServed], Field(max_length=MAX_SERVED_VULNERABILITY_DATABASES)
    ]
    # The digest of the scanner pin the run was opened with: the exact scanner releases, and how each is run. Set for a
    # change of a stack and for a build run the server gives databases, and null for every other run. A build run stops
    # before its scans when this CLI's pin is another one.
    scanner_pin_digest: Digest | None
    # The scanner check mapping the run's stages read scanner reports with. Set for a run of a stack, and null for a
    # build run and an image deploy run.
    scanner_check_mapping: PinnedScannerCheckMapping | None
    # The checks that stop the pipeline in advisory mode, by id: sorted, each once, and always including the checks
    # the run's activity enforces whatever the mode.
    checks_enforced_in_advisory_mode: Annotated[list[AssertionId], Field(max_length=MAX_BUNDLE_ASSERTIONS)]
    # What to do with a served exception approved by the person who started the run: ``recorded`` or ``refused``. Null
    # exactly when the run's activity applies no served exception, as an image build or a runtime check. When it is
    # ``refused``, the CLI refuses an answer that holds an exception whose approver is the run's starter, or whom the
    # server could not tell from the run's starter. The verifier also checks the record against it.
    exceptions_approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
    # What to do with an approval by an author of the change: ``not_counted`` or ``counted_by_policy``. Null exactly
    # when the run's pre-deploy stage reads no approvals. When it is ``not_counted``, the CLI refuses an answer that
    # holds an approval by an author of the change that the policy permits.
    change_author_approvals: ChangeAuthorApprovals | None
    # The next four fields describe a runtime check run, which reads what a stack deployed. Only a runtime check run
    # sets them, and every other run leaves them empty or null.
    # The cloud accounts a runtime check run's environment expects its reading to cover.
    # Left out of the model's text form, which must not show account numbers or resource addresses.
    expected_cloud_accounts: Annotated[list[ExpectedAccounts], Field(max_length=MAX_CLOUD_PROVIDERS, repr=False)]
    # The applied identities document of each unit a runtime check run was served.
    applied_identities: Annotated[AppliedIdentitiesList, Field(repr=False)]
    # The record whose units file decided which units were current when a runtime check run opened.
    current_units_record_digest: Digest | None
    # The units the server holds an applied identities document for that the units file no longer lists. The run is
    # not served their documents.
    units_no_longer_current: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]

    @property
    def activity(self) -> Activity:
        """The run's activity. A runtime check run and a change run of a stack both name a stack and an environment,
        so the type is read first."""
        if self.type == "runtime_check":
            return IAC_RUNTIME_CHECK
        return activity_of_a_run(self.stack_id, self.environment_key, self.application_key)

    @model_validator(mode="after")
    def _only_a_runtime_check_run_names_its_fields(self) -> RunSettings:
        if self.type == "runtime_check":
            check_one_entry_per_provider(self.expected_cloud_accounts, "the expected cloud accounts")
            check_applied_identities(self.applied_identities)
            gone = self.units_no_longer_current
            if not sorted_unique(gone) or set(gone) & {entry.unit for entry in self.applied_identities}:
                raise ValueError(
                    "units_no_longer_current is sorted, each once, and names no unit whose document the run is served"
                )
            if gone and self.current_units_record_digest is None:
                raise ValueError("units are no longer current only when a units file decided the current units")
            if self.scanner_requirements:
                raise ValueError("a runtime check run names no scanner requirements")
        elif (
            self.expected_cloud_accounts
            or self.applied_identities
            or self.current_units_record_digest is not None
            or self.units_no_longer_current
        ):
            raise ValueError(
                "only a runtime check run names expected cloud accounts, applied identities documents, the record that "
                "decided the current units and units that are no longer current"
            )
        return self

    @model_validator(mode="after")
    def _scanner_requirements_sorted_each_group_once(self) -> RunSettings:
        check_requirement_groups(self.scanner_requirements)
        return self

    @model_validator(mode="after")
    def _fields_match_the_type(self) -> RunSettings:
        if self.type == "runtime_check":
            kind = named(self.stack_id, self.environment_key, self.application_key)
            if kind != RUN_OF_A_STACK or self.policy.is_production is None:
                raise ValueError(
                    "a runtime check run names its stack, its environment and whether that environment is "
                    "production, and no application"
                )
        elif self.type == "change":
            if self.environment_key is None or self.policy.is_production is None:
                raise ValueError("a change run names its environment and whether that environment is production")
            if (self.stack_id is None) == (self.application_key is None):
                raise ValueError("a change run names exactly one of its stack and its application")
        elif named(self.stack_id, self.environment_key, self.application_key) != BUILD_RUN:
            raise ValueError("a build run names its application, and no stack or environment")
        elif self.policy.is_production is not None:
            raise ValueError("policy.is_production is null for a build run, which has no environment")
        elif self.allowed_pipeline_definitions:
            raise ValueError("allowed_pipeline_definitions is empty for a build run, which has no environment")
        return self

    @model_validator(mode="after")
    def _only_a_run_of_a_stack_names_a_scanner_check_mapping(self) -> RunSettings:
        if (self.scanner_check_mapping is not None) != (self.stack_id is not None):
            raise ValueError(
                "scanner_check_mapping is set for a run of a stack, and null for a build run and an image deploy run"
            )
        return self

    @model_validator(mode="after")
    def _names_the_scan_settings_of_its_type(self) -> RunSettings:
        check_databases_of_a_run(self.vulnerability_databases, self.vulnerability_databases_not_served)
        kind = named(self.stack_id, self.environment_key, self.application_key)
        if kind != BUILD_RUN and (self.vulnerability_databases or self.vulnerability_databases_not_served):
            raise ValueError("only a build run names vulnerability databases")
        scans = kind == BUILD_RUN and bool(self.vulnerability_databases)
        if (self.vulnerability_database_age_limit is not None) != (scans or kind == IMAGE_DEPLOY_RUN):
            raise ValueError(
                "vulnerability_database_age_limit is set for an image deploy run and for a build run that names "
                "vulnerability databases, and null for every other run"
            )
        changes_a_stack = kind == RUN_OF_A_STACK and self.type != "runtime_check"
        if (self.scanner_pin_digest is not None) != (scans or changes_a_stack):
            raise ValueError(
                "scanner_pin_digest is set for a change of a stack and for a build run that names vulnerability "
                "databases, and null for every other run"
            )
        return self

    @model_validator(mode="after")
    def _expected_stages_are_allowed(self) -> RunSettings:
        if self.type == "runtime_check":
            if self.expected_stages != [Stage.RUNTIME.value]:
                raise ValueError("a runtime check run expects only the runtime stage")
        elif self.type == "build":
            if self.expected_stages != list(BUILD_STAGES):
                raise ValueError(f"a build run expects only these stages: {', '.join(BUILD_STAGES)}")
        elif self.stack_id is None:
            if not policy_could_leave_out_the_rest(self.expected_stages, IMAGE_DEPLOY):
                raise ValueError(_expected_stages_rule("an image deploy run's", IMAGE_DEPLOY))
        elif not policy_could_leave_out_the_rest(self.expected_stages, IAC_CHANGE):
            raise ValueError(_expected_stages_rule("a stack run's", IAC_CHANGE))
        elif self.policy.is_production is not False and Stage.PRE_DEPLOY.value not in self.expected_stages:
            # A production change always passes the approval gate before the apply.
            raise ValueError("a stack run for a production environment expects the pre_deploy stage")
        return self

    @model_validator(mode="after")
    def _required_set_matches_its_digest(self) -> RunSettings:
        ids = [a.id for a in self.required_assertions]
        if ids != sorted(set(ids)):
            raise ValueError("required_assertions must be sorted by id with no id twice")
        computed = required_assertion_digest((a.id, a.version, a.digest) for a in self.required_assertions)
        if self.required_assertion_digest != computed:
            raise ValueError("required_assertion_digest must be the digest of required_assertions")
        return self

    @model_validator(mode="after")
    def _checks_enforced_in_advisory_mode_hold_the_activitys_own(self) -> RunSettings:
        if not sorted_unique(self.checks_enforced_in_advisory_mode):
            raise ValueError("checks_enforced_in_advisory_mode must be sorted by id with no id twice")
        activity = self.activity
        missing = activity.enforced_in_advisory_mode - set(self.checks_enforced_in_advisory_mode)
        if missing:
            raise ValueError(
                f"checks_enforced_in_advisory_mode must list every check the run's activity always enforces, and "
                f"{sorted(missing)[0]} is missing"
            )
        return self

    @model_validator(mode="after")
    def _exception_setting_named_exactly_when_exceptions_apply(self) -> RunSettings:
        activity = self.activity
        applies_exceptions = activity.stage_that_applies_served_exceptions is not None
        if applies_exceptions != (self.exceptions_approved_by_the_run_starter is not None):
            raise ValueError(
                "exceptions_approved_by_the_run_starter is set exactly when the run's activity applies served "
                "exceptions, and null otherwise"
            )
        return self

    @model_validator(mode="after")
    def _author_approval_setting_named_exactly_when_approvals_are_read(self) -> RunSettings:
        reads_approvals = reads_part(self.activity.name, Stage.PRE_DEPLOY, "approvals")
        if reads_approvals != (self.change_author_approvals is not None):
            raise ValueError(
                "change_author_approvals is set exactly when the run's pre-deploy stage reads approvals, and null "
                "otherwise"
            )
        return self
