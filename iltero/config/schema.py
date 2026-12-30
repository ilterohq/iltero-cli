"""The shape of ``.iltero/config.yml``.

Every model refuses unknown keys and gives no default to a field it reads:
a misspelt key or a missing section is an error naming the path, never a
silently different configuration. Paths are kept as written — relative,
with ``/`` separators, inside the project — and resolved by the loader.

Several environment rules may match one ref: a branch can deploy to several
environments. Which one a run is for is decided when the ref is resolved.
"""

from __future__ import annotations

import re
import time
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Final, Literal, TypeAlias, get_args

import regex
from iltero_schemas.models.common.fields import ENVIRONMENT_KEY_PATTERN, ProjectPath
from iltero_schemas.models.common.redaction import MAX_POLICY_PATH_LENGTH, MAX_POLICY_PATHS
from iltero_schemas.models.iac.scanner_tools import IacScannerTool
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.image.scanner_tools import ImageScannerTool
from iltero_schemas.redaction.common.paths import REDACTION_PATH_PATTERN
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    HttpUrl,
    TypeAdapter,
    UrlConstraints,
    ValidationError,
    model_validator,
)

from iltero.core.exceptions import UsageError
from iltero.core.validation import BRANCH_PATTERN, UUID_PATTERN, WINDOWS_RESERVED_NAMES

_PATTERN_MAX = 256
# The pattern dialect is deliberately small: characters, classes, ``.``,
# ``*``, ``+``, ``?``, ``|`` and plain or ``(?:`` groups. Counted repetition,
# backreferences and every other ``(?`` construct are refused — a git-ref
# pattern never needs them and they are costly to compile or to match.
_REFUSED_IN_PATTERN = re.compile(r"[{}]|\\[0-9g]|\(\?(?!:)")
# Wall-clock bound for one pattern match, and for all of them together, when a ref is resolved.
PATTERN_MATCH_TIMEOUT_SECONDS = 1.0
PATTERN_TOTAL_BUDGET_SECONDS = 2.0
# Bound on the number of environment rules, so resolving a ref against every rule stays cheap.
_MAX_ENVIRONMENTS = 64
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def match_pattern(pattern: str, name: str, deadline: float) -> bool:
    """Whole-name match under the shared budgets; running out of either is an error, never a guess."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("The git_ref patterns took too long to evaluate. Simplify them.")
    try:
        return regex.fullmatch(pattern, name, timeout=min(PATTERN_MATCH_TIMEOUT_SECONDS, remaining)) is not None
    except TimeoutError as exc:
        raise ValueError(f"The git_ref pattern {pattern!r} took too long to evaluate. Simplify it.") from exc


# A path to a project file as a record names it.
_RECORD_PATH: Final = TypeAdapter(ProjectPath)


def _relative_path(value: str) -> str:
    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if not value or "\\" in value or posix.is_absolute() or windows.drive or windows.root or value.startswith("~"):
        raise ValueError("must be a relative path inside the project, using '/'")
    if _CONTROL.search(value):
        raise ValueError("must not contain control characters")
    if value.endswith("/") or not posix.parts or ".." in posix.parts:
        raise ValueError("must name a file or directory inside the project, without '..'")
    if any(part.split(".")[0].lower() in WINDOWS_RESERVED_NAMES for part in posix.parts):
        raise ValueError("uses a name Windows reserves for a device")
    # A record names the path as written here, less any "./" part, so it must also be a path a record accepts.
    try:
        _RECORD_PATH.validate_python(posix.as_posix())
    except ValidationError as exc:
        raise ValueError(exc.errors()[0]["msg"].removeprefix("Value error, ")) from None
    return value


def _pattern(value: str) -> str:
    if len(value) > _PATTERN_MAX:
        raise ValueError(f"the pattern is longer than {_PATTERN_MAX} characters")
    if _REFUSED_IN_PATTERN.search(value):
        raise ValueError("only characters, classes, . * + ? | and (?: groups are allowed in a git_ref pattern")
    try:
        regex.compile(value)
    except regex.error as exc:
        raise ValueError(f"invalid pattern: {exc}") from exc
    return value


def _ref_name(value: str) -> str:
    if not BRANCH_PATTERN.fullmatch(value) or value.startswith("/") or value.endswith("/") or ".." in value:
        raise ValueError("must be a portable branch or tag name")
    return value


def _redaction_path(value: str) -> str:
    if not REDACTION_PATH_PATTERN.fullmatch(value):
        raise ValueError("must be a dotted path of names, optionally indexed with [*] or [n]")
    return value


# An environment name is the contract's environment key, the name the server knows the environment by.
_ENVIRONMENT_KEY = re.compile(ENVIRONMENT_KEY_PATTERN)
ENVIRONMENT_NAME_RULE = (
    "must be up to 50 lowercase letters, digits, hyphens and underscores, starting with a letter or digit"
)


def _environment_name(value: str) -> str:
    if not _ENVIRONMENT_KEY.fullmatch(value):
        raise ValueError(ENVIRONMENT_NAME_RULE)
    return value


def validate_environment_name(value: str, *, field: str) -> str:
    """Return the environment name an option gave, without surrounding spaces. Raise ``UsageError`` when it is empty or
    breaks the rule."""
    value = value.strip()
    if not value:
        raise UsageError(f"{field}: The value cannot be empty.")
    try:
        return _environment_name(value)
    except ValueError as exc:
        raise UsageError(f"{field}: The value {exc}.") from None


def _uuid(value: str) -> str:
    if not UUID_PATTERN.fullmatch(value):
        raise ValueError("must be a UUID")
    return value.lower()


def _base_url(value: HttpUrl) -> HttpUrl:
    if value.username is not None or value.password is not None or value.query or value.fragment:
        raise ValueError("must be a plain https base URL: no credentials, query or fragment")
    return value


def _plain_text(value: str) -> str:
    if not value.strip() or _CONTROL.search(value):
        raise ValueError("must be plain, non-blank text")
    return value


# The one schema version this CLI reads.
CONFIG_VERSION = 1


def _current_version(value: int) -> int:
    if value != CONFIG_VERSION:
        raise ValueError(f"must be {CONFIG_VERSION}")
    return value


RelativePath = Annotated[str, Field(max_length=512), AfterValidator(_relative_path)]
EnvironmentName = Annotated[str, AfterValidator(_environment_name)]
Uuid = Annotated[str, AfterValidator(_uuid)]
RedactionPath = Annotated[str, Field(max_length=MAX_POLICY_PATH_LENGTH), AfterValidator(_redaction_path)]
PlainText = Annotated[str, Field(min_length=1, max_length=512), AfterValidator(_plain_text)]
HttpsUrl = Annotated[HttpUrl, UrlConstraints(allowed_schemes=["https"]), AfterValidator(_base_url)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class IacScannerRequirementConfig(StrictModel):
    """A group of infrastructure-as-code scanners the project requires one of. A group of one requires that scanner."""

    any_of: Annotated[list[IacScannerTool], Field(min_length=1)]

    @model_validator(mode="after")
    def _each_scanner_once(self) -> IacScannerRequirementConfig:
        if len(self.any_of) != len(set(self.any_of)):
            raise ValueError(
                "iac_scanner_requirements names a scanner twice in one group. Name each scanner of a group once."
            )
        return self


class ImageScannerRequirementConfig(StrictModel):
    """A group of image scanners the project requires one of. A group of one requires that scanner."""

    any_of: Annotated[list[ImageScannerTool], Field(min_length=1)]

    @model_validator(mode="after")
    def _each_scanner_once(self) -> ImageScannerRequirementConfig:
        if len(self.any_of) != len(set(self.any_of)):
            raise ValueError(
                "image_scanner_requirements names a scanner twice in one group. Name each scanner of a group once."
            )
        return self


class GitRef(StrictModel):
    """How a branch or tag name selects an environment."""

    type: Literal["branch", "tag", "pattern"]
    name: str = Field(min_length=1, max_length=_PATTERN_MAX)

    @model_validator(mode="after")
    def _name_fits_type(self) -> GitRef:
        if self.type == "pattern":
            _pattern(self.name)
        else:
            _ref_name(self.name)
        return self


class EnvironmentConfig(StrictModel):
    git_ref: GitRef


class ExemptPath(StrictModel):
    """A context path exempted from redaction, with the reason recorded."""

    path: RedactionPath
    reason: PlainText


class RedactionConfig(StrictModel):
    """The paths a project adds to redaction and exempts from it: each list holds each path once, and at most as many
    paths as the record's redaction policy may name."""

    additional_paths: Annotated[list[RedactionPath], Field(max_length=MAX_POLICY_PATHS)]
    exempt_paths: Annotated[list[ExemptPath], Field(max_length=MAX_POLICY_PATHS)]

    @model_validator(mode="after")
    def _each_path_once(self) -> RedactionConfig:
        for name, paths in (
            ("additional_paths", list(self.additional_paths)),
            ("exempt_paths", [entry.path for entry in self.exempt_paths]),
        ):
            if len(paths) != len(set(paths)):
                raise ValueError(f"{name} lists a path more than once")
        return self


# What the plan stage's gate does with a check that read a value the plan knows only after the deployment: ``block``
# on it, or ``postpone`` it until post-verify checks it again.
ValuesKnownAfterDeployment: TypeAlias = Literal["block", "postpone"]
BLOCK: Final = "block"
POSTPONE: Final = "postpone"


class AssertionsConfig(StrictModel):
    """Where the project's rules are. A project linked to a server may have none: the server names its checks.

    ``include_starter_assertions`` adds the starter assertions shipped with ``iltero-schemas`` to a
    run the server did not open, such as a pull-request preview.
    """

    paths: list[RelativePath]
    include_starter_assertions: bool
    custom_policies: list[RelativePath]
    # The project's own scanner check mapping, which says which scanner checks decide the project's own assertions.
    # ``None`` without one.
    scanner_check_mapping: RelativePath | None
    # The groups of scanners every plan stage of the project requires, one scanner of each. A group none of whose
    # scanners read the plan is a gap no pass fills.
    iac_scanner_requirements: list[IacScannerRequirementConfig]
    # The groups of image scanners a local image build requires, one scanner of each. A scanner the pipeline gave no
    # report of leaves its platform images not scanned. A run the server opened takes its groups from the server.
    image_scanner_requirements: list[ImageScannerRequirementConfig]
    # The project's own exceptions file, which a suppressed scanner result may rest on. ``None`` without one.
    local_exceptions: RelativePath | None
    # What the plan stage's gate does with a check that read a value known only after the deployment: ``block`` on
    # it, or ``postpone`` it until post-verify checks it again.
    values_known_after_deployment: ValuesKnownAfterDeployment

    @model_validator(mode="after")
    def _each_group_once(self) -> AssertionsConfig:
        for name, groups in (
            ("iac_scanner_requirements", self.iac_scanner_requirements),
            ("image_scanner_requirements", self.image_scanner_requirements),
        ):
            named = [frozenset(group.any_of) for group in groups]
            if len(named) != len(set(named)):
                raise ValueError(f"{name} names a group of scanners more than once. Each group may appear once.")
        return self


class PlatformConfig(StrictModel):
    """Present only when the project is linked to a server.

    ``api_url`` states which server the project is linked to. It is never
    the destination a credential is sent to; that comes from the session or
    the ``ILTERO_API_URL`` setting.
    """

    api_url: HttpsUrl
    organization_id: Uuid
    stack_id: Uuid


# The stages a project can leave out of its records' scope: only the reading of the deployed resources after the
# apply. The stages that observe the change are always in scope. Only the environment's policy, which the server
# holds, can leave out the approval gate before the apply.
LeavableStage = Literal["post_verify"]


# What the CLI says when it refuses a project's file that names any other stage.
ONLY_THE_READING_CAN_BE_LEFT_OUT = "only post_verify can be left out by the project"


def _only_leavable_stages(stages: object) -> object:
    """Refuse a stage the project may not leave out with the reason, before the type's own check."""
    if isinstance(stages, list) and any(stage not in get_args(LeavableStage) for stage in stages):
        raise ValueError(ONLY_THE_READING_CAN_BE_LEFT_OUT)
    return stages


def _once(stages: list[LeavableStage]) -> list[LeavableStage]:
    if len(set(stages)) != len(stages):
        raise ValueError("name each stage once")
    return stages


class StagesConfig(StrictModel):
    """Which stages this project's records leave out, on purpose. An empty list leaves out nothing."""

    out_of_scope: Annotated[list[LeavableStage], BeforeValidator(_only_leavable_stages), AfterValidator(_once)]


class ProjectConfig(StrictModel):
    version: Annotated[int, AfterValidator(_current_version)]
    # The infrastructure-as-code tool whose files the project's IaC checks read, from the contract's list. Only a
    # project that checks IaC changes names one: a project that checks only images has none.
    iac_tool: IacTool | None = None
    assertions: AssertionsConfig
    redaction: RedactionConfig
    environments: dict[EnvironmentName, EnvironmentConfig] = Field(max_length=_MAX_ENVIRONMENTS)
    stages: StagesConfig
    platform: PlatformConfig | None = None

    @model_validator(mode="after")
    def _assertions_have_a_source(self) -> ProjectConfig:
        if not self.assertions.paths and not self.assertions.include_starter_assertions and self.platform is None:
            raise ValueError(
                "assertions: name at least one path or set include_starter_assertions: true, "
                "unless the project is linked to a server"
            )
        return self
